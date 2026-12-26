package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"graystone/internal/sessionstore"
	"graystone/internal/sshclient"
)

// jumpLinger is how long a jump server stays connected without a session, so that a
// question about the target's host key, or a target that is restarting, does not cost
// another login. It is longer than the longest pause in reconnect.js.
const jumpLinger = 2 * time.Minute

// jumpAliveWait is how long a jump server may take to prove that it still answers.
const jumpAliveWait = 3 * time.Second

// jumpKey tells the logins to jump servers apart. An edited server gets a new one.
type jumpKey struct {
	id, route, user, keyPath string
	auth                     sessionstore.AuthKind
}

// jump is a connection to a jump server, shared by every session that goes through it.
type jump struct {
	key    jumpKey
	client *ssh.Client
	via    *jumpLease // the jump server in front of this one
	refs   int
	until  time.Time // unused, it stays open until then
}

// jumpPool holds the open jump servers.
type jumpPool struct {
	mu   sync.Mutex
	open map[jumpKey]*jump
}

// jumpLease is one user of a jump. A nil lease stands for a direct connection.
type jumpLease struct {
	pool *jumpPool
	j    *jump
	once sync.Once
}

func newJumpPool() *jumpPool { return &jumpPool{open: map[jumpKey]*jump{}} }

// add takes over client, and via with it.
func (p *jumpPool) add(key jumpKey, client *ssh.Client, via *jumpLease) *jumpLease {
	j := &jump{key: key, client: client, via: via, refs: 1}
	p.mu.Lock()
	p.open[key] = j
	p.mu.Unlock()
	go func() {
		_ = client.Wait()
		p.forget(j)
	}()
	return &jumpLease{pool: p, j: j}
}

// lease returns the open connection for key, or nil.
func (p *jumpPool) lease(key jumpKey) *jumpLease {
	p.mu.Lock()
	defer p.mu.Unlock()
	j := p.open[key]
	if j == nil {
		return nil
	}
	j.refs++
	return &jumpLease{pool: p, j: j}
}

// forget keeps new sessions away from j. Those that use it are left alone.
func (p *jumpPool) forget(j *jump) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.open[j.key] == j {
		delete(p.open, j.key)
	}
}

// closeUnused closes j unless somebody uses it again, or did so and left it open for
// longer.
func (p *jumpPool) closeUnused(j *jump) {
	p.mu.Lock()
	if j.refs > 0 || time.Now().Before(j.until) {
		p.mu.Unlock()
		return
	}
	if p.open[j.key] == j {
		delete(p.open, j.key)
	}
	p.mu.Unlock()
	_ = j.client.Close()
	j.via.release(0)
}

func (p *jumpPool) closeAll() {
	p.mu.Lock()
	open := p.open
	p.open = map[jumpKey]*jump{}
	p.mu.Unlock()
	for _, j := range open {
		_ = j.client.Close()
	}
}

// release gives the lease back. The last one closes the connection, after linger.
func (l *jumpLease) release(linger time.Duration) {
	if l == nil {
		return
	}
	l.once.Do(func() {
		l.pool.mu.Lock()
		l.j.refs--
		if l.pool.open[l.j.key] != l.j {
			linger = 0 // nobody can find it any more
		}
		l.j.until = time.Now().Add(linger)
		l.pool.mu.Unlock()
		if linger > 0 {
			time.AfterFunc(linger, func() { l.pool.closeUnused(l.j) })
			return
		}
		l.pool.closeUnused(l.j)
	})
}

// dial connects to addr from the jump server. One that no longer answers is forgotten, so
// that the next attempt logs in again.
func (l *jumpLease) dial(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	conn, err := sshclient.DialThrough(ctx, l.j.client, addr, timeout)
	if err == nil || ctx.Err() != nil {
		return conn, err
	}
	var refused *ssh.OpenChannelError
	if !errors.As(err, &refused) && !errors.Is(err, sshclient.ErrJumpRefused) && !sshclient.Alive(l.j.client, jumpAliveWait) {
		l.pool.forget(l.j)
		return nil, fmt.Errorf("the jump server %s no longer answers", l.j.key.route)
	}
	return nil, err
}

// dialTCP connects to addr: through via, or directly and then through the outbound proxy
// if there is one.
func (a *App) dialTCP(ctx context.Context, via *jumpLease, addr string, timeout time.Duration) (net.Conn, error) {
	if via != nil {
		return via.dial(ctx, addr, timeout)
	}
	proxy, err := a.proxyDialConfig()
	if err != nil {
		return nil, err
	}
	return proxy.DialContext(ctx, addr, timeout)
}

// openJumps logs in to a chain of jump servers, the outermost first, and returns the last
// one. What is open already is used again. A non-nil result ends the attempt.
func (a *App) openJumps(ctx context.Context, chain []sessionstore.Profile) (*jumpLease, *ConnectResult) {
	if len(chain) == 0 {
		return nil, nil
	}
	hop := chain[len(chain)-1]
	key := jumpKey{id: hop.ID, route: hop.Route(), user: hop.User, keyPath: hop.KeyPath, auth: hop.Auth}
	if open := a.jumps.lease(key); open != nil {
		a.log("jump server %s is already connected", key.route)
		return open, nil
	}
	via, failed := a.openJumps(ctx, chain[:len(chain)-1])
	if failed != nil {
		return nil, failed
	}
	a.noticeAuth("Jump server " + key.route)
	var opened *jumpLease
	res := a.reachAndLogin(ctx, hop, via, func(prof sessionstore.Profile, cred sshclient.Credential) ConnectResult {
		return a.dialWith(ctx, prof, cred, via, func(cred sshclient.Credential) error {
			client, err := sshclient.DialContext(ctx, prof, cred, a.kh)
			if err == nil {
				opened = a.jumps.add(key, client, via)
			}
			return err
		})
	})
	if opened != nil {
		a.log("jump server %s connected", key.route)
		return opened, nil
	}
	via.release(lingerAfter(res))
	switch res.Kind {
	case "unknown_host", "host_key_mismatch", "legacy_crypto", "cancelled":
	default:
		res.Error = "Jump server " + key.route + ": " + res.Error
	}
	return nil, &res
}

// lingerAfter is how long the jump server stays connected after a login that failed. Only
// a user who gave up does not come back for it.
func lingerAfter(res ConnectResult) time.Duration {
	if res.Kind == "cancelled" {
		return 0
	}
	return jumpLinger
}
