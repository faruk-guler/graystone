package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"graystone/internal/sessionstore"
	"graystone/internal/sftpclient"
	"graystone/internal/sshclient"
)

// State describes the lifecycle of a connection controller.
type State int

const (
	StateDisconnected State = iota
	StateConnecting
	StateConnected
	StateFailed
)

// String renders the state for UI display.
func (s State) String() string {
	switch s {
	case StateConnecting:
		return "connecting"
	case StateConnected:
		return "connected"
	case StateFailed:
		return "failed"
	default:
		return "disconnected"
	}
}

// Keepalive tuning, vars for the tests. The interval beats NAT and firewall idle
// timeouts. One silent probe is usually a busy server, so several must fail in a row.
var (
	keepaliveInterval    = 30 * time.Second
	keepaliveProbeWait   = 10 * time.Second
	keepaliveMaxFailures = 3
)

// onDeath, when set, reports why the keepalive tore the connection down. The
// app layer injects a logger; tests leave it nil.
type deathNotice func(text string)

// Controller owns one server connection: the SSH client, an interactive PTY
// shell, and a lazily-opened SFTP session. It has no dependency on the GUI
// toolkit, so it is directly testable.
type Controller struct {
	prof sessionstore.Profile
	cred sshclient.Credential
	kh   *sshclient.KnownHosts

	mu     sync.Mutex
	state  State
	err    error
	client *ssh.Client
	shell  *sshclient.Shell
	sftpc  *sftpclient.Client

	onOutput func()
	onExit   func()
	onDeath  deathNotice
	closeCh  chan struct{}
	closed   sync.Once

	rawMu   sync.Mutex
	rawSubs map[int]func([]byte)
	rawSeq  int
	// early holds output that arrived before the first subscriber (the login
	// banner, the first prompt); heard is set once somebody has received it.
	early []byte
	heard bool
	// deliver keeps chunks in order while a new subscriber catches up.
	deliver sync.Mutex
}

// maxEarlyOutput caps the output kept for a subscriber that has yet to arrive.
const maxEarlyOutput = 1 << 20

// shellStartTimeout bounds opening the PTY and the shell after login.
var shellStartTimeout = 30 * time.Second

// errLinkLost is the reason recorded when the connection died under a session.
var errLinkLost = errors.New("app: connection lost")

// New builds a controller. onOutput (may be nil) is invoked from a background
// goroutine each time new PTY bytes arrive, so a UI layer can schedule a refresh.
func New(prof sessionstore.Profile, cred sshclient.Credential, kh *sshclient.KnownHosts, onOutput func()) *Controller {
	if onOutput == nil {
		onOutput = func() {}
	}
	return &Controller{
		prof:     prof,
		cred:     cred,
		kh:       kh,
		onOutput: onOutput,
		state:    StateDisconnected,
		closeCh:  make(chan struct{}),
	}
}

// OnDeath registers a callback the keepalive calls when it tears a dead link
// down, so the reason can reach the application log. Like OnExit it must not
// block.
func (c *Controller) OnDeath(fn func(text string)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onDeath = fn
}

// OnExit registers a callback for the end of the remote shell, by a logout or a dropped
// connection. Close does not trigger it. It runs on the pump goroutine and must not
// block.
func (c *Controller) OnExit(fn func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onExit = fn
}

// Connect is ConnectContext without a way to cancel.
func (c *Controller) Connect(cols, rows int) error {
	return c.ConnectContext(context.Background(), cols, rows)
}

// ConnectContext dials the server and starts an interactive shell of the given
// size. Cancelling ctx aborts the attempt, not an established session.
func (c *Controller) ConnectContext(ctx context.Context, cols, rows int) error {
	if cols <= 0 {
		cols = 80
	}
	if rows <= 0 {
		rows = 24
	}
	c.mu.Lock()
	c.state = StateConnecting
	c.err = nil
	c.mu.Unlock()

	client, err := sshclient.DialContext(ctx, c.prof, c.cred, c.kh)
	if err != nil {
		c.setFailed(err)
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	limit := time.AfterFunc(shellStartTimeout, func() { _ = client.Close() })
	shell, err := sshclient.StartShell(client, "xterm-256color", cols, rows)
	if !limit.Stop() {
		err = fmt.Errorf("app: the server did not start a shell within %v", shellStartTimeout)
	}
	if !stop() {
		err = ctx.Err()
	}
	if err != nil {
		client.Close()
		c.setFailed(err)
		return err
	}

	c.mu.Lock()
	if c.isClosed() {
		c.mu.Unlock()
		shell.Close()
		client.Close()
		return fmt.Errorf("app: controller already closed")
	}
	c.client = client
	c.shell = shell
	c.state = StateConnected
	c.mu.Unlock()

	dead := make(chan struct{})
	go func() {
		_ = client.Wait()
		close(dead)
	}()
	go c.pump(shell, dead)
	go c.keepalive(client)
	return nil
}

// keepalive probes the connection with OpenSSH's own request, because many servers drop
// unknown names silently. Any reply proves the link is alive. After several failures in
// a row the client is closed, which ends the pump and with it the session.
func (c *Controller) keepalive(client *ssh.Client) {
	ticker := time.NewTicker(keepaliveInterval)
	defer ticker.Stop()
	fails := 0
	for {
		select {
		case <-c.closeCh:
			return
		case <-ticker.C:
			if c.probe(client) {
				fails = 0
				continue
			}
			fails++
			if fails < keepaliveMaxFailures {
				continue
			}
			c.mu.Lock()
			live := c.client == client
			notice := c.onDeath
			c.mu.Unlock()
			if !live {
				return // a Close or a newer connection already owns the slot
			}
			if notice != nil {
				notice(fmt.Sprintf("keepalive: %d consecutive failed probes, dropping %s", fails, c.prof.Route()))
			}
			_ = client.Close()
			return
		}
	}
}

// probe runs one want-reply global request with its own deadline. The request
// is fired in a goroutine because SendRequest parks until the transport either
// answers or dies; if the probe wins the race we reset the failure streak.
func (c *Controller) probe(client *ssh.Client) bool {
	reply := make(chan error, 1)
	go func() {
		_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
		reply <- err
	}()
	timer := time.NewTimer(keepaliveProbeWait)
	defer timer.Stop()
	select {
	case <-reply:
		// err != nil after a refusal is protocol bookkeeping, not an outage:
		// any answer at all proves bytes still travel both ways.
		return true
	case <-timer.C:
		return false
	}
}

// pump passes the PTY output to the subscribers until it ends.
func (c *Controller) pump(shell *sshclient.Shell, dead <-chan struct{}) {
	// 32 KB matches the SSH channel's own packet size, so a wall of output costs
	// one read - and one UI event downstream - per packet instead of eight. A
	// short read still returns short, so interactive typing is unaffected.
	buf := make([]byte, 32*1024)
	for {
		n, err := shell.Output().Read(buf)
		if n > 0 {
			c.broadcastRaw(buf[:n])
			c.onOutput()
		}
		if err != nil {
			select {
			case <-c.closeCh:
				// normal shutdown requested by Close
			default:
				if err == io.EOF && !linkLost(shell, dead) {
					c.markClosed()
				} else {
					c.setFailed(errLinkLost)
				}
				if c.isClosed() {
					return
				}
				// The shell is gone but the transport would otherwise stay open and
				// the UI would keep showing a dead tab, so announce it.
				c.fireExit()
			}
			return
		}
	}
}

// linkLost tells a dropped connection from a logout once the shell's output has
// ended. Both look like EOF; a logout normally carries an exit status, and when
// a server sends none its connection at least outlives the shell.
func linkLost(shell *sshclient.Shell, dead <-chan struct{}) bool {
	ended := make(chan error, 1)
	go func() { ended <- shell.Wait() }()
	select {
	case err := <-ended:
		var missing *ssh.ExitMissingError
		if !errors.As(err, &missing) {
			return false
		}
	case <-time.After(2 * time.Second):
		return false
	}
	select {
	case <-dead:
		return true
	case <-time.After(250 * time.Millisecond):
		return false
	}
}

// WriteInput forwards keyboard bytes to the remote PTY.
func (c *Controller) WriteInput(p []byte) error {
	c.mu.Lock()
	shell := c.shell
	c.mu.Unlock()
	if shell == nil {
		return fmt.Errorf("app: not connected")
	}
	_, err := shell.WriteInput(p)
	return err
}

// Resize updates the remote PTY window.
func (c *Controller) Resize(cols, rows int) {
	c.mu.Lock()
	shell := c.shell
	c.mu.Unlock()
	if shell != nil {
		_ = shell.Resize(cols, rows)
	}
}

// SFTP returns the session's SFTP client, opening it on first use. That is a network
// round trip, so it happens with c.mu released.
func (c *Controller) SFTP() (*sftpclient.Client, error) {
	c.mu.Lock()
	if c.state != StateConnected || c.client == nil {
		c.mu.Unlock()
		return nil, fmt.Errorf("app: not connected")
	}
	if c.sftpc != nil {
		sc := c.sftpc
		c.mu.Unlock()
		return sc, nil
	}
	// Release the lock before the network handshake.
	sshClient := c.client
	c.mu.Unlock()

	sc, err := sftpclient.New(sshClient)
	if err != nil {
		return nil, err
	}

	// Re-acquire to install the result. Another goroutine may have finished
	// its own handshake first; use that one and discard ours so there is
	// exactly one SFTP session per controller.
	c.mu.Lock()
	if c.sftpc != nil {
		existing := c.sftpc
		c.mu.Unlock()
		_ = sc.Close()
		return existing, nil
	}
	if c.client != sshClient {
		c.mu.Unlock()
		_ = sc.Close()
		return nil, fmt.Errorf("app: not connected")
	}
	c.sftpc = sc
	c.mu.Unlock()
	// The server can end the SFTP channel while the connection lives on. Forget
	// the dead client then, so the next caller opens a new one.
	go func() {
		_ = sc.Raw().Wait()
		c.mu.Lock()
		if c.sftpc == sc {
			c.sftpc = nil
		}
		c.mu.Unlock()
	}()
	return sc, nil
}

// SSHClient exposes the underlying SSH connection so callers can open
// port-forwarding tunnels over the same session. It returns nil when not
// connected. Callers must not close it; the Controller owns its lifecycle.
func (c *Controller) SSHClient() *ssh.Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.client
}

// State returns the current connection state.
func (c *Controller) State() State {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state
}

// Err returns the last connection error, if any.
func (c *Controller) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// Close tears down the session (SFTP, shell, SSH client). The network calls run
// without c.mu, and the connection goes first: on a dead link the polite goodbyes
// of the other two would wait for it, and everybody asking for State with them.
func (c *Controller) Close() error {
	var err error
	c.closed.Do(func() {
		close(c.closeCh)
		c.mu.Lock()
		client, shell, sftpc := c.client, c.shell, c.sftpc
		c.client, c.shell, c.sftpc = nil, nil, nil
		c.state = StateDisconnected
		c.mu.Unlock()
		if client != nil {
			err = client.Close()
		}
		if sftpc != nil {
			_ = sftpc.Close()
		}
		if shell != nil {
			_ = shell.Close()
		}
	})
	return err
}

func (c *Controller) fireExit() {
	c.mu.Lock()
	fn := c.onExit
	c.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func (c *Controller) setFailed(err error) {
	c.mu.Lock()
	c.err = err
	if !c.isClosed() {
		c.state = StateFailed
	}
	c.mu.Unlock()
}

func (c *Controller) markClosed() {
	c.mu.Lock()
	if !c.isClosed() {
		c.state = StateDisconnected
	}
	c.mu.Unlock()
}

func (c *Controller) isClosed() bool {
	select {
	case <-c.closeCh:
		return true
	default:
		return false
	}
}

// SubscribeRaw registers a callback for the raw PTY output. The first subscriber also
// receives what arrived before it. Callbacks run one chunk at a time on the pump
// goroutine and must not block for long. The returned function unsubscribes.
func (c *Controller) SubscribeRaw(fn func([]byte)) (cancel func()) {
	c.deliver.Lock()
	defer c.deliver.Unlock()
	c.rawMu.Lock()
	early := c.early
	c.early, c.heard = nil, true
	if c.rawSubs == nil {
		c.rawSubs = make(map[int]func([]byte))
	}
	id := c.rawSeq
	c.rawSeq++
	c.rawSubs[id] = fn
	c.rawMu.Unlock()
	if len(early) > 0 {
		fn(early)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			c.rawMu.Lock()
			delete(c.rawSubs, id)
			c.rawMu.Unlock()
		})
	}
}

func (c *Controller) broadcastRaw(b []byte) {
	c.deliver.Lock()
	defer c.deliver.Unlock()
	c.rawMu.Lock()
	if len(c.rawSubs) == 0 {
		if !c.heard {
			c.early = append(c.early, b...)
			if over := len(c.early) - maxEarlyOutput; over > 0 {
				c.early = append([]byte(nil), c.early[over:]...)
			}
		}
		c.rawMu.Unlock()
		return
	}
	// Copy once so each callback receives a stable slice; the pump reuses buf.
	data := append([]byte(nil), b...)
	subs := make([]func([]byte), 0, len(c.rawSubs))
	for _, fn := range c.rawSubs {
		subs = append(subs, fn)
	}
	c.rawMu.Unlock()
	for _, fn := range subs {
		fn(data)
	}
}
