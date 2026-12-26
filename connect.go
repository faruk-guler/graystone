package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"graystone/internal/app"
	"graystone/internal/follow"
	"graystone/internal/sessionstore"
	"graystone/internal/sshclient"
)

// newConnAttempt cancels the attempt in progress and starts a new one. An
// attempt whose context is done must stay quiet: the screen is no longer its own.
func (a *App) newConnAttempt() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	a.mu.Lock()
	prev := a.connCancel
	a.connCancel = cancel
	a.mu.Unlock()
	if prev != nil {
		prev()
	}
	a.cancelStaleAuth()
	return ctx, cancel
}

// CancelConnect aborts the connection attempt in progress, wherever it is
// waiting: the network, a proxy, the handshake or a login prompt.
func (a *App) CancelConnect() {
	a.mu.Lock()
	cancel := a.connCancel
	a.connCancel = nil
	a.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	a.cancelStaleAuth()
}

// probeConnectTimeout bounds the reachability check before a login prompt.
const probeConnectTimeout = 5 * time.Second

// homeTimeout is how long a login waits for SFTP to name the home directory.
const homeTimeout = 10 * time.Second

// probeReachable checks that the server answers, so one that is down fails at once
// instead of asking for a password first.
func (a *App) probeReachable(ctx context.Context, prof sessionstore.Profile, via *jumpLease) error {
	conn, err := a.dialTCP(ctx, via, prof.Addr(), probeConnectTimeout)
	if err == nil {
		_ = conn.Close()
		return nil
	}
	if proxy, perr := a.proxyDialConfig(); perr != nil && via == nil {
		return fmt.Errorf("%w", err)
	} else if via == nil && !proxy.Enabled() {
		a.logErr("probe %s: %v", prof.Route(), err)
		return fmt.Errorf("Unable to establish connection to %s", prof.Route())
	} else if via == nil {
		return fmt.Errorf("Unable to establish connection to %s through the proxy: %w", prof.Route(), err)
	}
	return fmt.Errorf("Unable to establish connection to %s: %w", prof.Route(), err)
}

// Target names a server to log in to. An empty User is asked in the terminal.
type Target struct {
	Host    string `json:"host"`
	Port    int    `json:"port"` // 0 means 22
	User    string `json:"user"`
	Auth    string `json:"auth"`
	KeyPath string `json:"keyPath"`
	Jump    string `json:"jump"` // ID of the saved server to go through
}

// profile checks t and returns it as a connection, without its Via.
func (t Target) profile() (sessionstore.Profile, error) {
	p := sessionstore.Profile{Host: sessionstore.BareHost(t.Host), Port: t.Port, User: strings.TrimSpace(t.User),
		Auth: sessionstore.AuthKind(t.Auth), KeyPath: t.KeyPath, Jump: t.Jump}
	if p.Port == 0 {
		p.Port = 22
	}
	if p.Auth == "" {
		p.Auth = sessionstore.AuthPassword
	}
	return p, validPort("server", p.Port)
}

// jumpChain returns the jump servers in front of a server with this Jump.
func (a *App) jumpChain(jump string) ([]sessionstore.Profile, error) {
	if jump == "" {
		return nil, nil
	}
	if a.store == nil {
		return nil, sessionstore.ErrJumpMissing
	}
	return a.store.JumpChain(jump)
}

// ConnectResult is the return value of Connect and NewSessionLike.
type ConnectResult struct {
	SID         string `json:"sid,omitempty"`
	Error       string `json:"error,omitempty"`
	Kind        string `json:"kind,omitempty"`
	Addr        string `json:"addr,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	KeyType     string `json:"keyType,omitempty"`
}

var cancelled = ConnectResult{Error: "cancelled", Kind: "cancelled"}

// Connect logs in to t, first to the jump servers in front of it, and opens a session.
// Secrets are asked in the terminal and never stored.
func (a *App) Connect(t Target) ConnectResult {
	prof, err := t.profile()
	var chain []sessionstore.Profile
	if err == nil {
		chain, err = a.jumpChain(t.Jump)
	}
	// Refused first, so that a typo does not end a waiting login.
	if err != nil {
		a.noticeAuth(err.Error())
		return ConnectResult{Error: err.Error(), Kind: "connect"}
	}
	if n := len(chain); n > 0 {
		prof.Via = chain[n-1].Route()
	}
	ctx, cancel := a.newConnAttempt()
	defer cancel()
	via, failed := a.openJumps(ctx, chain)
	if failed != nil {
		return *failed
	}
	if via != nil {
		a.noticeAuth("Connecting to " + prof.Route())
	}
	res := a.reachAndLogin(ctx, prof, via, func(prof sessionstore.Profile, cred sshclient.Credential) ConnectResult {
		return a.dialAndOpen(ctx, prof, cred, via)
	})
	if res.SID == "" {
		via.release(lingerAfter(res))
	}
	return res
}

// reachAndLogin checks that the server can be reached and logs in to it.
func (a *App) reachAndLogin(ctx context.Context, prof sessionstore.Profile, via *jumpLease, try loginTry) ConnectResult {
	if err := a.probeReachable(ctx, prof, via); err != nil {
		if ctx.Err() != nil {
			return cancelled
		}
		// Shown in the terminal, where the user is looking.
		a.noticeAuth(err.Error())
		if errors.Is(err, sshclient.ErrJumpRefused) {
			return ConnectResult{Error: err.Error(), Kind: "connect"} // trying again would not help
		}
		return ConnectResult{Error: err.Error(), Kind: "unreachable"}
	}
	return a.login(ctx, prof, try)
}

// NewSessionLike opens another session to the same server. It backs "Duplicate terminal",
// and asks for the login name: the second terminal is often for another user.
func (a *App) NewSessionLike(sid string) ConnectResult {
	a.mu.Lock()
	s, ok := a.sessions[sid]
	var p sessionstore.Profile
	if ok {
		p = s.Profile
	}
	a.mu.Unlock()
	if !ok {
		return ConnectResult{Error: "no such session", Kind: "internal"}
	}
	t := targetOf(p)
	t.User = ""
	return a.Connect(t)
}

func targetOf(p sessionstore.Profile) Target {
	return Target{Host: p.Host, Port: p.Port, User: p.User, Auth: string(p.Auth), KeyPath: p.KeyPath, Jump: p.Jump}
}

// dialWith completes cred for prof and connects with it. Its result is empty on success.
func (a *App) dialWith(ctx context.Context, prof sessionstore.Profile, cred sshclient.Credential, via *jumpLease, connect func(sshclient.Credential) error) ConnectResult {
	if a.kh == nil {
		return ConnectResult{Error: "known-hosts store unavailable", Kind: "internal"}
	}
	cred.Dial = func(ctx context.Context, addr string) (net.Conn, error) {
		return a.dialTCP(ctx, via, addr, sshclient.DialTimeout)
	}
	// Lets a server with questions of its own (OTP, 2FA) ask the user.
	cred.Interact = a.promptAuth
	cred.Notify = a.noticeAuth
	usedLegacy := false
	cred.AllowLegacy = a.legacyAllowed(prof.Route())
	cred.OnLegacy = func() { usedLegacy = true }
	if err := connect(cred); err != nil {
		if ctx.Err() != nil {
			a.log("connect %s cancelled", prof.Route())
			return cancelled
		}
		return a.connectFailure(prof, err)
	}
	if cred.AllowLegacy {
		if usedLegacy {
			a.log("connected to %s with outdated encryption", prof.Route())
		} else if err := a.setLegacy(prof.Route(), false); err != nil {
			a.logErr("withdraw outdated encryption for %s: %v", prof.Route(), err)
		}
	}
	return ConnectResult{}
}

func (a *App) dialAndOpen(ctx context.Context, prof sessionstore.Profile, cred sshclient.Credential, via *jumpLease) ConnectResult {
	var ctrl *app.Controller
	res := a.dialWith(ctx, prof, cred, via, func(cred sshclient.Credential) error {
		ctrl = app.New(prof, cred, a.kh, nil)
		return ctrl.ConnectContext(ctx, 100, 30)
	})
	if res.Kind != "" {
		return res
	}
	id := sessionstore.NewID()
	s := &appSession{ID: id, Ctrl: ctrl, Profile: prof, FilesPath: "/", via: via}
	// The shell starts in the home directory, so the file pane does too. A slow server
	// must not hold the login back.
	home := make(chan string, 1)
	go func() {
		if sc, err := ctrl.SFTP(); err == nil {
			home <- sc.Home()
			return
		}
		home <- "/"
	}()
	select {
	case s.FilesPath = <-home:
	case <-time.After(homeTimeout):
		a.log("%s: no SFTP answer yet, the file pane starts at /", prof.Route())
	case <-ctx.Done():
	}
	if ctx.Err() != nil {
		_ = ctrl.Close()
		return cancelled
	}
	s.shell = follow.Shell{Cwd: s.FilesPath, Home: s.FilesPath}
	a.continueTransfers(s)
	a.mu.Lock()
	a.sessions[id] = s
	a.order = append(a.order, id)
	a.mu.Unlock()
	onExit := a.watchSession(s)
	if ctrl.State() != app.StateConnected {
		// The shell had already gone by the time we could subscribe.
		onExit()
		return ConnectResult{Error: "session closed immediately after connect", Kind: "connect"}
	}
	a.autoStartTunnels(prof.Route(), id)
	a.log("connected %s@%s (sid=%s)", prof.User, prof.Route(), id)
	return ConnectResult{SID: id}
}

// connectFailure sorts a failed connection into the kinds the UI handles.
func (a *App) connectFailure(prof sessionstore.Profile, err error) ConnectResult {
	var old *sshclient.LegacyNeededError
	if errors.As(err, &old) {
		a.logErr("%v", old)
		return ConnectResult{Error: old.Error(), Kind: "legacy_crypto", Addr: old.Addr}
	}
	var unk *sshclient.UnknownHostError
	if errors.As(err, &unk) {
		a.log("unknown host %s (%s)", unk.Addr, unk.Fingerprint)
		return ConnectResult{Error: unk.Error(), Kind: "unknown_host", Addr: unk.Addr, Fingerprint: unk.Fingerprint, KeyType: unk.KeyType}
	}
	var mm *sshclient.HostKeyMismatchError
	if errors.As(err, &mm) {
		a.logErr("host key MISMATCH %s", mm.Addr)
		return ConnectResult{Error: mm.Error(), Kind: "host_key_mismatch", Addr: mm.Addr, Fingerprint: mm.Actual, KeyType: mm.ActualType}
	}
	// A mistyped passphrase fails locally, but is worth another try like a
	// password. Other key file errors are not.
	var keyErr *sshclient.KeyFileError
	if errors.As(err, &keyErr) && errors.Is(keyErr, sshclient.ErrWrongPassphrase) {
		a.log("key passphrase rejected for %s", prof.Route())
		return ConnectResult{Error: keyErr.Error(), Kind: "auth"}
	}
	if errors.Is(err, sshclient.ErrSecondStep) {
		a.logErr("second login step failed %s@%s: %v", prof.User, prof.Route(), err)
		return ConnectResult{Error: "Access denied: the server accepted the key, but not the second login step.", Kind: "refused"}
	}
	if errors.Is(err, sshclient.ErrAgent) {
		a.logErr("%s@%s: %v", prof.User, prof.Route(), err)
		return ConnectResult{Error: err.Error(), Kind: "refused"}
	}
	if prof.Auth == sessionstore.AuthAgent && (sshclient.AuthFailed(err) || sshclient.TooManyKeys(err)) {
		a.logErr("agent keys refused %s@%s: %v", prof.User, prof.Route(), err)
		text := fmt.Sprintf("Access denied: the server accepts none of the keys in the SSH agent for %s.", prof.User)
		if sshclient.TooManyKeys(err) {
			text = "Access denied: the server gave up before every key of the SSH agent was tried. Choose the key file instead, or keep fewer keys in the agent."
		}
		return ConnectResult{Error: text, Kind: "refused"}
	}
	if prof.Auth == sessionstore.AuthKey && sshclient.AuthFailed(err) {
		// The passphrase was right, so asking for it again would not help.
		a.logErr("key refused %s@%s", prof.User, prof.Route())
		return ConnectResult{Error: fmt.Sprintf("Access denied: the server does not accept this key for %s.", prof.User), Kind: "refused"}
	}
	if sshclient.AuthFailed(err) {
		// Reported separately so Connect can re-prompt instead of giving up.
		a.logErr("auth failed %s@%s", prof.User, prof.Route())
		return ConnectResult{Error: err.Error(), Kind: "auth"}
	}
	a.logErr("connect failed %s@%s: %v", prof.User, prof.Route(), err)
	return ConnectResult{Error: err.Error(), Kind: "connect"}
}

// watchSession closes the session and tells the UI when the shell ends or the link
// drops. It returns the function that does so.
func (a *App) watchSession(s *appSession) func() {
	var exitOnce sync.Once
	onExit := func() {
		exitOnce.Do(func() {
			a.mu.Lock()
			_, ok := a.sessions[s.ID]
			a.mu.Unlock()
			if !ok {
				return // CloseSession already ran (user closed this tab, app shutdown)
			}
			// StateFailed means the connection died; a logout leaves Disconnected.
			dropped := s.Ctrl.State() == app.StateFailed
			linger := time.Duration(0)
			if dropped {
				linger = jumpLinger // for the reconnect
				a.holdTransfers(s)
			}
			a.closeSession(s.ID, linger)
			if dropped {
				a.logErr("connection lost: %s@%s", s.Profile.User, s.Profile.Route())
				a.emit("session:dropped", map[string]any{
					"sid": s.ID, "host": s.Profile.Host, "port": s.Profile.Port,
					"auth": string(s.Profile.Auth), "keyPath": s.Profile.KeyPath, "user": s.Profile.User, "jump": s.Profile.Jump,
				})
				return
			}
			a.emit("session:exit", s.ID)
		})
	}
	s.Ctrl.OnExit(onExit)
	// The keepalive probe gives the reason when it tears a dead link down.
	s.Ctrl.OnDeath(func(text string) {
		a.log("%s", text)
		a.emit("auth:notice", text)
	})
	return onExit
}

// Trust stores a host key the user approved: only the one the last failed attempt at
// addr saw. A changed key replaces the old one.
func (a *App) Trust(addr, fingerprint string) error {
	if a.kh == nil {
		return fmt.Errorf("known-hosts store unavailable")
	}
	a.log("trusted host %s (%s)", addr, fingerprint)
	return a.kh.Trust(addr, fingerprint)
}

// PickSSHKey lets the user pick a private key. "All files" comes first because keys
// such as id_rsa have no extension.
func (a *App) PickSSHKey() (string, error) {
	return runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title: "Select SSH private key",
		Filters: []runtime.FileFilter{
			{DisplayName: "All files", Pattern: "*.*"},
			{DisplayName: "SSH keys (*.pem;*.ppk;id_*)", Pattern: "*.pem;*.ppk;id_*"},
		},
	})
}
