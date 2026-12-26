package main

import (
	"cmp"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"graystone/internal/sessionstore"
)

// takeListener detaches the listener under the lock, so a concurrent StartTunnel cannot
// leave a port nobody closes.
func (a *App) takeListener(t *tunnel) net.Listener {
	a.mu.Lock()
	defer a.mu.Unlock()
	ln := t.listener
	t.listener = nil
	return ln
}

// closeListenerOf releases the port of a tunnel, if it holds one.
func (a *App) closeListenerOf(t *tunnel) error {
	if ln := a.takeListener(t); ln != nil {
		return closeListener(ln)
	}
	return nil
}

// moveTunnels starts forwards again over the session that inherited them. The
// server may need a moment to free the port the old connection held.
func (a *App) moveTunnels(ids []string) {
	for _, id := range ids {
		var err error
		for try := 0; try < 4; try++ {
			if try > 0 {
				time.Sleep(500 * time.Millisecond)
			}
			if err = a.StartTunnel(id); err == nil {
				break
			}
		}
		if err != nil {
			a.logErr("move tunnel to the other session: %v", err)
		}
	}
	a.emit("tunnels:changed", nil)
}

// TunnelInfo describes an active forward tunnel of either kind.
type TunnelInfo struct {
	ID         string `json:"id"`
	SessionID  string `json:"sessionId"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	Kind       string `json:"kind"`
	Bind       string `json:"bind"`
	LocalPort  int    `json:"localPort"`
	RemoteHost string `json:"remoteHost"`
	RemotePort int    `json:"remotePort"`
	Remote     string `json:"remote"`
	Running    bool   `json:"running"`
	// AutoStart starts the tunnel with each new connection to its server.
	AutoStart bool `json:"autoStart"`
	// Orphaned means no session holds the tunnel. The next connection to ProfileAddr
	// picks it up.
	Orphaned    bool   `json:"orphaned"`
	ProfileAddr string `json:"profileAddr"`
}

// tunnelInfo projects a tunnel onto its UI row.
func tunnelInfo(t *tunnel) TunnelInfo {
	bind := "local"
	if t.bindAll {
		bind = "lan"
	}
	return TunnelInfo{
		ID: t.ID, SessionID: t.SessionID, Name: t.Name,
		Type: t.typeName(), Kind: t.kind(), Bind: bind,
		LocalPort: t.LocalPort, RemoteHost: t.RemoteHost, RemotePort: t.RemotePort,
		Remote: t.remoteAddr(), Running: t.running(),
		AutoStart:   t.autoStart,
		Orphaned:    t.SessionID == "",
		ProfileAddr: t.profileAddr,
	}
}

// bindIsLAN maps the frontend's "lan"/"local" bind value onto the flag.
func bindIsLAN(bind string) bool { return bind == "lan" }

// clientFor returns the live SSH connection of a session.
func (a *App) clientFor(sid string) (*ssh.Client, error) {
	ctrl, err := a.controllerFor(sid)
	if err != nil {
		return nil, err
	}
	client := ctrl.SSHClient()
	if client == nil {
		return nil, fmt.Errorf("not connected")
	}
	return client, nil
}

// OpenTunnel opens a local (-L) forward: connections to localPort go to
// remoteHost:remotePort on the far side. A blank name gets a default. bind is "local"
// (this device only) or "lan".
func (a *App) OpenTunnel(sid, name string, localPort int, remoteHost string, remotePort int, bind string) (*TunnelInfo, error) {
	return a.openTunnel(&tunnel{SessionID: sid, Name: name, LocalPort: localPort, RemoteHost: remoteHost, RemotePort: remotePort, bindAll: bindIsLAN(bind)})
}

// OpenDynamicTunnel opens a SOCKS5 (-D) forward: every client of localPort names its
// own destination.
func (a *App) OpenDynamicTunnel(sid, name string, localPort int, bind string) (*TunnelInfo, error) {
	return a.openTunnel(&tunnel{SessionID: sid, Name: name, LocalPort: localPort, dynamic: true, bindAll: bindIsLAN(bind)})
}

// OpenRemoteTunnel opens a reverse (-R) forward: the server listens on
// remoteHost:remotePort and its connections are delivered to localPort here. With an
// empty remoteHost, bind chooses between the server's loopback ("local") and every
// interface ("lan"), which sshd grants only with GatewayPorts.
func (a *App) OpenRemoteTunnel(sid, name string, remoteHost string, remotePort, localPort int, bind string) (*TunnelInfo, error) {
	return a.openTunnel(&tunnel{SessionID: sid, Name: name, LocalPort: localPort, RemoteHost: remoteHost, RemotePort: remotePort, bindAll: bindIsLAN(bind), remote: true})
}

// openTunnel opens a new tunnel and adds its row.
func (a *App) openTunnel(t *tunnel) (*TunnelInfo, error) {
	client, err := a.clientFor(t.SessionID)
	if err != nil {
		return nil, err
	}
	if err := t.validate(); err != nil {
		return nil, err
	}
	t.ID, t.autoStart = sessionstore.NewID(), true
	t.profileAddr = a.profileAddrFor(t.SessionID)
	t.RemoteHost = strings.TrimSpace(t.RemoteHost)
	if t.Name = strings.TrimSpace(t.Name); t.Name == "" {
		t.Name = t.defaultName()
	}
	if t.listener, err = t.open(client); err != nil {
		return nil, err
	}
	now, info := *t, tunnelInfo(t)
	a.mu.Lock()
	a.tunnels[t.ID] = t
	a.mu.Unlock()
	_ = a.persistTunnel(t) // logged there; the forward itself is open
	go now.serve(client, now.listener)
	a.log("tunnel opened (%s) %s", now.Name, now.route())
	return &info, nil
}

// StopTunnel closes the port but keeps the row, so it can be started again.
func (a *App) StopTunnel(id string) error {
	a.mu.Lock()
	t, ok := a.tunnels[id]
	a.mu.Unlock()
	if !ok {
		return fmt.Errorf("no such tunnel")
	}
	if err := a.closeListenerOf(t); err != nil {
		a.logErr("stop tunnel %s: %v", id, err)
	}
	a.log("tunnel stopped %s", id)
	return nil
}

// StartTunnel opens the port of a stopped tunnel; a running one is left alone.
func (a *App) StartTunnel(id string) error {
	a.mu.Lock()
	t, ok := a.tunnels[id]
	if !ok {
		a.mu.Unlock()
		return fmt.Errorf("no such tunnel")
	}
	now := *t
	a.mu.Unlock()
	if now.running() {
		return nil
	}
	// tunnels.json may have been edited by hand.
	if err := now.validate(); err != nil {
		return err
	}
	client, err := a.clientFor(now.SessionID)
	if err != nil {
		return err
	}
	ln, err := now.open(client)
	if err != nil {
		return err
	}
	// Meanwhile the row may have been closed, or started by another call. Then nobody
	// would ever close this port.
	a.mu.Lock()
	gone, taken := a.tunnels[id] != t, t.running()
	if !gone && !taken {
		t.listener = ln
	}
	a.mu.Unlock()
	if gone || taken {
		_ = ln.Close()
		if gone {
			return fmt.Errorf("no such tunnel")
		}
		return nil
	}
	go now.serve(client, ln)
	a.log("tunnel started %s", now.route())
	return nil
}

// SetTunnelAutoStart chooses whether the tunnel starts with each new connection to its
// server. It neither starts nor stops it now.
func (a *App) SetTunnelAutoStart(id string, on bool) error {
	a.mu.Lock()
	t, ok := a.tunnels[id]
	if !ok {
		a.mu.Unlock()
		return fmt.Errorf("no such tunnel")
	}
	was := t.autoStart
	t.autoStart = on
	a.mu.Unlock()
	if err := a.persistTunnel(t); err != nil {
		a.mu.Lock()
		t.autoStart = was
		a.mu.Unlock()
		return fmt.Errorf("save the tunnel: %w", err)
	}
	a.log("tunnel %s: automatic start %t", id, on)
	return nil
}

// UpdateTunnel replaces a tunnel's parameters in place, keeping its row. The
// forward is stopped, the new values are applied and saved, and it is started
// again if its server is connected. If it cannot start, the row reads "stopped".
func (a *App) UpdateTunnel(id, name string, localPort int, remoteHost string, remotePort int, bind string) (*TunnelInfo, error) {
	a.mu.Lock()
	t, ok := a.tunnels[id]
	if !ok {
		a.mu.Unlock()
		return nil, fmt.Errorf("no such tunnel")
	}
	next := *t
	a.mu.Unlock()
	// Checked first, so a bad edit does not stop a working forward.
	next.LocalPort, next.RemoteHost, next.RemotePort = localPort, remoteHost, remotePort
	if err := next.validate(); err != nil {
		return nil, err
	}
	if err := a.StopTunnel(id); err != nil {
		return nil, err
	}
	a.mu.Lock()
	t, ok = a.tunnels[id]
	if !ok {
		a.mu.Unlock()
		return nil, fmt.Errorf("no such tunnel")
	}
	if n := strings.TrimSpace(name); n != "" {
		t.Name = n
	}
	t.LocalPort = localPort
	t.bindAll = bindIsLAN(bind)
	// A dynamic forward dials no fixed target, so the remote fields stay unused.
	if !t.dynamic {
		t.RemoteHost, t.RemotePort = strings.TrimSpace(remoteHost), remotePort
	}
	orphaned := t.SessionID == ""
	a.mu.Unlock()

	// Saved before it is started, so an edit survives a port that is taken.
	if err := a.persistTunnel(t); err != nil {
		return nil, fmt.Errorf("save the tunnel: %w", err)
	}
	if !orphaned {
		if err := a.StartTunnel(id); err != nil {
			a.logErr("update tunnel %s failed: %v", id, err)
			return nil, fmt.Errorf("saved, but not started: %w", err)
		}
	}
	a.mu.Lock()
	info := tunnelInfo(t)
	a.mu.Unlock()
	return &info, nil
}

// CloseTunnel removes a tunnel definition entirely, including its stored
// row in tunnels.json. Use StopTunnel to keep the row for later use.
func (a *App) CloseTunnel(id string) error {
	a.mu.Lock()
	t, ok := a.tunnels[id]
	if ok {
		delete(a.tunnels, id)
	}
	a.mu.Unlock()
	if !ok {
		return fmt.Errorf("no such tunnel")
	}
	// Outside the lock: the store has its own.
	a.removeTunnelDef(t)
	return a.closeListenerOf(t)
}

// ListTunnels returns every tunnel definition, running or stopped, in a stable
// order.
func (a *App) ListTunnels() []TunnelInfo {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]TunnelInfo, 0, len(a.tunnels))
	for _, t := range a.tunnels {
		out = append(out, tunnelInfo(t))
	}
	slices.SortFunc(out, func(x, y TunnelInfo) int {
		return cmp.Or(cmp.Compare(x.ProfileAddr, y.ProfileAddr), cmp.Compare(x.LocalPort, y.LocalPort),
			cmp.Compare(x.Name, y.Name), cmp.Compare(x.ID, y.ID))
	})
	return out
}

// profileAddrFor returns the server address of a session, or "" if it is gone.
func (a *App) profileAddrFor(sid string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if s, ok := a.sessions[sid]; ok {
		return s.Profile.Route()
	}
	return ""
}

// persistTunnel saves the definition. Without a store or a server address there is
// nowhere to save it.
func (a *App) persistTunnel(t *tunnel) error {
	if a.store == nil {
		return nil
	}
	a.mu.Lock()
	addr, def := t.profileAddr, sessionstore.TunnelDef{
		ID:          t.defID,
		ProfileAddr: t.profileAddr,
		Name:        t.Name,
		LocalPort:   t.LocalPort,
		RemoteHost:  t.RemoteHost,
		RemotePort:  t.RemotePort,
		Dynamic:     t.dynamic,
		Remote:      t.remote,
		BindAll:     t.bindAll,
		AutoStart:   t.autoStart,
	}
	a.mu.Unlock()
	if addr == "" {
		return nil
	}
	stored, err := a.store.PutTunnel(def)
	if err != nil {
		a.logErr("persist tunnel %s: %v", def.Name, err)
		return err
	}
	// Capture the allocated ID so future updates reference the same row.
	a.mu.Lock()
	t.defID = stored.ID
	a.mu.Unlock()
	return nil
}

// removeTunnelDef deletes t's persisted definition. Safe when defID is empty
// (the tunnel was never persisted) or the store is nil.
func (a *App) removeTunnelDef(t *tunnel) {
	if a.store == nil {
		return
	}
	a.mu.Lock()
	id, name := t.defID, t.Name
	a.mu.Unlock()
	if id == "" {
		return
	}
	if err := a.store.DeleteTunnelByDefID(id); err != nil {
		a.logErr("remove tunnel def %s (%s): %v", id, name, err)
	}
}

// tunnelOf makes the row of a stored definition, without a session.
func tunnelOf(def sessionstore.TunnelDef) *tunnel {
	return &tunnel{
		ID:          sessionstore.NewID(),
		Name:        def.Name,
		LocalPort:   def.LocalPort,
		RemoteHost:  def.RemoteHost,
		RemotePort:  def.RemotePort,
		dynamic:     def.Dynamic,
		remote:      def.Remote,
		bindAll:     def.BindAll,
		profileAddr: def.ProfileAddr,
		defID:       def.ID,
		autoStart:   def.AutoStart,
	}
}

// showSavedTunnels lists the stored tunnels before their servers are connected.
func (a *App) showSavedTunnels() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, def := range a.store.Tunnels() {
		t := tunnelOf(def)
		a.tunnels[t.ID] = t
	}
}

// autoStartTunnels gives session sid the stored tunnels of its server and starts those
// marked AutoStart.
func (a *App) autoStartTunnels(profileAddr, sid string) {
	if a.store == nil || profileAddr == "" {
		return
	}
	defs := a.store.TunnelsForProfile(profileAddr)
	if len(defs) == 0 {
		return
	}
	// One row per stored definition: orphaned ones are replaced by a fresh row, and
	// what another session to this server already holds stays with it.
	defIDs := make(map[string]bool, len(defs))
	for _, d := range defs {
		defIDs[d.ID] = true
	}
	held := map[string]bool{}
	a.mu.Lock()
	for id, t := range a.tunnels {
		switch {
		case t.defID == "" || !defIDs[t.defID]:
		case t.SessionID == "":
			delete(a.tunnels, id)
		default:
			held[t.defID] = true
		}
	}
	a.mu.Unlock()
	for _, def := range defs {
		if held[def.ID] {
			continue
		}
		t := tunnelOf(def)
		t.SessionID = sid
		a.mu.Lock()
		a.tunnels[t.ID] = t
		a.mu.Unlock()
		if def.AutoStart {
			if err := a.StartTunnel(t.ID); err != nil {
				a.logErr("auto-start %s: %v", t.Name, err)
			}
		}
	}
}
