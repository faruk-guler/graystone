package main

import (
	"encoding/base64"
	"fmt"
	"net"
	"path"
	"strings"
	"time"

	"graystone/internal/app"
	"graystone/internal/follow"
	"graystone/internal/sessionstore"
	"graystone/internal/sftpclient"
	"graystone/internal/transfer"
)

type appSession struct {
	ID        string
	Ctrl      *app.Controller
	Profile   sessionstore.Profile
	FilesPath string // the folder the file pane shows
	// shell is where the terminal stands, which the pane may have moved away from.
	shell  follow.Shell
	cancel func()
	via    *jumpLease // the jump server the session goes through
	queue  *transfer.TransferQueue
	// attached records that the UI is receiving the terminal output.
	attached bool
}

// heldQueue holds the transfers of a lost connection until its server is connected again.
type heldQueue struct {
	sid, user, route string
	queue            *transfer.TransferQueue
}

// holdTransfers keeps the unfinished transfers of a session whose connection is lost.
func (a *App) holdTransfers(s *appSession) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if s.queue == nil {
		return
	}
	s.queue.SetOnProgress(nil)
	if s.queue.Hold() {
		a.held = append(a.held, heldQueue{s.ID, s.Profile.User, s.Profile.Route(), s.queue})
	}
}

// takeHeld removes and returns the first held queue that matches, or nil.
func (a *App) takeHeld(match func(heldQueue) bool) *transfer.TransferQueue {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i, h := range a.held {
		if match(h) {
			a.held = append(a.held[:i], a.held[i+1:]...)
			return h.queue
		}
	}
	return nil
}

// continueTransfers gives a new session what an earlier connection to its server left.
func (a *App) continueTransfers(s *appSession) {
	q := a.takeHeld(func(h heldQueue) bool { return h.user == s.Profile.User && h.route == s.Profile.Route() })
	if q == nil {
		return
	}
	a.bindQueue(q, s)
	a.mu.Lock()
	s.queue = q
	a.mu.Unlock()
	go func() {
		sc, err := s.Ctrl.SFTP()
		if err != nil {
			a.logErr("the interrupted transfers wait, no SFTP: %v", err)
			return
		}
		q.Continue(sc.Raw())
		a.log("continuing the interrupted transfers")
	}()
}

// ForgetTransfers gives up what the lost connection sid left unfinished.
func (a *App) ForgetTransfers(sid string) {
	if q := a.takeHeld(func(h heldQueue) bool { return h.sid == sid }); q != nil {
		for _, it := range q.GetItems() {
			q.CancelItem(it.ID)
		}
	}
}

// AttachSession starts the flow of a session's terminal output to the UI. The UI
// calls it once it listens for "pty:<sid>"; what the server printed before that
// is delivered first.
func (a *App) AttachSession(sid string) {
	a.mu.Lock()
	s, ok := a.sessions[sid]
	if !ok || s.attached {
		a.mu.Unlock()
		return
	}
	s.attached = true
	a.mu.Unlock()
	cancel := s.Ctrl.SubscribeRaw(func(b []byte) {
		// Base64, because a chunk may end in the middle of a character and a Go
		// string would reach the UI with the broken halves already replaced.
		a.emit("pty:"+sid, base64.StdEncoding.EncodeToString(b))
	})
	a.mu.Lock()
	s.cancel = cancel
	a.mu.Unlock()
}

// CloseSession tears down one SSH session and its transfer queue. Its tunnels move
// to another open session to the same server; without one the rows stay as
// orphans, which the next connection to that server picks up (autoStartTunnels).
func (a *App) CloseSession(sid string) { a.closeSession(sid, 0) }

// closeSession is CloseSession that keeps the jump server connected for linger.
func (a *App) closeSession(sid string, linger time.Duration) {
	a.mu.Lock()
	s, ok := a.sessions[sid]
	var unsubscribe func()
	heir := ""
	if ok {
		unsubscribe = s.cancel
		delete(a.sessions, sid)
		for i, id := range a.order {
			if id == sid {
				a.order = append(a.order[:i], a.order[i+1:]...)
				break
			}
		}
		for _, id := range a.order {
			if o := a.sessions[id]; o != nil && o.Profile.Route() == s.Profile.Route() {
				heir = id
				break
			}
		}
	}
	var listeners []net.Listener
	var restart []string
	for _, t := range a.tunnels {
		if t.SessionID != sid {
			continue
		}
		t.SessionID = heir
		if t.running() {
			listeners = append(listeners, t.listener)
			t.listener = nil
			restart = append(restart, t.ID)
		}
	}
	a.mu.Unlock()
	// The connection goes first: with it gone, closing a port on the server no
	// longer waits for an answer a dead link would never deliver.
	if ok {
		if unsubscribe != nil {
			unsubscribe()
		}
		_ = s.Ctrl.Close()
		s.via.release(linger)
		a.log("closed session %s", sid)
	}
	for _, ln := range listeners {
		_ = closeListener(ln)
	}
	if heir != "" && len(restart) > 0 {
		go a.moveTunnels(restart)
	}
}

// SessionInfo is a UI-friendly summary of one session.
type SessionInfo struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Host      string `json:"host"`
	User      string `json:"user"`
	State     string `json:"state"`
	FilesPath string `json:"filesPath"`
}

// ListSessions returns all live sessions in creation order.
func (a *App) ListSessions() []SessionInfo {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]SessionInfo, 0, len(a.order))
	for _, id := range a.order {
		s, ok := a.sessions[id]
		if !ok {
			continue
		}
		out = append(out, SessionInfo{ID: s.ID, Name: s.Profile.Name, Host: s.Profile.Route(), User: s.Profile.User, State: s.Ctrl.State().String(), FilesPath: s.FilesPath})
	}
	return out
}

// WriteInput forwards raw keystrokes to the remote PTY.
func (a *App) WriteInput(sid, data string) error {
	ctrl, err := a.controllerFor(sid)
	if err != nil {
		return err
	}
	return ctrl.WriteInput([]byte(data))
}

// ResizeSession updates the PTY window size.
func (a *App) ResizeSession(sid string, cols, rows int) {
	a.mu.Lock()
	s, ok := a.sessions[sid]
	a.mu.Unlock()
	if ok {
		s.Ctrl.Resize(cols, rows)
	}
}

// FollowCwd takes one submitted shell command line and returns the directory it
// moved the shell to, or "" when it did not, or when that cannot be told. The line
// is never logged: it may hold a secret.
func (a *App) FollowCwd(sid, line string) string {
	a.mu.Lock()
	s, ok := a.sessions[sid]
	var before follow.Shell
	if ok {
		before = s.shell
	}
	a.mu.Unlock()
	if !ok {
		return ""
	}
	// In "mkdir x && cd x" the directory appears only while the line runs.
	var deadline time.Time
	if strings.ContainsAny(line, ";&|") {
		deadline = time.Now().Add(3 * time.Second)
	}
	after, moved := before.After(line, func(p string) bool {
		sc, err := s.Ctrl.SFTP()
		if err != nil {
			return false
		}
		for {
			fi, err := sc.Stat(p)
			if err == nil {
				return fi.IsDir
			}
			if !time.Now().Before(deadline) {
				return false
			}
			time.Sleep(150 * time.Millisecond)
		}
	})
	a.mu.Lock()
	if s.shell != before {
		// The shell reported its directory itself meanwhile, which beats our reading.
		moved = false
	} else {
		s.shell = after
	}
	a.mu.Unlock()
	if !moved {
		return ""
	}
	return after.Cwd
}

// ShellCwd returns where the shell stands, or "" when that cannot be told.
func (a *App) ShellCwd(sid string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if s, ok := a.sessions[sid]; ok {
		return s.shell.Cwd
	}
	return ""
}

// SetShellCwd records the directory the shell itself reported (OSC 7), which beats
// anything read from the typed lines.
func (a *App) SetShellCwd(sid, p string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if s, ok := a.sessions[sid]; ok && path.IsAbs(p) && s.shell.Cwd != p {
		s.shell.Prev, s.shell.Cwd = s.shell.Cwd, p
	}
}

func (a *App) controllerFor(sid string) (*app.Controller, error) {
	a.mu.Lock()
	s, ok := a.sessions[sid]
	a.mu.Unlock()
	if !ok || s.Ctrl == nil {
		return nil, fmt.Errorf("no session %s", sid)
	}
	return s.Ctrl, nil
}

func (a *App) sftpFor(sid string) (*sftpclient.Client, error) {
	a.mu.Lock()
	s, ok := a.sessions[sid]
	a.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("no session %s", sid)
	}
	return s.Ctrl.SFTP()
}
