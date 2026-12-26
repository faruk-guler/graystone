package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"graystone/internal/sessionstore"
	"graystone/internal/sshclient"
)

// maxAuthAttempts bounds the prompts after a rejected password. OpenSSH allows six
// (MaxAuthTries) by default.
const maxAuthAttempts = 3

type cachedCred struct {
	user string
	pass string
	at   time.Time
}

func (a *App) promptAuth(question string, echo bool) (string, error) {
	ch := make(chan string, 1)
	a.mu.Lock()
	if a.pendingAuth != nil {
		a.mu.Unlock()
		return "", fmt.Errorf("another auth prompt is active")
	}
	a.pendingAuth = ch
	a.mu.Unlock()

	a.emit("auth:prompt", map[string]any{"question": question, "echo": echo})

	// No deadline: people step away, and CancelConnect or the next Connect releases the
	// slot.
	ans := <-ch
	a.clearAuthSlot(ch)
	return ans, nil
}

// clearAuthSlot releases the slot only if it still belongs to ch, not to a newer
// prompt.
func (a *App) clearAuthSlot(ch chan string) {
	a.mu.Lock()
	if a.pendingAuth == ch {
		a.pendingAuth = nil
	}
	a.mu.Unlock()
}

// noticeAuth writes a status line into the terminal, where the user is looking.
func (a *App) noticeAuth(text string) {
	a.log("%s", strings.Join(strings.Fields(text), " ")) // a server's text may have several lines
	a.emit("auth:notice", text)
}

// AuthAnswer delivers the user's response to the currently active auth prompt.
func (a *App) AuthAnswer(answer string) {
	a.mu.Lock()
	ch := a.pendingAuth
	a.mu.Unlock()
	if ch != nil {
		select {
		case ch <- answer:
		default:
		}
	}
}

// loginName returns the name to log in with: the known one, or what the user types. ""
// means that they gave up.
func (a *App) loginName(known string) string {
	if known = strings.TrimSpace(known); known != "" {
		return known
	}
	name, err := a.promptAuth("login as:", true)
	if err != nil {
		return ""
	}
	return name
}

// rememberedCred returns the login typed for addr a moment ago. With a user given it must
// be that user's.
func (a *App) rememberedCred(addr, user string) (cachedCred, bool) {
	a.mu.Lock()
	c, ok := a.pendingCreds[addr]
	a.mu.Unlock()
	return c, ok && time.Since(c.at) < 2*time.Minute && (user == "" || user == c.user)
}

// passwordOf asks for the password, and for the login name if prof has none. They are
// kept for two minutes, so that agreeing to a host key does not ask again.
func (a *App) passwordOf(prof sessionstore.Profile) (user, pass string) {
	if c, ok := a.rememberedCred(prof.Route(), prof.User); ok {
		return c.user, c.pass
	}
	u := a.loginName(prof.User)
	if u == "" {
		return "", ""
	}
	p, err := a.promptAuth(fmt.Sprintf("%s@%s's password:", u, prof.Host), false)
	// An empty answer is Ctrl+C or a bare Enter: give up.
	if err != nil || p == "" {
		return "", ""
	}
	a.mu.Lock()
	a.pendingCreds[prof.Route()] = cachedCred{user: u, pass: p, at: time.Now()}
	a.mu.Unlock()
	return u, p
}

// loginTry makes one attempt with what the user typed. Kind "auth" in its result means
// that another answer may help.
type loginTry func(sessionstore.Profile, sshclient.Credential) ConnectResult

// login asks what prof.Auth needs and hands it to try. A wrong password or passphrase is
// asked again, up to maxAuthAttempts times.
func (a *App) login(ctx context.Context, prof sessionstore.Profile, try loginTry) ConnectResult {
	if ctx.Err() != nil {
		return cancelled
	}
	route := prof.Route()
	var cred sshclient.Credential
	var question string
	secret, denied, answer := "password", "Access denied", &cred.Password
	switch prof.Auth {
	case sessionstore.AuthAgent:
		if prof.User = a.loginName(prof.User); prof.User == "" {
			return cancelled
		}
	case sessionstore.AuthKey:
		question = "key passphrase:"
		secret, denied, answer = "passphrase", "Access denied (key passphrase)", &cred.Passphrase
		if prof.User = a.loginName(prof.User); prof.User == "" {
			return cancelled
		}
		if sshclient.KeyNeedsPassphrase(prof.KeyPath) {
			pass, err := a.promptAuth(question, false)
			// Empty is Ctrl+C or a bare Enter, as with a password.
			if err != nil || pass == "" {
				return cancelled
			}
			*answer = pass
		}
	default:
		if prof.User, *answer = a.passwordOf(prof); prof.User == "" {
			a.log("connect cancelled: no credentials for %s", route)
			return cancelled
		}
		question = fmt.Sprintf("%s@%s's password:", prof.User, prof.Host)
	}
	prof.ID = prof.User + "@" + prof.Host
	prof.Name = prof.ID
	for attempt := 1; ; attempt++ {
		if ctx.Err() != nil {
			// A newer attempt owns the screen now.
			a.log("connect %s superseded", route)
			return cancelled
		}
		res := try(prof, cred)
		switch res.Kind {
		case "unknown_host", "host_key_mismatch", "legacy_crypto":
			// The remembered login stays: the retry after the user agrees must not ask
			// again.
			return res
		}
		a.clearCred(route)
		if res.Kind != "auth" {
			return res
		}
		if ctx.Err() != nil {
			return cancelled
		}
		if attempt == maxAuthAttempts {
			a.noticeAuth("Access denied: too many incorrect " + secret + "s.")
			return ConnectResult{Error: "too many incorrect " + secret + "s", Kind: "auth"}
		}
		a.noticeAuth(denied + ", please try again. (Ctrl+C gives up)")
		again, err := a.promptAuth(question, false)
		// Empty gives up rather than burning the remaining tries.
		if err != nil || again == "" {
			return cancelled
		}
		*answer = again
	}
}

func (a *App) clearCred(addr string) {
	a.mu.Lock()
	delete(a.pendingCreds, addr)
	a.mu.Unlock()
}

// cancelStaleAuth releases a login prompt an earlier attempt left waiting.
func (a *App) cancelStaleAuth() {
	a.mu.Lock()
	ch := a.pendingAuth
	a.pendingAuth = nil
	a.mu.Unlock()
	if ch == nil {
		return
	}
	select {
	case ch <- "":
	default:
		// An answer is already on its way.
	}
	// The blocked promptAuth takes the empty answer as a cancellation and its
	// Connect returns "cancelled"; tell the terminal to drop the prompt line too.
	a.emit("auth:cancel", "")
}
