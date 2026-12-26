package sshclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"graystone/internal/proxydial"
	"graystone/internal/sessionstore"
)

// InteractFunc asks the user one authentication question in the terminal and
// returns the answer. echo is true for visible prompts like a login name and
// false for secrets. It is the UI bridge for interactive (2FA/MFA) logins.
type InteractFunc func(question string, echo bool) (string, error)

// Credential holds secret inputs supplied at connect time. These values are
// never persisted to disk by Graystone.
type Credential struct {
	Password   string // used for AuthPassword
	Passphrase string // used to decrypt an encrypted private key
	// Proxy, when enabled, routes the initial TCP connection through an
	// outbound SOCKS5/HTTP proxy. Its Pass (if any) is supplied at connect time
	// and never persisted, matching the SSH password policy.
	Proxy proxydial.Config
	// Dial, when set, opens the connection instead of Proxy, for a server that is reached
	// through another one.
	Dial func(ctx context.Context, addr string) (net.Conn, error)
	// Interact lets a server with keyboard-interactive login (OTP, 2FA) ask the user, for
	// a key login also a password it wants on top of the key. Nil means nobody is there to
	// answer, and nothing of that is offered.
	Interact InteractFunc
	// Notify, when set, shows what the server says without asking anything, such as
	// "approve the login on your phone".
	Notify func(text string)
	// AllowLegacy permits the outdated algorithms when nothing modern is shared.
	// Set it only for a server the user has approved.
	AllowLegacy bool
	// OnLegacy, when set, is called when a connection falls back to them.
	OnLegacy func()

	// passwordSent records that the server has seen Password, so one mistyped
	// password is never counted twice against the account.
	passwordSent *bool
}

// tcpKeepAlivePeriod enables the OS-level keepalive on the bare socket. A
// half-dead link (cable pulled, NAT state dropped) is caught by the TCP stack
// even when the SSH probes below are parked behind a stuck mux.
const tcpKeepAlivePeriod = 30 * time.Second

// kbdIntColdRejectMarker is how x/crypto reports a server that refuses
// keyboard-interactive before asking anything. RFC 4252 allows that, but the library
// aborts the whole handshake, so Dial tries once more without the method.
const kbdIntColdRejectMarker = "unexpected message type 51 (expected 60)"

// handshakeTimeout bounds how long the server may take to complete the login
// once the TCP connection is up. The clock stops while the user is being asked
// something. A var so the tests do not have to wait it out.
var handshakeTimeout = 30 * time.Second

// DialTimeout bounds the TCP connection and the proxy negotiation.
const DialTimeout = 15 * time.Second

// LegacyNeededError reports a server that shares no modern algorithm with us.
// Connecting anyway needs the user's consent (Credential.AllowLegacy): the
// server's offer is not authenticated yet, so somebody on the path can fake it.
type LegacyNeededError struct {
	Addr string
	Err  error
}

func (e *LegacyNeededError) Error() string {
	return fmt.Sprintf("%s only offers outdated encryption: %v", e.Addr, e.Err)
}

func (e *LegacyNeededError) Unwrap() error { return e.Err }

// Dial is DialContext without a way to cancel.
func Dial(p sessionstore.Profile, cred Credential, kh *KnownHosts) (*ssh.Client, error) {
	return DialContext(context.Background(), p, cred, kh)
}

// DialContext establishes an SSH client for the profile using the given
// credential and TOFU known-hosts store. Cancelling ctx aborts the attempt; it
// has no effect on a client that was already returned.
func DialContext(ctx context.Context, p sessionstore.Profile, cred Credential, kh *KnownHosts) (*ssh.Client, error) {
	if kh == nil {
		return nil, fmt.Errorf("sshclient: known-hosts store is required (no insecure fallback)")
	}
	cred.passwordSent = new(bool)
	client, err := dialOnce(ctx, p, cred, kh, nil, true)
	// Only the cold keyboard-interactive rejection re-dials; every other
	// failure (bad password, host key, network) is reported as seen.
	if err != nil && cred.Interact != nil && p.Auth == sessionstore.AuthPassword &&
		strings.Contains(err.Error(), kbdIntColdRejectMarker) {
		if *cred.passwordSent {
			return nil, fmt.Errorf("sshclient: dial %s: unable to authenticate: the server refused the password", p.Route())
		}
		return dialOnce(ctx, p, cred, kh, nil, false)
	}
	if err == nil || ctx.Err() != nil {
		return client, err
	}
	var neg *ssh.AlgorithmNegotiationError
	negotiation := errors.As(err, &neg)
	if cred.AllowLegacy && (negotiation || errors.Is(err, io.EOF)) {
		// Some old servers hang up instead of answering, which arrives as EOF.
		// That is no proof of anything, so it only counts after consent.
		if cred.OnLegacy != nil {
			cred.OnLegacy()
		}
		return dialOnce(ctx, p, cred, kh, legacyTransportConfig(), true)
	}
	if negotiation {
		return nil, &LegacyNeededError{Addr: p.Route(), Err: neg}
	}
	return nil, err
}

// legacyKex, legacyCiphers and legacyMACs are the pre-OpenSSH-7.4 algorithms
// golang.org/x/crypto/ssh implements but leaves out of the client defaults.
var (
	legacyKex = []string{
		"diffie-hellman-group-exchange-sha256",
		"diffie-hellman-group14-sha256",
		"diffie-hellman-group14-sha1",
		"diffie-hellman-group-exchange-sha1",
		"diffie-hellman-group1-sha1",
	}
	legacyCiphers = []string{
		"aes256-ctr", "aes192-ctr", "aes128-ctr",
		"aes128-cbc", "3des-cbc",
	}
	legacyMACs = []string{
		"hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com",
		"hmac-sha2-256", "hmac-sha2-512", "hmac-sha1",
	}
)

// legacyTransportConfig is a fresh ssh.Config filled with the lists above.
// A function, not a shared value: the handshake writes the resolved lists back
// into the config copy it is handed, so every retry must get its own.
func legacyTransportConfig() *ssh.Config {
	return &ssh.Config{
		KeyExchanges: legacyKex,
		Ciphers:      legacyCiphers,
		MACs:         legacyMACs,
	}
}

// dialOnce connects and performs the SSH handshake. withKbdInt offers
// keyboard-interactive with a password login. transport, if not nil, replaces the
// algorithms (see DialContext).
func dialOnce(ctx context.Context, p sessionstore.Profile, cred Credential, kh *KnownHosts, transport *ssh.Config, withKbdInt bool) (*ssh.Client, error) {
	var nConn net.Conn
	if ask := cred.Interact; ask != nil {
		cred.Interact = func(question string, echo bool) (string, error) {
			_ = nConn.SetDeadline(time.Time{})
			defer func() { _ = nConn.SetDeadline(time.Now().Add(approvalTimeout)) }()
			return ask(question, echo)
		}
	}
	step := &secondStep{cred: cred, passwordQuestion: fmt.Sprintf("%s@%s's password:", p.User, p.Host)}
	var auth []ssh.AuthMethod
	var err error
	if p.Auth == sessionstore.AuthAgent {
		keys, done, err := agentSigners(ctx)
		if err != nil {
			return nil, err
		}
		defer done()
		for i, k := range keys {
			if s, ok := k.(ssh.AlgorithmSigner); ok {
				keys[i] = patientSigner{s, func() { _ = nConn.SetDeadline(time.Time{}) },
					func() { _ = nConn.SetDeadline(time.Now().Add(approvalTimeout)) }}
			}
		}
		auth = []ssh.AuthMethod{ssh.PublicKeys(keys...)}
	} else if auth, err = authMethods(p, cred, withKbdInt); err != nil {
		return nil, err
	}
	// The verdict on the host key is kept here because the library flattens it
	// into text, and the caller has to tell a new host from a changed key.
	var keyErr error
	cfg := &ssh.ClientConfig{
		User: p.User,
		Auth: auth,
		HostKeyCallback: func(_ string, remote net.Addr, key ssh.PublicKey) error {
			keyErr = kh.Verify(p.Route(), remote, key)
			return keyErr
		},
		HostKeyAlgorithms: kh.hostKeyAlgorithms(p.Route()),
	}
	if transport != nil {
		cfg.Config = *transport
	}
	if p.Auth == sessionstore.AuthKey || p.Auth == sessionstore.AuthAgent {
		cfg.AuthCallback = func(c *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
			if len(c.PartialSuccessMethods) > 0 {
				_ = nConn.SetDeadline(time.Now().Add(approvalTimeout))
			}
			return step.next(c)
		}
	}
	if cred.Dial != nil {
		nConn, err = cred.Dial(ctx, p.Addr())
	} else {
		nConn, err = cred.Proxy.DialContext(ctx, p.Addr(), DialTimeout)
	}
	if err != nil {
		return nil, fmt.Errorf("sshclient: dial %s: %w", p.Route(), err)
	}
	if tc, ok := nConn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(tcpKeepAlivePeriod)
	}
	stop := context.AfterFunc(ctx, func() { _ = nConn.Close() })
	_ = nConn.SetDeadline(time.Now().Add(handshakeTimeout))
	conn, chans, reqs, err := ssh.NewClientConn(nConn, p.Addr(), cfg)
	if !stop() {
		nConn.Close()
		return nil, fmt.Errorf("sshclient: dial %s: %w", p.Route(), ctx.Err())
	}
	if err != nil {
		nConn.Close()
		if keyErr != nil {
			return nil, keyErr
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return nil, fmt.Errorf("sshclient: dial %s: no answer from the server in time: %w", p.Route(), err)
		}
		if step.refused(err) {
			return nil, fmt.Errorf("sshclient: dial %s: %w (%v)", p.Route(), ErrSecondStep, err)
		}
		return nil, fmt.Errorf("sshclient: dial %s: %w", p.Route(), err)
	}
	_ = nConn.SetDeadline(time.Time{})
	return ssh.NewClient(conn, chans, reqs), nil
}

// AuthFailed reports whether the server rejected the credentials, the one failure worth
// asking for another password.
// x/crypto/ssh has no error type for it, so the message is matched. The TestAuthFailed*
// tests pin the wording against a real server.
func AuthFailed(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "unable to authenticate")
}

// TooManyKeys reports a server that hung up because the agent offered it more keys than it
// allows tries.
func TooManyKeys(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "too many authentication failures")
}

// authMethods builds the SSH auth method list for a password or key file.
// withKbdInt offers keyboard-interactive alongside a password login. What a server wants
// on top of a key is the business of secondStep.
func authMethods(p sessionstore.Profile, cred Credential, withKbdInt bool) ([]ssh.AuthMethod, error) {
	switch p.Auth {
	case sessionstore.AuthKey:
		if p.KeyPath == "" {
			return nil, fmt.Errorf("sshclient: key auth requires a key file path")
		}
		keyFile, err := os.ReadFile(p.KeyPath)
		if err != nil {
			return nil, &KeyFileError{Path: p.KeyPath, Err: fmt.Errorf("read: %w", err)}
		}
		// loadPrivateKey handles OpenSSH keys and PuTTY .ppk files, and tags the
		// failures a better passphrase could fix (see ErrWrongPassphrase).
		signer, err := loadPrivateKey(keyFile, cred.Passphrase, p.KeyPath)
		if err != nil {
			return nil, err
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	case sessionstore.AuthPassword, "":
		if cred.passwordSent == nil {
			cred.passwordSent = new(bool)
		}
		methods := []ssh.AuthMethod{ssh.PasswordCallback(func() (string, error) {
			*cred.passwordSent = true
			return cred.Password, nil
		})}
		// Only with somebody to answer: a failing callback aborts the handshake with an
		// error that AuthFailed does not recognise.
		if withKbdInt && cred.Interact != nil {
			methods = append(methods, ssh.KeyboardInteractive(answerChallenge(cred)))
		}
		return methods, nil
	default:
		return nil, fmt.Errorf("sshclient: unknown auth kind %q", p.Auth)
	}
}

// passwordQuestionRE matches the plain password box: "Password:", OpenSSH's
// "(root@host) Password: ", "root@host's password:", "Password for root@host:".
var passwordQuestionRE = regexp.MustCompile(`(?i)^(\([^)]*\)\s*)?(\S+'s\s+|(enter|your|login|unix|ssh|ldap)\s+)*password(\s+for\s+\S+)?\s*:?$`)

// isPasswordQuestion reports whether a keyboard-interactive prompt asks for the
// login password. Anything else ("One-time password", "New password", a token
// challenge) must reach the user instead.
func isPasswordQuestion(q string) bool {
	return passwordQuestionRE.MatchString(strings.TrimSpace(q))
}

// answerChallenge answers a single password question with the known password and passes
// every other question to cred.Interact.
func answerChallenge(cred Credential) ssh.KeyboardInteractiveChallenge {
	return func(name, instruction string, questions []string, echos []bool) ([]string, error) {
		text := strings.TrimSpace(instruction)
		// Without a wording of its own, the first question gets the instruction.
		if text != "" && cred.Notify != nil && (len(questions) == 0 || strings.TrimSpace(questions[0]) != "") {
			cred.Notify(text)
		}
		answers := make([]string, len(questions))
		for i, q := range questions {
			echo := i < len(echos) && echos[i]
			// Once only: asked again, the server refused it or wants something else.
			if cred.Password != "" && !*cred.passwordSent && len(questions) == 1 && isPasswordQuestion(q) {
				answers[i] = cred.Password
				*cred.passwordSent = true
				continue
			}
			question := strings.TrimSpace(q)
			if question == "" {
				question = text
			}
			if question == "" {
				question = strings.TrimSpace(name + " answer:")
			}
			ans, err := cred.Interact(question, echo)
			if err != nil {
				return nil, err
			}
			answers[i] = ans
		}
		return answers, nil
	}
}
