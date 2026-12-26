// Package sshclient provides SSH connection establishment, authentication,
// trust-on-first-use host key verification, and interactive PTY sessions for
// Graystone.
package sshclient

import (
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"

	"graystone/internal/sessionstore"
)

// HostKeyMismatchError is returned when a server presents a different host key
// than the one recorded during trust-on-first-use enrollment.
type HostKeyMismatchError struct {
	Addr       string
	Expected   string
	Actual     string
	ActualType string
}

func (e *HostKeyMismatchError) Error() string {
	return fmt.Sprintf("sshclient: host key mismatch for %s: recorded %s but server presented %s (%s)",
		e.Addr, e.Expected, e.Actual, e.ActualType)
}

// UnknownHostError is returned in Interactive mode for a host key never seen before. If
// the user approves the fingerprint, call Trust and connect again.
type UnknownHostError struct {
	Addr        string
	Fingerprint string
	KeyType     string
}

func (e *UnknownHostError) Error() string {
	return fmt.Sprintf("sshclient: unknown host %s (fingerprint %s %s)", e.Addr, e.KeyType, e.Fingerprint)
}

// entrySep joins an address and the host key type into one map key. Addresses
// already contain ":", so the separator cannot collide with them.
const entrySep = "#"

// entryKey names one trusted key of one host: "addr#ssh-ed25519".
func entryKey(addr, keyType string) string { return addr + entrySep + keyType }

// splitEntryKey breaks an entry key back into its parts.
func splitEntryKey(k string) (addr, keyType string) {
	i := strings.LastIndex(k, entrySep)
	if i < 0 {
		return k, ""
	}
	return k[:i], k[i+len(entrySep):]
}

// KnownHosts stores server fingerprints on first use (TOFU); later connections must
// match. When Interactive is true, an unknown host needs an explicit Trust first.
// Keys are stored per address and key type, as OpenSSH does: a server may have several
// and offer another one after a restart.
type KnownHosts struct {
	mu    sync.Mutex
	path  string
	hosts map[string]string // "addr#keyType" -> sha256 fingerprint
	// legacy holds records of older versions, which stored one fingerprint per address
	// without a key type. A record is converted at the first connection that matches
	// it.
	legacy map[string]string // addr -> sha256 fingerprint
	// OnNewHost, when set, is called with the addr of a host being enrolled.
	OnNewHost func(addr string)
	// Interactive makes first-time connections return UnknownHostError instead
	// of silently enrolling the key. The UI is expected to prompt the user and
	// call Trust on approval.
	Interactive bool
	// pending holds the last failure per address and key type. The ssh library wraps
	// the error, so the caller gets it from here, and Trust checks the approved
	// fingerprint against it.
	pending map[string]error
}

// NewKnownHosts returns a TOFU store backed by known_hosts.json inside dir.
func NewKnownHosts(dir string) *KnownHosts {
	return &KnownHosts{
		path:    filepath.Join(dir, "known_hosts.json"),
		hosts:   map[string]string{},
		legacy:  map[string]string{},
		pending: map[string]error{},
	}
}

// Load reads the recorded fingerprints. A missing file is treated as empty.
func (k *KnownHosts) Load() error {
	k.mu.Lock()
	defer k.mu.Unlock()

	data, err := os.ReadFile(k.path)
	if err != nil {
		if os.IsNotExist(err) {
			k.hosts = map[string]string{}
			k.legacy = map[string]string{}
			return nil
		}
		return err
	}
	m := map[string]string{}
	if len(trimWS(data)) > 0 {
		if err := json.Unmarshal(data, &m); err != nil {
			// Otherwise the next save would overwrite every key the user confirmed, and
			// prompts about known hosts would hide a real key change.
			if moved := sessionstore.Quarantine(k.path); moved != "" {
				err = fmt.Errorf("%w (moved aside to %s)", err, moved)
			}
			return fmt.Errorf("sshclient: parse %s: %w", k.path, err)
		}
	}
	// Records written before keys became per-type carry a bare address. Keep
	// them in a side map instead of guessing a key type: a wrong guess would
	// either reject a good host or silently widen its trust.
	hosts := make(map[string]string, len(m))
	legacy := make(map[string]string)
	for key, fp := range m {
		addr, kt := splitEntryKey(key)
		if kt == "" {
			legacy[addr] = fp
			continue
		}
		hosts[key] = fp
	}
	k.hosts = hosts
	k.legacy = legacy
	return nil
}

func (k *KnownHosts) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(k.path), 0o700); err != nil {
		return err
	}
	return sessionstore.WriteAtomic(k.path, k.marshalLocked())
}

// marshalLocked renders the store as it is written. Records of the old format stay
// in the file until a handshake or an explicit Trust converts them, or the first
// save would forget every other server.
func (k *KnownHosts) marshalLocked() []byte {
	all := maps.Clone(k.hosts)
	if all == nil {
		all = map[string]string{}
	}
	maps.Copy(all, k.legacy)
	data, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		// A map of two strings cannot fail to marshal; return a valid empty
		// object rather than a half-written file.
		return []byte("{}")
	}
	return data
}

// Verify checks a host key. The first key of an address is stored, or in Interactive
// mode reported as UnknownHostError. A changed key, or a new type for a known address,
// is never stored silently.
func (k *KnownHosts) Verify(addr string, remote net.Addr, key ssh.PublicKey) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.verifyLocked(addr, key)
}

// verifyLocked is the TOFU core with the store lock held: every branch both
// reads and mutates the maps, so unlocking to record a pending result would
// let two handshakes interleave and trust a key the user never saw.
func (k *KnownHosts) verifyLocked(addr string, key ssh.PublicKey) error {
	fp := ssh.FingerprintSHA256(key)
	kt := key.Type()

	if k.pending == nil {
		k.pending = map[string]error{}
	}
	if k.legacy == nil {
		k.legacy = map[string]string{}
	}
	ek := entryKey(addr, kt)
	if stored, seen := k.hosts[ek]; seen {
		if stored == fp {
			k.clearPendingLocked(addr)
			return nil
		}
		err := &HostKeyMismatchError{Addr: addr, Expected: stored, Actual: fp, ActualType: kt}
		k.pending[ek] = err
		return err
	}
	// A fingerprint the store already knows for this address under no type -
	// a record written before keys became per-type - is the same host on a
	// second algorithm: promote it instead of alarming the user twice.
	if legacyFP, ok := k.legacy[addr]; ok {
		if legacyFP == fp {
			k.hosts[ek] = fp
			delete(k.legacy, addr)
			return k.saveLocked()
		}
		// The old record does not match what is presented now. That is the
		// mismatch the user must see, not a brand-new host the UI would offer
		// to trust blind.
		err := &HostKeyMismatchError{Addr: addr, Expected: legacyFP, Actual: fp, ActualType: kt}
		k.pending[ek] = err
		return err
	}
	if k.Interactive {
		// We ask for the recorded key types first (hostKeyAlgorithms), so another
		// type means the server no longer has the key the user trusted.
		if known := k.typesLocked(addr); len(known) > 0 {
			err := &HostKeyMismatchError{Addr: addr, Expected: known[0] + " " + k.hosts[entryKey(addr, known[0])], Actual: fp, ActualType: kt}
			k.pending[ek] = err
			return err
		}
		err := &UnknownHostError{Addr: addr, Fingerprint: fp, KeyType: kt}
		k.pending[ek] = err
		return err
	}
	k.hosts[ek] = fp
	if err := k.saveLocked(); err != nil {
		return err
	}
	if k.OnNewHost != nil {
		k.OnNewHost(addr)
	}
	return nil
}

// typesLocked lists the key types recorded for addr, in a stable order.
func (k *KnownHosts) typesLocked(addr string) []string {
	var types []string
	for key := range k.hosts {
		if a, kt := splitEntryKey(key); a == addr {
			types = append(types, kt)
		}
	}
	sort.Strings(types)
	return types
}

func (k *KnownHosts) clearPendingLocked(addr string) {
	for key := range k.pending {
		if a, _ := splitEntryKey(key); a == addr {
			delete(k.pending, key)
		}
	}
}

// hostKeyAlgorithms orders the host key algorithms for addr so the server is
// asked for a key we can check before any other. nil means the library default.
func (k *KnownHosts) hostKeyAlgorithms(addr string) []string {
	k.mu.Lock()
	types := k.typesLocked(addr)
	k.mu.Unlock()
	if len(types) == 0 {
		return nil
	}
	var algos []string
	add := func(list ...string) {
		for _, a := range list {
			if !slices.Contains(algos, a) {
				algos = append(algos, a)
			}
		}
	}
	for _, t := range types {
		if t == ssh.KeyAlgoRSA {
			// One RSA key serves all three signature algorithms.
			add(ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512)
		}
		add(t)
	}
	add(ssh.SupportedAlgorithms().HostKeys...)
	add(ssh.InsecureAlgorithms().HostKeys...)
	return algos
}

// Snapshot returns a copy of the stored keys ("addr#type" to fingerprint), for the
// tests.
func (k *KnownHosts) Snapshot() map[string]string {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := make(map[string]string, len(k.hosts))
	for addr, fp := range k.hosts {
		out[addr] = fp
	}
	return out
}

// PendingError returns what the last handshake for addr recorded, an unknown host or a
// changed key, or nil.
func (k *KnownHosts) PendingError(addr string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	for key, err := range k.pending {
		kaddr, _ := splitEntryKey(key)
		if kaddr == addr {
			return err
		}
	}
	return nil
}

// Trust stores the fingerprint for addr, replacing a changed key. It must be the one
// the last failed attempt saw.
func (k *KnownHosts) Trust(addr, fingerprint string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.pending == nil {
		k.pending = map[string]error{}
	}
	matched, changed := false, false
	trusted := map[string]string{}
	for key, err := range k.pending {
		kaddr, kt := splitEntryKey(key)
		if kaddr != addr {
			continue
		}
		switch e := err.(type) {
		case *UnknownHostError:
			if e.Fingerprint != fingerprint {
				continue
			}
		case *HostKeyMismatchError:
			if e.Actual != fingerprint {
				continue
			}
			changed = true
		default:
			continue
		}
		trusted[entryKey(addr, kt)] = fingerprint
		matched = true
	}
	if !matched {
		return fmt.Errorf("sshclient: no pending fingerprint for %s (or mismatch)", addr)
	}
	if changed {
		// The old key is gone from the server, whatever its type was.
		for _, kt := range k.typesLocked(addr) {
			delete(k.hosts, entryKey(addr, kt))
		}
	}
	for key, fp := range trusted {
		k.hosts[key] = fp
	}
	k.clearPendingLocked(addr)
	delete(k.legacy, addr)
	return k.saveLocked()
}

func trimWS(b []byte) []byte {
	start, end := 0, len(b)
	for start < end && isSpace(b[start]) {
		start++
	}
	for end > start && isSpace(b[end-1]) {
		end--
	}
	return b[start:end]
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}
