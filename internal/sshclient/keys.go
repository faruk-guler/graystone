package sshclient

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"

	"golang.org/x/crypto/ssh"
)

// ErrWrongPassphrase marks the one key failure worth asking about again: the file is
// fine, the passphrase did not open it.
var ErrWrongPassphrase = errors.New("wrong key passphrase")

// KeyFileError names the file a key could not be loaded from, so the terminal
// can point at the broken profile entry instead of an anonymous parse failure.
type KeyFileError struct {
	Path string
	Err  error
}

func (e *KeyFileError) Error() string {
	return fmt.Sprintf("sshclient: cannot use key %s: %v", e.Path, e.Err)
}

func (e *KeyFileError) Unwrap() error { return e.Err }

// KeyNeedsPassphrase reports whether a passphrase is what keeps the key file at path from
// being used. For a file that is missing or broken it is not.
func KeyNeedsPassphrase(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	_, err = loadPrivateKey(data, "", path)
	return errors.Is(err, ErrWrongPassphrase)
}

// loadPrivateKey reads PEM, OpenSSH and PuTTY (.ppk v2 and v3) key files. Failures are
// KeyFileErrors; those a better passphrase could fix also match ErrWrongPassphrase.
func loadPrivateKey(data []byte, passphrase, path string) (ssh.Signer, error) {
	if isPPK(data) {
		signer, err := parsePPK(data, passphrase)
		if err != nil {
			return nil, &KeyFileError{Path: path, Err: err}
		}
		return signer, nil
	}

	// Without the passphrase first: one typed for a key that has none does no harm.
	signer, err := ssh.ParsePrivateKey(data)
	var missing *ssh.PassphraseMissingError
	if errors.As(err, &missing) {
		if passphrase == "" {
			err = fmt.Errorf("%w: the key is passphrase protected, no passphrase was given", ErrWrongPassphrase)
		} else if signer, err = ssh.ParsePrivateKeyWithPassphrase(data, []byte(passphrase)); errors.Is(err, x509.IncorrectPasswordError) {
			err = fmt.Errorf("%w: %v", ErrWrongPassphrase, err)
		}
	}
	if err != nil {
		return nil, &KeyFileError{Path: path, Err: err}
	}
	return signer, nil
}
