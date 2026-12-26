package sshclient

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

// maxKeyFileBytes bounds what is read as a key; a real one is a few kilobytes.
const maxKeyFileBytes = 1 << 20

// CreateKey writes a new Ed25519 key pair in OpenSSH format, the private half to path
// and the public half to path.pub. An existing file is never replaced.
func CreateKey(path, passphrase, comment string) (err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	var block *pem.Block
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(priv, comment)
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, comment, []byte(passphrase))
	}
	if err != nil {
		return err
	}
	public, err := ssh.NewPublicKey(pub)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	// The public half goes first: a failure in between leaves nothing secret behind.
	if err := writeNew(path+".pub", []byte(AuthorizedLine(public, comment)+"\n"), false); err != nil {
		return err
	}
	if err := writeNew(path, pem.EncodeToMemory(block), true); err != nil {
		_ = os.Remove(path + ".pub")
		return err
	}
	return nil
}

// writeNew creates a file that must not exist yet, and leaves none behind on failure.
func writeNew(path string, data []byte, private bool) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	// Before the secret is in it.
	if private {
		err = makePrivate(f)
	}
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

// AuthorizedLine is the line of an authorized_keys file that admits key.
func AuthorizedLine(key ssh.PublicKey, comment string) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) + " " + comment
}

// PublicKeyOf returns the public half of a key file. No passphrase is needed, except by
// old encrypted PEM files, where the .pub file next to it has to answer.
func PublicKeyOf(path string) (ssh.PublicKey, error) {
	fail := func(err error) (ssh.PublicKey, error) { return nil, &KeyFileError{Path: path, Err: err} }
	data, err := readKeyFile(path)
	if err != nil {
		return fail(err)
	}
	if isPPK(data) {
		k, err := readPPK(data)
		if err != nil {
			return fail(err)
		}
		pub, err := ssh.ParsePublicKey(k.pub)
		if err != nil {
			return fail(err)
		}
		return pub, nil
	}
	// The user may have picked the .pub file itself.
	if !bytes.Contains(data, []byte("-----BEGIN")) {
		pub, err := parsePub(data)
		if bytes.Contains(data, []byte("BEGIN SSH2 PUBLIC KEY")) {
			return fail(errors.New("this is a public key as PuTTYgen saves it; choose the private key file"))
		}
		if err != nil {
			return fail(errors.New("this is not an SSH key file"))
		}
		return pub, nil
	}
	signer, err := ssh.ParsePrivateKey(data)
	if err == nil {
		return signer.PublicKey(), nil
	}
	var missing *ssh.PassphraseMissingError
	if !errors.As(err, &missing) {
		return fail(err)
	}
	if missing.PublicKey != nil {
		return missing.PublicKey, nil
	}
	if data, err = readKeyFile(path + ".pub"); err == nil {
		if pub, err := parsePub(data); err == nil {
			return pub, nil
		}
	}
	return fail(errors.New("the public half cannot be read without the passphrase, and there is no usable .pub file next to it"))
}

func parsePub(data []byte) (ssh.PublicKey, error) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return nil, err
	}
	if _, ok := pub.(*ssh.Certificate); ok {
		return nil, errors.New("a certificate, not a key")
	}
	return pub, nil
}

func readKeyFile(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxKeyFileBytes {
		return nil, fmt.Errorf("this is not an SSH key file")
	}
	return os.ReadFile(path)
}
