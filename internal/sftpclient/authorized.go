package sftpclient

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"

	"golang.org/x/crypto/ssh"
)

// maxAuthorizedKeys bounds the authorized_keys file that is read and added to.
const maxAuthorizedKeys = 1 << 20

// AuthorizeKey adds a line to ~/.ssh/authorized_keys of the logged-in user, creating
// folder and file as sshd wants them. It reports false when the key is there already.
// What the file holds is only added to, never rewritten.
func (c *Client) AuthorizeKey(key ssh.PublicKey, line string) (added bool, err error) {
	// Not Home(), whose "/" for a server without an answer would be the wrong place.
	home, err := c.sftp.Getwd()
	if err != nil || home == "" {
		return false, fmt.Errorf("sftpclient: the server does not name the home directory: %w", err)
	}
	return c.authorizeIn(joinRemote(home, ".ssh"), key, line)
}

func (c *Client) authorizeIn(dir string, key ssh.PublicKey, line string) (bool, error) {
	if _, err := c.sftp.Stat(dir); errors.Is(err, os.ErrNotExist) {
		if err := c.Mkdir(dir); err != nil {
			return false, err
		}
		if err := c.Chmod(dir, 0o700); err != nil {
			return false, err
		}
	} else if err != nil {
		return false, fmt.Errorf("sftpclient: stat %s: %w", dir, err)
	}

	p := joinRemote(dir, "authorized_keys")
	old, err := c.ReadFile(p, maxAuthorizedKeys)
	if errors.Is(err, os.ErrNotExist) {
		if err := c.Touch(p); err != nil {
			return false, err
		}
		if err := c.Chmod(p, 0o600); err != nil {
			return false, err
		}
	} else if err != nil {
		return false, err
	}
	if holdsKey(old, key) {
		return false, nil
	}
	text := line + "\n"
	if len(old) > 0 && old[len(old)-1] != '\n' {
		text = "\n" + text
	}
	if err := c.appendAt(p, int64(len(old)), text); err != nil {
		return false, fmt.Errorf("sftpclient: add to %s: %w", p, err)
	}
	// A full disk or quota may only show here, and "added" has to be true.
	now, err := c.ReadFile(p, maxAuthorizedKeys+int64(len(text)))
	if err != nil {
		return false, err
	}
	if !holdsKey(now, key) {
		return false, fmt.Errorf("sftpclient: %s does not hold the key after writing it", p)
	}
	return true, nil
}

// appendAt names the position and asks for append mode, because servers differ in which
// of the two they heed.
func (c *Client) appendAt(p string, size int64, text string) error {
	f, err := c.sftp.OpenFile(p, os.O_WRONLY|os.O_APPEND)
	if err != nil {
		return err
	}
	if _, err = f.Seek(size, io.SeekStart); err == nil {
		_, err = f.Write([]byte(text))
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// holdsKey looks for key in an authorized_keys file, whatever options or comment it has.
func holdsKey(file []byte, key ssh.PublicKey) bool {
	want := key.Marshal()
	for _, l := range bytes.Split(file, []byte("\n")) {
		// Marked as an authority, the key signs others and does not log in itself.
		if k, _, opts, _, err := ssh.ParseAuthorizedKey(l); err == nil && bytes.Equal(k.Marshal(), want) && !slices.Contains(opts, "cert-authority") {
			return true
		}
	}
	return false
}
