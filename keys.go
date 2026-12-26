package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"graystone/internal/sshclient"
)

// NewKeyPath suggests where a new key goes: ~/.ssh/id_ed25519, or the next free name.
func (a *App) NewKeyPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return freeKeyPath(filepath.Join(home, ".ssh", "id_ed25519"))
}

func freeKeyPath(base string) string {
	free := func(p string) bool {
		_, err := os.Lstat(p)
		return errors.Is(err, os.ErrNotExist)
	}
	for i := 1; i < 100; i++ {
		p := base
		if i > 1 {
			p = fmt.Sprintf("%s_%d", base, i)
		}
		if free(p) && free(p+".pub") {
			return p
		}
	}
	return ""
}

// CreateKey makes a new key pair at p, with the public half in p.pub.
func (a *App) CreateKey(p, passphrase string) error {
	p = strings.TrimSpace(p)
	if !filepath.IsAbs(p) {
		return errors.New("give the full path of the new key file")
	}
	if strings.EqualFold(filepath.Ext(p), ".pub") {
		return errors.New("name the private key file; the .pub file is made next to it")
	}
	err := sshclient.CreateKey(p, passphrase, keyComment())
	if errors.Is(err, os.ErrExist) {
		return errors.New("there is already a file with this name; an existing key is never replaced")
	}
	if err == nil {
		a.log("created SSH key %s", p)
	}
	return err
}

// AddKeyToServer lets the key file at p log in as the user of session sid. It returns
// false when the server knew the key already.
func (a *App) AddKeyToServer(sid, p string) (bool, error) {
	key, err := sshclient.PublicKeyOf(p)
	if err != nil {
		return false, err
	}
	sc, err := a.sftpFor(sid)
	if err != nil {
		return false, err
	}
	added, err := sc.AuthorizeKey(key, sshclient.AuthorizedLine(key, keyComment()))
	if added {
		a.log("added the public half of %s to authorized_keys (%s)", p, sid)
	}
	return added, err
}

// keyComment tells the key apart in authorized_keys. It leaves out the names of this
// computer and its user, which the server has no need to know.
func keyComment() string { return "graystone-" + time.Now().Format("2006-01-02") }
