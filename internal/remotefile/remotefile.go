// Package remotefile replaces a file on an SFTP server without ever putting the
// existing one at risk: the new bytes go to a temporary sibling, which takes the
// destination's place only once it is complete.
package remotefile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"unicode/utf8"

	"github.com/pkg/sftp"
)

// maxNameBytes is the longest file name common file systems accept.
const maxNameBytes = 255

// PartName returns a unique temporary name that sits next to base.
func PartName(base string) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	suffix := "." + hex.EncodeToString(b[:]) + ".part"
	if limit := maxNameBytes - len(suffix); len(base) > limit {
		base = base[:limit]
		for base != "" && !utf8.ValidString(base) {
			base = base[:len(base)-1]
		}
	}
	return base + suffix
}

// Replacement is one pending replacement of a remote file.
type Replacement struct {
	// Part is where the caller writes the new contents.
	Part string
	// InPlace reports that Part is the destination itself, because a temporary
	// sibling could not be created or could not be given the same owner. Such a
	// write is not atomic, but Discard still never deletes the file.
	InPlace bool

	client   *sftp.Client
	target   string
	existing os.FileInfo
}

// Begin prepares the replacement of dest. A symbolic link is followed, so the
// file it points at is replaced and the link survives.
func Begin(c *sftp.Client, dest string) (*Replacement, error) {
	r := &Replacement{client: c, target: dest}
	if fi, err := c.Lstat(dest); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		if real, rerr := c.RealPath(dest); rerr == nil && real != "" {
			r.target = real
		}
	}
	fi, err := c.Stat(r.target)
	switch {
	case err == nil && fi.IsDir():
		return nil, fmt.Errorf("%s is a directory", dest)
	case err == nil:
		r.existing = fi
	case !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("stat %s: %w", dest, err)
	}
	r.Part = path.Join(path.Dir(r.target), PartName(path.Base(r.target)))
	f, err := c.OpenFile(r.Part, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		if r.existing != nil && errors.Is(err, os.ErrPermission) {
			// The file may be writable in a directory that is not.
			return r.inPlace(), nil
		}
		return nil, fmt.Errorf("create %s: %w", r.Part, err)
	}
	if err := f.Close(); err != nil {
		_ = c.Remove(r.Part)
		return nil, fmt.Errorf("create %s: %w", r.Part, err)
	}
	if r.existing != nil && !r.adoptOwner() {
		_ = c.Remove(r.Part)
		return r.inPlace(), nil
	}
	return r, nil
}

func (r *Replacement) inPlace() *Replacement {
	r.Part, r.InPlace = r.target, true
	return r
}

// adoptOwner gives the temporary file the owner of the file it will replace. It
// stays private until Commit, so replacing a 0600 file never exposes it.
func (r *Replacement) adoptOwner() bool {
	part, err := r.client.Stat(r.Part)
	if err != nil {
		return false
	}
	want, ok1 := r.existing.Sys().(*sftp.FileStat)
	have, ok2 := part.Sys().(*sftp.FileStat)
	if ok1 && ok2 && (want.UID != have.UID || want.GID != have.GID) {
		if r.client.Chown(r.Part, int(want.UID), int(want.GID)) != nil {
			return false
		}
	}
	return r.client.Chmod(r.Part, 0o600) == nil
}

// Rebind continues the replacement over a new SFTP session, for when the old one
// died underneath it.
func (r *Replacement) Rebind(c *sftp.Client) { r.client = c }

// Commit moves the finished file into place.
func (r *Replacement) Commit() error {
	if r.InPlace {
		return nil
	}
	if r.existing != nil {
		if err := r.client.Chmod(r.Part, r.existing.Mode()); err != nil {
			return fmt.Errorf("restore permissions: %w", err)
		}
	}
	err := r.client.PosixRename(r.Part, r.target)
	if err == nil {
		return nil
	}
	// Servers without the OpenSSH extension refuse to rename over a file.
	if _, serr := r.client.Lstat(r.target); serr != nil {
		if errors.Is(serr, os.ErrNotExist) {
			return r.client.Rename(r.Part, r.target)
		}
		return fmt.Errorf("replace %s: %w", r.target, err)
	}
	backup := path.Join(path.Dir(r.target), PartName(path.Base(r.target)))
	if berr := r.client.Rename(r.target, backup); berr != nil {
		return fmt.Errorf("replace %s: %w", r.target, berr)
	}
	if rerr := r.client.Rename(r.Part, r.target); rerr != nil {
		if uerr := r.client.Rename(backup, r.target); uerr != nil {
			return fmt.Errorf("replace %s: %w (the original is kept as %s)", r.target, rerr, backup)
		}
		return fmt.Errorf("replace %s: %w", r.target, rerr)
	}
	_ = r.client.Remove(backup)
	return nil
}

// Discard drops the temporary file. The destination is never touched.
func (r *Replacement) Discard() {
	if !r.InPlace {
		_ = r.client.Remove(r.Part)
	}
}

// Write replaces dest with data.
func Write(c *sftp.Client, dest string, data []byte) error {
	r, err := Begin(c, dest)
	if err != nil {
		return err
	}
	if err := r.write(data); err != nil {
		r.Discard()
		return err
	}
	if err := r.Commit(); err != nil {
		r.Discard()
		return err
	}
	return nil
}

func (r *Replacement) write(data []byte) error {
	// No O_TRUNC: an in-place write must not empty the file before it starts.
	f, err := r.client.OpenFile(r.Part, os.O_WRONLY)
	if err != nil {
		return fmt.Errorf("open %s: %w", r.Part, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write %s: %w", r.Part, err)
	}
	if err := f.Truncate(int64(len(data))); err != nil {
		_ = f.Close()
		return fmt.Errorf("truncate %s: %w", r.Part, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", r.Part, err)
	}
	fi, err := r.client.Stat(r.Part)
	if err != nil {
		return fmt.Errorf("verify %s: %w", r.Part, err)
	}
	if fi.Size() != int64(len(data)) {
		return fmt.Errorf("%s is %d bytes, expected %d", r.Part, fi.Size(), len(data))
	}
	return nil
}
