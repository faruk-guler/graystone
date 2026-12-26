package sftpclient

import (
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"graystone/internal/remotefile"
)

// Entry is a normalized directory/file listing for the UI file manager.
type Entry struct {
	Name    string
	Path    string
	IsDir   bool
	Link    bool // a symbolic link; List describes the link itself, ListFollowed its target
	Size    int64
	Mode    os.FileMode
	ModTime time.Time
	Owner   string
	Group   string
}

// Client wraps an SFTP session that shares an established SSH connection.
type Client struct {
	sftp *sftp.Client
	ids  *idMaps
}

// New opens an SFTP subsystem over the given SSH client.
func New(sshClient *ssh.Client) (*Client, error) {
	if sshClient == nil {
		return nil, fmt.Errorf("sftpclient: nil ssh client")
	}
	// Concurrent writes let one large Write keep several packets under way, which
	// is what makes an upload fast on a slow link. A write that fails may then
	// leave a gap behind; the transfer queue counts only what was confirmed and
	// cuts the rest off before it continues.
	//
	// No packet-size override: pkg/sftp's default of 32768 is what every SFTP v3
	// server must answer.
	sc, err := sftp.NewClient(sshClient, sftp.UseConcurrentWrites(true))
	if err != nil {
		return nil, fmt.Errorf("sftpclient: new sftp client: %w", err)
	}
	c := &Client{sftp: sc}
	c.ids = &idMaps{c: c} // back-pointer so the maps can read over this session
	return c, nil
}

// Close terminates the SFTP session (the underlying SSH client is unaffected).
func (c *Client) Close() error {
	if c == nil || c.sftp == nil {
		return nil
	}
	return c.sftp.Close()
}

// Raw returns the underlying *sftp.Client so callers (e.g. the transfer queue)
// can drive file operations directly.
func (c *Client) Raw() *sftp.Client { return c.sftp }

// Home returns the remote user's home directory, where an SFTP session starts, or "/"
// when the server does not answer.
func (c *Client) Home() string {
	wd, err := c.sftp.Getwd()
	if err != nil || wd == "" {
		return "/"
	}
	return wd
}

// joinRemote builds a POSIX-style remote path independent of the host OS.
func joinRemote(dir, name string) string {
	if dir == "/" {
		return "/" + name
	}
	return path.Join(dir, name)
}

// toEntry converts an os.FileInfo returned by the SFTP server, resolving the
// numeric owner/group carried in the raw attributes when they are available.
func (c *Client) toEntry(fi os.FileInfo, dir string) Entry {
	e := Entry{
		Name:    fi.Name(),
		Path:    joinRemote(dir, fi.Name()),
		IsDir:   fi.IsDir(),
		Link:    fi.Mode()&os.ModeSymlink != 0,
		Size:    fi.Size(),
		Mode:    fi.Mode(),
		ModTime: fi.ModTime(),
	}
	if st, ok := fi.Sys().(*sftp.FileStat); ok && st != nil {
		e.Owner = c.ids.user(st.UID)
		e.Group = c.ids.group(st.GID)
	}
	return e
}

// List returns the entries of dir sorted with directories first, then by name.
func (c *Client) List(dir string) ([]Entry, error) {
	if dir == "" {
		dir = "/"
	}
	fis, err := c.sftp.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("sftpclient: list %s: %w", dir, err)
	}
	entries := make([]Entry, 0, len(fis))
	for _, fi := range fis {
		if fi == nil {
			continue
		}
		entries = append(entries, c.toEntry(fi, dir))
	}
	sortEntries(entries)
	return entries, nil
}

func sortEntries(entries []Entry) {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return entries[i].Name < entries[j].Name
	})
}

// Limits for following the links of one listing: how many are asked about at
// once, and after how long the rest are shown as they are.
const (
	linkWorkers = 32
	linkBudget  = 3 * time.Second
)

// ListFollowed is List for display: a link is shown with the type, size, mode and
// owner of what it points at, since that is what opening it or changing its
// permissions acts on. A broken link is shown as it is. The tree walks must not use it,
// or a link pointing upwards would send them round in circles.
func (c *Client) ListFollowed(dir string) ([]Entry, error) {
	entries, err := c.List(dir)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(linkBudget)
	slots := make(chan struct{}, linkWorkers)
	var wg sync.WaitGroup
	for i := range entries {
		if !entries[i].Link {
			continue
		}
		slots <- struct{}{}
		if time.Now().After(deadline) {
			break
		}
		wg.Add(1)
		go func(e *Entry) {
			defer func() { <-slots; wg.Done() }()
			if fi, err := c.sftp.Stat(e.Path); err == nil {
				target := c.toEntry(fi, dir)
				target.Name, target.Path, target.Link = e.Name, e.Path, true
				*e = target
			}
		}(&entries[i])
	}
	wg.Wait()
	sortEntries(entries)
	return entries, nil
}

// WalkTree returns the path of every entry under dir that is no directory, and every
// directory relative to dir, dir itself as ".". Symlinks count as files, so a cycle
// cannot trap the walk. limit bounds the number of files.
func (c *Client) WalkTree(dir string, limit int) (files []string, dirs []string, err error) {
	base := strings.TrimRight(dir, "/")
	if base == "" {
		base = "/"
	}
	var walk func(d string) error
	walk = func(d string) error {
		entries, lerr := c.List(d)
		if lerr != nil {
			return lerr
		}
		// Record this directory (relative to base; "." for the root itself).
		rel := strings.TrimPrefix(d, base+"/")
		if rel == d {
			// d == base exactly (the root of the walk).
			rel = "."
		}
		dirs = append(dirs, rel)
		for _, e := range entries {
			if e.IsDir {
				if werr := walk(e.Path); werr != nil {
					return werr
				}
				continue
			}
			if len(files) >= limit {
				return fmt.Errorf("sftpclient: walk %s: more than %d files", dir, limit)
			}
			files = append(files, e.Path)
		}
		return nil
	}
	if err := walk(base); err != nil {
		return nil, nil, err
	}
	sort.Strings(files)
	return files, dirs, nil
}

// Stat returns metadata for a single remote path.
func (c *Client) Stat(p string) (Entry, error) {
	fi, err := c.sftp.Stat(p)
	if err != nil {
		return Entry{}, fmt.Errorf("sftpclient: stat %s: %w", p, err)
	}
	dir := path.Dir(p)
	e := c.toEntry(fi, dir)
	e.Path = p
	if e.Name == "." || e.Name == "/" {
		e.Name = fi.Name()
	}
	return e, nil
}

// Mkdir creates a single remote directory.
func (c *Client) Mkdir(p string) error {
	if err := c.sftp.Mkdir(p); err != nil {
		return fmt.Errorf("sftpclient: mkdir %s: %w", p, err)
	}
	return nil
}

// MkdirAll creates p and any missing parent directories, the way folder
// uploads need: mirroring a local tree means every level of the remote path
// may not exist yet on the first file. An existing directory is not an error.
func (c *Client) MkdirAll(p string) error {
	if err := c.sftp.MkdirAll(p); err != nil {
		return fmt.Errorf("sftpclient: mkdirall %s: %w", p, err)
	}
	return nil
}

// Touch creates an empty remote file. A path that exists is refused, never truncated.
func (c *Client) Touch(p string) error {
	f, err := c.sftp.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return fmt.Errorf("sftpclient: create %s: %w", p, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("sftpclient: close %s after create: %w", p, err)
	}
	return nil
}

// Rename moves/renames a remote path.
func (c *Client) Rename(oldPath, newPath string) error {
	if err := c.sftp.Rename(oldPath, newPath); err != nil {
		return fmt.Errorf("sftpclient: rename %s -> %s: %w", oldPath, newPath, err)
	}
	return nil
}

// Chmod sets the mode of a remote path, the special bits included.
func (c *Client) Chmod(p string, mode os.FileMode) error {
	if err := c.sftp.Chmod(p, mode); err != nil {
		return fmt.Errorf("sftpclient: chmod %s: %w", p, err)
	}
	return nil
}

// Chown sets the owner and group of a remote path. A uid or gid of -1 leaves
// that field unchanged (the SFTP "no change" convention the OpenSSH server
// honours); changing either usually requires being root or owning the file.
func (c *Client) Chown(p string, uid, gid int) error {
	if err := c.sftp.Chown(p, uid, gid); err != nil {
		return fmt.Errorf("sftpclient: chown %s: %w", p, err)
	}
	return nil
}

// LookupUser and LookupGroup resolve an account name to its numeric id using
// the same /etc/passwd and /etc/group maps the display path reads, so chown can
// take a name typed by the user without executing anything on the server.
func (c *Client) LookupUser(name string) (int, bool)  { return c.ids.userID(name) }
func (c *Client) LookupGroup(name string) (int, bool) { return c.ids.groupID(name) }

// Remove deletes a file, or a directory recursively. Of a symbolic link only the
// link itself goes, whether or not what it points at exists.
func (c *Client) Remove(p string) error {
	fi, err := c.sftp.Lstat(p)
	if err != nil {
		return fmt.Errorf("sftpclient: stat %s: %w", p, err)
	}
	if !fi.IsDir() {
		if err := c.sftp.Remove(p); err != nil {
			return fmt.Errorf("sftpclient: remove %s: %w", p, err)
		}
		return nil
	}
	return c.removeDirRecursive(p)
}

func (c *Client) removeDirRecursive(dir string) error {
	walk := c.sftp.Walk(dir)
	var paths []string
	for walk.Step() {
		if walk.Err() != nil {
			return walk.Err()
		}
		p := walk.Path()
		if p == dir {
			continue
		}
		paths = append(paths, p)
	}
	// Remove deepest entries first, then the root directory itself.
	for i := len(paths) - 1; i >= 0; i-- {
		if err := c.sftp.Remove(paths[i]); err != nil {
			return fmt.Errorf("sftpclient: remove %s: %w", paths[i], err)
		}
	}
	return c.sftp.RemoveDirectory(dir)
}

// ReadFile returns the contents of a remote file, refusing one larger than limit bytes
// (limit <= 0 means no cap).
func (c *Client) ReadFile(p string, limit int64) ([]byte, error) {
	fi, err := c.sftp.Stat(p)
	if err != nil {
		return nil, fmt.Errorf("sftpclient: stat %s: %w", p, err)
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("sftpclient: %s is a directory", p)
	}
	// Reading a device or a pipe can block or never end.
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("sftpclient: %s is not a regular file", p)
	}
	if limit > 0 && fi.Size() > limit {
		return nil, fmt.Errorf("sftpclient: %s is %d bytes, over the %d byte edit limit", p, fi.Size(), limit)
	}
	f, err := c.sftp.Open(p)
	if err != nil {
		return nil, fmt.Errorf("sftpclient: open %s: %w", p, err)
	}
	defer f.Close()
	// The size above is only what the server claims: files under /proc report 0,
	// and a log can grow meanwhile. The cap has to hold for the bytes that arrive.
	var src io.Reader = f
	if limit > 0 {
		src = io.LimitReader(f, limit+1)
	}
	data, err := io.ReadAll(src)
	if err != nil {
		return nil, fmt.Errorf("sftpclient: read %s: %w", p, err)
	}
	if limit > 0 && int64(len(data)) > limit {
		return nil, fmt.Errorf("sftpclient: %s is over the %d byte edit limit", p, limit)
	}
	return data, nil
}

// WriteFile replaces a remote file's contents. The old file stays intact until
// the new one has arrived completely (see package remotefile).
func (c *Client) WriteFile(p string, data []byte) error {
	if err := remotefile.Write(c.sftp, p, data); err != nil {
		return fmt.Errorf("sftpclient: save %s: %w", p, err)
	}
	return nil
}
