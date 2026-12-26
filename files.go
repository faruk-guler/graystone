package main

import (
	"fmt"
	"os"
	"path"
	"strconv"
	"strings"
)

// FileEntry is the frontend view of an SFTP listing row.
type FileEntry struct {
	Name string `json:"name"`
	Path string `json:"path"`
	// IsDir is also set for a link to a directory, because it can be opened.
	IsDir bool   `json:"isDir"`
	Link  bool   `json:"link"`
	Size  int64  `json:"size"`
	Owner string `json:"owner"`
	Group string `json:"group"`
	Mode  string `json:"mode"`
	// Perm is the mode in octal, the form the permission editor works with: "644",
	// or four digits when a special bit is set ("4755").
	Perm  string `json:"perm"`
	MTime string `json:"mtime"`
}

// ListFiles returns the entries of a remote directory.
func (a *App) ListFiles(sid, p string) ([]FileEntry, error) {
	a.mu.Lock()
	s, ok := a.sessions[sid]
	var start string
	if ok {
		start = s.FilesPath
	}
	a.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("no session %s", sid)
	}
	if p == "" {
		p = start
	}
	sc, err := s.Ctrl.SFTP()
	if err != nil {
		return nil, err
	}
	entries, err := sc.ListFollowed(p)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	s.FilesPath = p
	a.mu.Unlock()
	out := make([]FileEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, FileEntry{
			Name: e.Name, Path: e.Path, IsDir: e.IsDir, Link: e.Link, Size: e.Size,
			Owner: e.Owner, Group: e.Group,
			Mode: e.Mode.String(), Perm: fmt.Sprintf("%03o", unixMode(e.Mode)),
			MTime: e.ModTime.Format("2006-01-02 15:04"),
		})
	}
	return out, nil
}

// Mkdir creates a directory inside dir.
func (a *App) Mkdir(sid, dir, name string) error {
	sc, err := a.sftpFor(sid)
	if err != nil {
		return err
	}
	name, err = remoteBase(name)
	if err != nil {
		return err
	}
	return sc.Mkdir(joinRemote(dir, name))
}

// NewFile creates an empty file inside dir; an existing name is an error.
func (a *App) NewFile(sid, dir, name string) error {
	sc, err := a.sftpFor(sid)
	if err != nil {
		return err
	}
	name, err = remoteBase(name)
	if err != nil {
		return err
	}
	return sc.Touch(joinRemote(dir, name))
}

// Delete removes a file or directory (recursively).
func (a *App) Delete(sid, p string) error {
	sc, err := a.sftpFor(sid)
	if err != nil {
		return err
	}
	return sc.Remove(p)
}

// Rename gives p another name in the same directory.
func (a *App) Rename(sid, p, name string) error {
	sc, err := a.sftpFor(sid)
	if err != nil {
		return err
	}
	name, err = remoteBase(name)
	if err != nil {
		return err
	}
	return sc.Rename(p, joinRemote(path.Dir(p), name))
}

// Go keeps the special bits apart from the permissions; these are their places in
// a Unix mode.
var specialBits = []struct {
	unix uint32
	mode os.FileMode
}{{0o4000, os.ModeSetuid}, {0o2000, os.ModeSetgid}, {0o1000, os.ModeSticky}}

func unixMode(m os.FileMode) uint32 {
	v := uint32(m.Perm())
	for _, b := range specialBits {
		if m&b.mode != 0 {
			v |= b.unix
		}
	}
	return v
}

// parsePermOctal reads a chmod value written as one to four octal digits ("644",
// "0644", "4755").
func parsePermOctal(s string) (os.FileMode, error) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 4 {
		return 0, fmt.Errorf("permissions must be 1-4 octal digits (e.g. 644)")
	}
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil {
		return 0, fmt.Errorf("permissions must be octal (0-7): %q", s)
	}
	mode := os.FileMode(v) & 0o777
	for _, b := range specialBits {
		if uint32(v)&b.unix != 0 {
			mode |= b.mode
		}
	}
	return mode, nil
}

// resolveID turns a chown field into an id: empty means unchanged (-1), digits are the
// id itself, anything else is looked up.
func resolveID(field string, lookup func(string) (int, bool), what string) (int, error) {
	field = strings.TrimSpace(field)
	if field == "" {
		return -1, nil
	}
	if n, err := strconv.Atoi(field); err == nil && n >= 0 {
		return n, nil
	}
	if id, ok := lookup(field); ok {
		return id, nil
	}
	return 0, fmt.Errorf("unknown %s %q", what, field)
}

// SetPermissions chmods a remote path to the given octal mode.
func (a *App) SetPermissions(sid, p, octal string) error {
	sc, err := a.sftpFor(sid)
	if err != nil {
		return err
	}
	mode, err := parsePermOctal(octal)
	if err != nil {
		return err
	}
	if err := sc.Chmod(p, mode); err != nil {
		return err
	}
	a.log("chmod %s -> %04o", p, unixMode(mode))
	return nil
}

// SetOwner chowns a remote path. An empty owner or group leaves that field
// untouched; a name is resolved through the server's account files.
func (a *App) SetOwner(sid, p, owner, group string) error {
	sc, err := a.sftpFor(sid)
	if err != nil {
		return err
	}
	uid, err := resolveID(owner, sc.LookupUser, "user")
	if err != nil {
		return err
	}
	gid, err := resolveID(group, sc.LookupGroup, "group")
	if err != nil {
		return err
	}
	if uid < 0 && gid < 0 {
		return fmt.Errorf("nothing to change")
	}
	if err := sc.Chown(p, uid, gid); err != nil {
		return err
	}
	a.log("chown %s -> %s:%s", p, owner, group)
	return nil
}

func joinRemote(dir, name string) string {
	if dir == "/" || dir == "" {
		return "/" + name
	}
	return strings.TrimRight(dir, "/") + "/" + name
}

// remoteBase checks a name typed for the file pane: one entry, here. A backslash is an
// ordinary character on a Linux server.
func remoteBase(name string) (string, error) {
	n := strings.TrimSpace(name)
	switch {
	case n == "":
		return "", fmt.Errorf("name required")
	case n == "." || n == "..":
		return "", fmt.Errorf("%q is not a file name", n)
	case strings.Contains(n, "/"):
		return "", fmt.Errorf("name must not contain %q: %q", "/", n)
	case strings.ContainsRune(n, 0):
		return "", fmt.Errorf("name contains a null byte")
	}
	return n, nil
}
