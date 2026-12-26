package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"graystone/internal/sessionstore"
)

// ProfileInfo is a stored server (no secrets).
type ProfileInfo struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	User    string `json:"user"` // empty: asked at login
	Auth    string `json:"auth"`
	KeyPath string `json:"keyPath"`
	Jump    string `json:"jump"`  // ID of the server it is reached through
	Route   string `json:"route"` // its address with the way to it, as in SessionInfo.Host
}

// ListProfiles returns saved servers sorted by name.
func (a *App) ListProfiles() []ProfileInfo {
	if a.store == nil {
		return nil
	}
	list := a.store.List()
	out := make([]ProfileInfo, 0, len(list))
	for _, p := range list {
		if chain, err := a.store.JumpChain(p.Jump); err == nil && len(chain) > 0 {
			p.Via = chain[len(chain)-1].Route()
		}
		out = append(out, ProfileInfo{ID: p.ID, Name: p.Name, Host: p.Host, Port: p.Port, User: p.User, Auth: string(p.Auth), KeyPath: p.KeyPath, Jump: p.Jump, Route: p.Route()})
	}
	return out
}

// SaveProfile stores a server; an existing name is updated. The login name is optional.
// Passwords are never stored.
func (a *App) SaveProfile(name string, t Target) error {
	if a.store == nil {
		return fmt.Errorf("profile store unavailable")
	}
	p, err := t.profile()
	if name == "" {
		name = p.Host
	}
	if err != nil {
		a.logErr("profile save refused (%s): %v", name, err)
		return err
	}
	p.Name = name
	if _, err := a.store.PutNamed(p); err != nil {
		a.logErr("profile save failed (%s): %v", name, err)
		return err
	}
	a.log("profile saved: %s (%s, auth=%s)", name, p.Addr(), p.Auth)
	return nil
}

// DeleteProfile removes a saved server.
func (a *App) DeleteProfile(id string) error {
	if a.store == nil {
		return fmt.Errorf("profile store unavailable")
	}
	p, _ := a.store.Get(id)
	name := p.Name
	if name == "" {
		name = id
	}
	if err := a.store.Delete(id); err != nil {
		if errors.Is(err, sessionstore.ErrNotFound) {
			return fmt.Errorf("no such profile")
		}
		a.logErr("profile delete failed (%s): %v", name, err)
		return fmt.Errorf("delete %s: %w", name, err)
	}
	a.log("profile deleted: %s", name)
	return nil
}

// ImportResult reports what an import did. Rejected holds one readable reason per
// line that was not taken. Known counts the PuTTY sessions whose name is saved already.
type ImportResult struct {
	Imported int      `json:"imported"`
	Known    int      `json:"known"`
	Rejected []string `json:"rejected"`
}

// ImportHosts creates saved server profiles from pasted text, one host per
// line. Accepted shapes: "host", "host:port", "name host", "name,host" or
// "name=host"; an ssh:// prefix is tolerated and # lines are comments. Names
// default to the address. A line that names a saved server updates its address and
// leaves the rest of it, such as the key file, alone.
func (a *App) ImportHosts(text string) ImportResult {
	res := ImportResult{Rejected: []string{}}
	if a.store == nil {
		res.Rejected = append(res.Rejected, "profile store unavailable")
		return res
	}
	for i, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if err := a.importLine(line); err != nil {
			res.Rejected = append(res.Rejected, fmt.Sprintf("line %d: %v", i+1, err))
			continue
		}
		res.Imported++
	}
	a.log("imported %d host(s) from pasted text, refused %d line(s)", res.Imported, len(res.Rejected))
	return res
}

func (a *App) importLine(line string) error {
	name, hostport := parseImportLine(line)
	hostport = strings.TrimPrefix(strings.TrimPrefix(hostport, "ssh://"), "//")
	host, port := hostport, 22
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		host = h
		if port, err = strconv.Atoi(p); err != nil {
			return fmt.Errorf("%q is not a port", p)
		}
		if err := validPort("server", port); err != nil {
			return err
		}
	}
	host = sessionstore.BareHost(host)
	if host == "" || strings.ContainsAny(host, " \t/") {
		return fmt.Errorf("%q is not a host", host)
	}
	if name == "" {
		// Port variants must not collide in the name-keyed dedupe, but a colon would
		// read as a malformed host name in the list: "linuxdb (3131)".
		name = host
		if port != 22 {
			name = fmt.Sprintf("%s (%d)", host, port)
		}
	}
	prof, found := a.store.FindByName(name)
	if !found {
		prof = sessionstore.Profile{Name: name, Auth: sessionstore.AuthPassword}
	}
	prof.Host, prof.Port = host, port
	_, err := a.store.PutNamed(prof)
	return err
}

// parseImportLine splits an import line into an optional label and the host
// part. Only explicit separators count; a lone token is just a host.
func parseImportLine(line string) (name, hostport string) {
	for _, sep := range []string{",", "="} {
		if i := strings.Index(line, sep); i >= 0 {
			return strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:])
		}
	}
	if fields := strings.Fields(line); len(fields) == 2 {
		return fields[0], fields[1]
	}
	return "", line
}

// PickHostFile returns the text of a file the user picks, at most 1 MiB, or "" when
// cancelled.
func (a *App) PickHostFile() (string, error) {
	p, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title: "Select hosts text file",
		Filters: []runtime.FileFilter{
			{DisplayName: "Text files (*.txt;*.list;*.csv;*.hosts)", Pattern: "*.txt;*.list;*.csv;*.hosts"},
			{DisplayName: "All files", Pattern: "*.*"},
		},
	})
	if err != nil || p == "" {
		return "", err
	}
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	const maxImportFile = 1 << 20
	buf := make([]byte, maxImportFile)
	n, _ := io.ReadFull(f, buf)
	a.log("host file picked: %s (%d bytes)", p, n)
	return string(buf[:n]), nil
}

// ReorderProfiles persists the display order of saved servers as the user
// arranged them by dragging rows in the list.
func (a *App) ReorderProfiles(ids []string) error {
	if a.store == nil {
		return fmt.Errorf("profile store unavailable")
	}
	a.log("profiles reordered (%d rows)", len(ids))
	return a.store.Reorder(ids)
}
