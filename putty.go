package main

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"graystone/internal/sessionstore"
)

// puttySessions is where PuTTY keeps its saved sessions, below HKEY_CURRENT_USER.
const puttySessions = `Software\SimonTatham\PuTTY\Sessions`

// puttySession is what Graystone takes from a session saved in PuTTY.
type puttySession struct {
	name, host, protocol, user, keyPath string
	port                                uint64
	proxy                               bool
}

// ImportPuTTY saves the SSH servers PuTTY knows. A name that is saved here already is
// left as it is, so importing again only brings what is new.
func (a *App) ImportPuTTY() ImportResult {
	res := ImportResult{Rejected: []string{}}
	if a.store == nil {
		res.Rejected = append(res.Rejected, "profile store unavailable")
		return res
	}
	list, err := readPuTTY(puttySessions)
	if err != nil {
		res.Rejected = append(res.Rejected, "PuTTY's sessions cannot be read: "+err.Error())
		return res
	}
	a.importPuTTY(list, &res)
	a.log("imported %d server(s) from PuTTY, %d saved already, %d note(s)", res.Imported, res.Known, len(res.Rejected))
	return res
}

func (a *App) importPuTTY(list []puttySession, res *ImportResult) {
	note := func(s puttySession, format string, args ...any) {
		res.Rejected = append(res.Rejected, s.name+": "+fmt.Sprintf(format, args...))
	}
	for _, s := range list {
		// Without a host it is a set of terminal settings, like "Default Settings".
		if s.host == "" || s.name == "Default Settings" {
			continue
		}
		if s.protocol != "" && s.protocol != "ssh" {
			note(s, "not imported, %s is not SSH", s.protocol)
			continue
		}
		if _, found := a.store.FindByName(s.name); found {
			res.Known++
			continue
		}
		p, err := s.profile()
		if err == nil {
			_, err = a.store.PutNamed(p)
		}
		if err != nil {
			note(s, "not imported, %v", err)
			continue
		}
		res.Imported++
		if s.proxy {
			note(s, "imported without the proxy PuTTY uses for it")
		}
	}
}

func (s puttySession) profile() (sessionstore.Profile, error) {
	t := Target{Host: s.host, User: s.user, Auth: string(sessionstore.AuthPassword)}
	// PuTTY takes "user@host" as well, and that user wins.
	if i := strings.LastIndex(s.host, "@"); i >= 0 {
		t.User, t.Host = s.host[:i], s.host[i+1:]
	}
	// PuTTY ignores a port typed behind the name and goes by its port field. More than one
	// colon is an IPv6 address.
	if strings.Count(t.Host, ":") == 1 {
		t.Host, _, _ = strings.Cut(t.Host, ":")
	}
	if s.keyPath != "" {
		t.Auth, t.KeyPath = string(sessionstore.AuthKey), s.keyPath
	}
	if s.port > 65535 {
		return sessionstore.Profile{}, fmt.Errorf("%d is not a port", s.port)
	}
	t.Port = int(s.port)
	p, err := t.profile()
	if err == nil && (p.Host == "" || strings.ContainsAny(p.Host, " \t/")) {
		err = fmt.Errorf("%q is not a host", p.Host)
	}
	p.Name = s.name
	return p, err
}

// readPuTTY reads the sessions below a key of HKEY_CURRENT_USER. Without PuTTY there are
// none, which is no error.
func readPuTTY(path string) ([]puttySession, error) {
	root, err := registry.OpenKey(registry.CURRENT_USER, path, registry.ENUMERATE_SUB_KEYS)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	names, err := root.ReadSubKeyNames(-1)
	if err != nil {
		return nil, err
	}
	var list []puttySession
	for _, n := range names {
		k, err := registry.OpenKey(root, n, registry.QUERY_VALUE)
		if err != nil {
			return nil, err
		}
		// A missing value reads as "" or 0, which stands for PuTTY's default.
		text := func(value string) string { s, _, _ := k.GetStringValue(value); return strings.TrimSpace(s) }
		number := func(value string) uint64 { i, _, _ := k.GetIntegerValue(value); return i }
		list = append(list, puttySession{
			name:     puttyName(n),
			host:     text("HostName"),
			protocol: text("Protocol"),
			user:     text("UserName"),
			keyPath:  text("PublicKeyFile"),
			port:     number("PortNumber"),
			proxy:    number("ProxyMethod") != 0,
		})
		k.Close()
	}
	return list, nil
}

// puttyName undoes the %XX that PuTTY writes for special characters in a session name. They
// are bytes of the Windows code page, or of UTF-8.
func puttyName(key string) string {
	var b []byte
	for i := 0; i < len(key); i++ {
		if key[i] == '%' && i+2 < len(key) {
			if v, err := strconv.ParseUint(key[i+1:i+3], 16, 8); err == nil {
				b = append(b, byte(v))
				i += 2
				continue
			}
		}
		b = append(b, key[i])
	}
	if len(b) == 0 || utf8.Valid(b) {
		return string(b)
	}
	wide := make([]uint16, len(b))
	n, err := windows.MultiByteToWideChar(windows.GetACP(), 0, &b[0], int32(len(b)), &wide[0], int32(len(wide)))
	if err != nil {
		return key
	}
	return windows.UTF16ToString(wide[:n])
}
