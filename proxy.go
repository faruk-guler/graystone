package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"graystone/internal/proxydial"
	"graystone/internal/sessionstore"
)

// ProxySettings is the stored proxy configuration. Of the password only its presence is
// reported; it lives in App.proxyPass.
type ProxySettings struct {
	Kind        string `json:"kind"` // "" | "socks5" | "http"
	Host        string `json:"host"`
	Port        int    `json:"port"`
	User        string `json:"user"`
	HasPassword bool   `json:"hasPassword"`
	// Problem says why the stored settings cannot be used. Never stored.
	Problem string `json:"problem,omitempty"`
}

// proxyFile is the path of the persisted proxy settings inside the config dir.
func (a *App) proxyFile() string { return filepath.Join(a.configDir, "proxy.json") }

// loadProxyConfig reads the stored settings; a missing file means no proxy. An error
// must stop the connection: going out directly while the user believes to be routed is
// the one thing a broken file must not cause.
func (a *App) loadProxyConfig() (ProxySettings, error) {
	var ps ProxySettings
	if a.configDir == "" {
		return ps, nil
	}
	data, err := os.ReadFile(a.proxyFile())
	if errors.Is(err, os.ErrNotExist) {
		return ps, nil
	}
	if err == nil {
		err = json.Unmarshal(data, &ps)
	}
	if err != nil {
		return ProxySettings{}, fmt.Errorf("the saved proxy settings cannot be read, save them again in Settings: %w", err)
	}
	if !proxydial.ValidKind(ps.Kind) || ps.Kind != proxydial.None && (ps.Host == "" || validPort("proxy", ps.Port) != nil) {
		return ps, fmt.Errorf("the saved proxy settings are incomplete, save them again in Settings")
	}
	return ps, nil
}

// GetProxy returns the current proxy settings for the Settings tab.
func (a *App) GetProxy() ProxySettings {
	ps, err := a.loadProxyConfig()
	ps.Problem = ""
	if err != nil {
		ps.Problem = err.Error()
	}
	a.mu.Lock()
	ps.HasPassword = a.proxyPass != ""
	a.mu.Unlock()
	return ps
}

// SetProxy stores the proxy settings, if they are complete.
func (a *App) SetProxy(kind, host string, port int, user string) error {
	kind = strings.ToLower(strings.TrimSpace(kind))
	if !proxydial.ValidKind(kind) {
		return fmt.Errorf("unknown proxy kind %q", kind)
	}
	if kind != proxydial.None {
		if strings.TrimSpace(host) == "" {
			return fmt.Errorf("proxy host required")
		}
		if err := validPort("proxy", port); err != nil {
			return err
		}
	} else {
		port = 0
	}
	ps := ProxySettings{Kind: kind, Host: strings.TrimSpace(host), Port: port, User: strings.TrimSpace(user)}
	if a.configDir == "" {
		return fmt.Errorf("config directory unavailable")
	}
	data, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return err
	}
	if old, rerr := os.ReadFile(a.proxyFile()); rerr == nil && !json.Valid(old) {
		sessionstore.Quarantine(a.proxyFile())
	}
	if err := sessionstore.WriteAtomic(a.proxyFile(), data); err != nil {
		return err
	}
	// The old password belongs to the old proxy.
	a.mu.Lock()
	a.proxyPass = ""
	a.mu.Unlock()
	a.log("proxy settings saved: kind=%s %s", kind, net.JoinHostPort(ps.Host, strconv.Itoa(ps.Port)))
	return nil
}

// SetProxyPassword stores the proxy password in memory only. It is never
// written to disk, so it must be re-entered after a restart.
func (a *App) SetProxyPassword(pass string) {
	a.mu.Lock()
	a.proxyPass = pass
	a.mu.Unlock()
	a.log("proxy password set (in memory only)")
}

// proxyDialConfig builds the runtime proxy config (settings + live password)
// for a connect. Returns a zero config when no proxy is enabled.
func (a *App) proxyDialConfig() (proxydial.Config, error) {
	ps, err := a.loadProxyConfig()
	if err != nil || ps.Kind == proxydial.None {
		return proxydial.Config{}, err
	}
	a.mu.Lock()
	pass := a.proxyPass
	a.mu.Unlock()
	return proxydial.Config{Kind: ps.Kind, Host: ps.Host, Port: ps.Port, User: ps.User, Pass: pass}, nil
}
