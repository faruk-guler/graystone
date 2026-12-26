package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"graystone/internal/sessionstore"
)

// legacyFile lists the "host:port" addresses the user allowed to connect with
// outdated encryption.
func (a *App) legacyFile() string { return filepath.Join(a.configDir, "legacy_hosts.json") }

func (a *App) legacyHostsLocked() []string {
	if a.configDir == "" {
		return nil
	}
	data, err := os.ReadFile(a.legacyFile())
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			a.log("list of hosts with outdated encryption unreadable: %v", err)
		}
		return nil
	}
	var hosts []string
	if err := json.Unmarshal(data, &hosts); err != nil {
		// An unreadable list allows nothing; the user is simply asked again.
		a.log("list of hosts with outdated encryption unreadable: %v", err)
		return nil
	}
	return hosts
}

func (a *App) legacyAllowed(addr string) bool {
	a.legacyMu.Lock()
	defer a.legacyMu.Unlock()
	return slices.Contains(a.legacyHostsLocked(), addr)
}

func (a *App) setLegacy(addr string, allow bool) error {
	if a.configDir == "" {
		return fmt.Errorf("config directory unavailable")
	}
	a.legacyMu.Lock()
	defer a.legacyMu.Unlock()
	hosts := slices.DeleteFunc(a.legacyHostsLocked(), func(h string) bool { return h == addr })
	if allow {
		hosts = append(hosts, addr)
	}
	data, err := json.MarshalIndent(hosts, "", "  ")
	if err != nil {
		return err
	}
	return sessionstore.WriteAtomic(a.legacyFile(), data)
}

// AllowLegacy records the user's consent to outdated encryption for one server.
// The modern algorithms are still tried first, and the consent is withdrawn as
// soon as a connection succeeds with them.
func (a *App) AllowLegacy(addr string) error {
	if err := a.setLegacy(addr, true); err != nil {
		return err
	}
	a.log("outdated encryption allowed for %s", addr)
	return nil
}
