package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"graystone/internal/sessionstore"
)

// prefsFile holds the pinned settings. The live ones are in the webview's localStorage,
// which is lost with its profile folder.
func (a *App) prefsFile() string { return filepath.Join(a.configDir, "settings.json") }

// prefPrefix namespaces the pinned preference keys. They are the frontend's
// localStorage keys, so both sides state the same string.
const prefPrefix = "graystone."

// prefNames are the settings that may be pinned.
var prefNames = []string{
	"theme",
	"termFontSize",
	"followTerminalFolder",
	"showHidden",
	"paneWidth",
	"autoReconnect",
	"conflictPolicy",
}

// prefKeys is the whitelist, so the webview cannot store arbitrary keys.
var prefKeys = func() map[string]bool {
	m := make(map[string]bool, len(prefNames))
	for _, n := range prefNames {
		m[prefPrefix+n] = true
	}
	return m
}()

// Every real setting is a short word or a number; these limits only reject junk.
const (
	prefValueMax    = 128
	maxPrefsPayload = 16 << 10
)

// prefValueValid is the value half of the whitelist: a length cap and no line
// breaks, so one stored setting can never become a multi-line entry.
func prefValueValid(v string) bool {
	return len(v) <= prefValueMax && !strings.ContainsAny(v, "\r\n")
}

// SavePreferences pins the settings, a JSON object, to disk. The frontend calls it after
// every change.
func (a *App) SavePreferences(prefsJSON string) error {
	if a.configDir == "" {
		return fmt.Errorf("config directory unavailable")
	}
	if len(prefsJSON) > maxPrefsPayload {
		return fmt.Errorf("preferences payload too large")
	}
	var in map[string]string
	if strings.TrimSpace(prefsJSON) != "" {
		if err := json.Unmarshal([]byte(prefsJSON), &in); err != nil {
			return fmt.Errorf("bad preferences payload: %w", err)
		}
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		if !prefKeys[k] || !prefValueValid(v) {
			continue
		}
		out[k] = v
	}
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	if err := sessionstore.WriteAtomic(a.prefsFile(), data); err != nil {
		return err
	}
	return nil
}

// GetPreferences returns the pinned settings. An unreadable file is moved aside, so the
// next save cannot overwrite it. The error means that the folder is not known (yet), which
// the UI must not take for an empty copy.
func (a *App) GetPreferences() (map[string]string, error) {
	empty := map[string]string{}
	if a.configDir == "" {
		return nil, fmt.Errorf("config directory unavailable")
	}
	data, err := os.ReadFile(a.prefsFile())
	if errors.Is(err, os.ErrNotExist) {
		return empty, nil
	}
	if err != nil {
		return nil, err
	}
	var stored map[string]string
	if err := json.Unmarshal(data, &stored); err != nil {
		if moved := sessionstore.Quarantine(a.prefsFile()); moved != "" {
			a.logErr("settings copy unreadable, moved aside to %s: %v", moved, err)
		} else {
			a.logErr("settings copy unreadable: %v", err)
		}
		return empty, nil
	}
	if stored == nil {
		return empty, nil
	}
	return stored, nil
}
