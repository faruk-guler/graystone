package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// outputFiles holds the files that terminal output is being saved to, by session.
type outputFiles struct {
	mu   sync.Mutex
	open map[string]*os.File
}

// SaveOutput asks for a file and opens it for the output of a session. It returns the
// path, or "" when cancelled. The UI sends the text, because only the terminal knows what
// the raw stream looked like on screen.
func (a *App) SaveOutput(sid string) (string, error) {
	a.mu.Lock()
	s := a.sessions[sid]
	a.mu.Unlock()
	if s == nil {
		return "", errors.New("the session has ended")
	}
	dest, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		Title:           "Save terminal output",
		DefaultFilename: outputName(s.Profile.Name, time.Now()),
		Filters: []runtime.FileFilter{
			{DisplayName: "Text files (*.txt)", Pattern: "*.txt"},
			{DisplayName: "All files", Pattern: "*.*"},
		},
	})
	if err != nil || dest == "" {
		return "", err
	}
	// The dialog may have been open for long, and opening the file empties it.
	a.mu.Lock()
	ended := a.sessions[sid] == nil
	a.mu.Unlock()
	if ended {
		return "", errors.New("the session has ended")
	}
	if err := a.outputs.start(sid, dest); err != nil {
		return "", err
	}
	a.log("saving terminal output of %s to %s", s.Profile.Name, dest)
	return dest, nil
}

// WriteOutput adds text to the file of a session.
func (a *App) WriteOutput(sid, text string) error { return a.outputs.write(sid, text) }

// StopOutput closes the file of a session, if there is one.
func (a *App) StopOutput(sid string) error { return a.outputs.stop(sid) }

func outputName(session string, now time.Time) string {
	safe := strings.Map(func(r rune) rune {
		if r < ' ' || strings.ContainsRune(`<>:"/\|?*`, r) {
			return '_'
		}
		return r
	}, session)
	return safe + now.Format("-2006-01-02-1504") + ".txt"
}

func (o *outputFiles) start(sid, dest string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.open[sid] != nil {
		return errors.New("the output of this session is being saved already")
	}
	for _, f := range o.open {
		if strings.EqualFold(filepath.Clean(f.Name()), filepath.Clean(dest)) {
			return errors.New("another session is being saved to this file")
		}
	}
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if o.open == nil {
		o.open = map[string]*os.File{}
	}
	o.open[sid] = f
	return nil
}

func (o *outputFiles) write(sid, text string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	f := o.open[sid]
	if f == nil {
		return errors.New("the output of this session is not being saved")
	}
	_, err := f.WriteString(text)
	return err
}

func (o *outputFiles) stop(sid string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	f := o.open[sid]
	if f == nil {
		return nil
	}
	delete(o.open, sid)
	return f.Close()
}

func (o *outputFiles) stopAll() {
	o.mu.Lock()
	defer o.mu.Unlock()
	for sid, f := range o.open {
		_ = f.Close()
		delete(o.open, sid)
	}
}
