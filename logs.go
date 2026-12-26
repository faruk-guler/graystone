package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// ListLogs returns the latest log lines of this launch, oldest first.
func (a *App) ListLogs() []string {
	if a.logger == nil {
		return nil
	}
	return a.logger.Lines()
}

// LogUI writes a message of the frontend to the log.
func (a *App) LogUI(text string) {
	a.log("%s", text)
}

// LogUIError is LogUI for something that went wrong.
func (a *App) LogUIError(text string) {
	a.logErr("%s", text)
}

// DumpLogs saves the log lines to a file the user picks. It returns "" when cancelled.
func (a *App) DumpLogs() (string, error) {
	if a.logger == nil {
		return "", fmt.Errorf("logger unavailable")
	}
	dest, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		Title:           "Dump current session logs",
		DefaultFilename: time.Now().Format("graystone-dump-2006-01-02-1504") + ".log",
		Filters: []runtime.FileFilter{
			{DisplayName: "Log files (*.log)", Pattern: "*.log"},
			{DisplayName: "All files", Pattern: "*.*"},
		},
	})
	if err != nil || dest == "" {
		return "", err
	}
	lines := a.logger.Lines()
	data := []byte(strings.Join(lines, "\n") + "\n")
	if err := os.WriteFile(dest, data, 0o600); err != nil {
		a.logErr("log dump to %s failed: %v", dest, err)
		return "", err
	}
	a.log("logs dumped to %s (%d lines)", dest, len(lines))
	return dest, nil
}
