package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sync"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"graystone/internal/logging"
	"graystone/internal/sessionstore"
	"graystone/internal/sshclient"
)

//go:embed wails.json
var wailsConfig []byte

// Version is the productVersion in wails.json, its only source.
var Version = productVersion(wailsConfig)

func productVersion(config []byte) string {
	var c struct {
		Info struct {
			ProductVersion string `json:"productVersion"`
		} `json:"info"`
	}
	_ = json.Unmarshal(config, &c) // TestVersionComesFromWailsConfig
	return c.Info.ProductVersion
}

// keepLogs is how many per-launch log files stay in the config folder.
const keepLogs = 20

// App is the Wails-bound root object. Every exported method becomes callable
// from the frontend as window.go.main.App.<Method>.
type App struct {
	ctx       context.Context
	mu        sync.Mutex
	sessions  map[string]*appSession
	order     []string
	tunnels   map[string]*tunnel
	kh        *sshclient.KnownHosts
	store     *sessionstore.Store
	logger    *logging.Logger
	configDir string

	// proxyPass is held in memory only.
	proxyPass string

	// connCancel aborts the connection attempt in progress. Every new attempt
	// cancels the one before it, because they share one login prompt.
	connCancel context.CancelFunc

	// legacyMu guards legacy_hosts.json.
	legacyMu sync.Mutex

	pendingAuth  chan string
	pendingCreds map[string]cachedCred

	jumps   *jumpPool
	outputs outputFiles
	held    []heldQueue
	// onEvent, when set, receives the events instead of the UI. For the tests.
	onEvent func(name string, data any)
}

// emit sends an event to the UI, if there is one.
func (a *App) emit(name string, data any) {
	if a.onEvent != nil {
		a.onEvent(name, data)
	} else if a.ctx != nil {
		runtime.EventsEmit(a.ctx, name, data)
	}
}

// validPort guards a port the user typed. Port 0 would make net.Listen pick one.
func validPort(kind string, port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("%s port %d out of range (1-65535)", kind, port)
	}
	return nil
}

// NewApp creates the App instance.
func NewApp() *App {
	return &App{
		sessions:     map[string]*appSession{},
		order:        []string{},
		tunnels:      map[string]*tunnel{},
		pendingCreds: map[string]cachedCred{},
		jumps:        newJumpPool(),
		logger:       logging.NewLogger(),
	}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	dir, err := sessionstore.DefaultDir()
	if err != nil {
		// Nothing works without it; the Logs tab has to say why.
		a.logErr("startup failed: config directory unavailable: %v", err)
		return
	}
	kh := sshclient.NewKnownHosts(dir)
	kh.Interactive = true
	if err := kh.Load(); err != nil {
		// Load has moved the file aside. Say so, or every host looks unknown for no
		// reason.
		a.logErr("trusted host keys unusable, starting with none: %v", err)
	}
	a.kh = kh
	st := sessionstore.NewStore(dir)
	if err := st.Load(); err != nil {
		a.logErr("saved servers unusable, starting with none: %v", err)
	}
	if err := st.LoadTunnels(); err != nil {
		a.logErr("saved tunnels unusable, starting with none: %v", err)
	}
	a.store = st
	a.showSavedTunnels()
	a.configDir = dir
	logName := "graystone-" + time.Now().Format("2006-01-02-150405") + ".log"
	_ = a.logger.Start(filepath.Join(dir, logName))
	// This launch's log is the newest, so it is never removed.
	if removed, err := sessionstore.PruneLogs(dir, keepLogs); err != nil {
		a.logErr("log cleanup skipped: %v", err)
	} else if removed > 0 {
		a.log("pruned %d older log file(s), keeping the newest %d", removed, keepLogs)
	}
	// Mirror every log line to the UI so the Logs tab follows along live.
	a.logger.OnLine(func(line string) { a.emit("log:line", line) })
	a.log("startup; config dir=%s", dir)
	keepNoFormHistory(ctx, func(err error) {
		if err != nil {
			a.logErr("the webview may store what is typed into the boxes: %v", err)
		}
	})
}

func (a *App) shutdown(_ context.Context) {
	a.log("shutdown")
	a.mu.Lock()
	list := make([]*appSession, 0, len(a.sessions))
	for _, s := range a.sessions {
		list = append(list, s)
	}
	tunnels := make([]*tunnel, 0, len(a.tunnels))
	for _, t := range a.tunnels {
		tunnels = append(tunnels, t)
	}
	a.sessions = map[string]*appSession{}
	a.order = nil
	a.tunnels = map[string]*tunnel{}
	a.mu.Unlock()
	for _, s := range list {
		if s.cancel != nil {
			s.cancel()
		}
		_ = s.Ctrl.Close()
	}
	for _, t := range tunnels {
		_ = a.closeListenerOf(t)
	}
	a.jumps.closeAll()
	a.outputs.stopAll()
	a.logger.Stop()
}

func (a *App) log(format string, args ...interface{}) {
	if a.logger != nil {
		a.logger.Write(fmt.Sprintf(format, args...))
	}
}

func (a *App) logErr(format string, args ...interface{}) {
	if a.logger != nil {
		a.logger.Error(fmt.Sprintf(format, args...))
	}
}

// VersionInfo returns the version shown on the About screen.
func (a *App) VersionInfo() string { return Version }
