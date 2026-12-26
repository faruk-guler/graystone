package main

import (
	"embed"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
	"github.com/wailsapp/wails/v2/pkg/runtime"

	"graystone/internal/sessionstore"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	app := NewApp()
	// The WebView2 profile would otherwise be named after the executable, and a new
	// file name would lose the settings. Not while the Wails CLI generates the
	// bindings: a build must not touch the user's files.
	userData := ""
	if !runningForBindings() {
		if dir, err := sessionstore.DefaultDir(); err == nil {
			userData = dir
		}
	}
	err := wails.Run(&options.App{
		Title:            "Graystone",
		Width:            1280,
		Height:           800,
		MinWidth:         900,
		MinHeight:        600,
		AssetServer:      &assetserver.Options{Assets: assets},
		BackgroundColour: &options.RGBA{R: 17, G: 17, B: 17, A: 1},
		OnStartup:        app.startup,
		OnShutdown:       app.shutdown,
		Bind:             []interface{}{app},
		// Files dropped on the window are handled in frontend/src/ui/drop.js. The
		// webview's own drop is off: it would navigate to the file and lose every
		// open terminal.
		DragAndDrop: &options.DragAndDrop{
			EnableFileDrop:     true,
			DisableWebViewDrop: true,
		},
		// Two windows would overwrite each other's saved servers and trusted keys.
		// The id is shared by dev and release builds, so close the running Graystone
		// before `wails dev`.
		SingleInstanceLock: &options.SingleInstanceLock{
			UniqueId: "graystone",
			OnSecondInstanceLaunch: func(options.SecondInstanceData) {
				runtime.WindowUnminimise(app.ctx)
				runtime.WindowShow(app.ctx)
			},
		},
		Windows: &windows.Options{
			DisablePinchZoom:    true, // no zoom at all, see ui/prefs.js
			WebviewUserDataPath: userData,
		},
	})
	if err != nil {
		println("Graystone error:", err.Error())
	}
}
