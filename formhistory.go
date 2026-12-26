package main

import (
	"context"
	"errors"
	"reflect"

	"github.com/wailsapp/go-webview2/pkg/edge"
)

// keepNoFormHistory stops the webview from storing what is typed into the app's boxes, such
// as server addresses, in its profile. autocomplete="off" does not stop it, only this
// setting does. Wails has no option for it, so the webview is taken from its private
// fields; done hears of the result, also when another Wails version has them no more.
func keepNoFormHistory(ctx context.Context, done func(error)) {
	frontend := reflect.Indirect(reflect.ValueOf(ctx.Value("frontend")))
	window, ok := privateField(frontend, "mainWindow").(interface{ Invoke(func()) })
	if !ok {
		done(errors.New("the window was not found"))
		return
	}
	// The webview only takes calls from the window's own thread.
	window.Invoke(func() {
		webview, ok := privateField(frontend, "chromium").(*edge.Chromium)
		if !ok || webview == nil {
			done(errors.New("the webview was not found"))
			return
		}
		done(webview.PutIsGeneralAutofillEnabled(false))
	})
}

// privateField returns a field of an addressable struct, or nil if there is none.
func privateField(s reflect.Value, name string) any {
	if s.Kind() != reflect.Struct || !s.CanAddr() {
		return nil
	}
	f := s.FieldByName(name)
	if !f.IsValid() {
		return nil
	}
	return reflect.NewAt(f.Type(), f.Addr().UnsafePointer()).Elem().Interface()
}
