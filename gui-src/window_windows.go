//go:build windows

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"github.com/jchv/go-webview2"
)

func init() { runtime.LockOSThread() }

var dwmapi = syscall.NewLazyDLL("dwmapi.dll")

func darkTitlebar(hwnd uintptr) {
	v := int32(1)
	dwmapi.NewProc("DwmSetWindowAttribute").Call(hwnd, 20, uintptr(unsafe.Pointer(&v)), 4)
	capCol := int32(0x14070a)
	dwmapi.NewProc("DwmSetWindowAttribute").Call(hwnd, 35, uintptr(unsafe.Pointer(&capCol)), 4)
}

func runWindow(url string) bool {
	os.RemoveAll(filepath.Join(os.Getenv("LocalAppData"), "ZapretGUI"))
	dp := filepath.Join(os.TempDir(), "ZapretGUI-wv")
	os.RemoveAll(dp)
	defer os.RemoveAll(dp)
	os.Setenv("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", "--disk-cache-size=1 --media-cache-size=1 --disable-gpu-shader-disk-cache --disable-gpu-program-cache --disable-logging --no-pings --disable-background-networking --disable-component-update --disable-sync --disable-breakpad")
	w := webview2.NewWithOptions(webview2.WebViewOptions{
		DataPath:      dp,
		WindowOptions: webview2.WindowOptions{Title: "Zapret", Width: 1180, Height: 780, Center: true, IconId: 2},
	})
	if w == nil {
		return false
	}
	defer w.Destroy()
	uiRun = w.Dispatch
	paintFrame(uintptr(w.Window()))
	cr := uint32(2)
	dwmapi.NewProc("DwmSetWindowAttribute").Call(uintptr(w.Window()), 33, uintptr(unsafe.Pointer(&cr)), 4)
	frameless(uintptr(w.Window()))
	darkTitlebar(uintptr(w.Window()))
	trayApplyNow()
	defer trayRemove()
	if startHidden() {
		n := uintptr(6)
		if trayShown {
			n = 0
		}
		u32.NewProc("ShowWindow").Call(hwnd, n)
	}
	w.SetDarkBackground(0x0c, 0x0a, 0x17)
	w.Navigate(url)
	w.Run()
	return true
}
