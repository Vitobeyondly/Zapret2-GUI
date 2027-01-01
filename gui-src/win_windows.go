//go:build windows

package main

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
	"unsafe"
)

func setup(cmd *exec.Cmd, raw string) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000, CmdLine: raw}
}

var shell32 = syscall.NewLazyDLL("shell32.dll")

func isAdmin() bool { r, _, _ := shell32.NewProc("IsUserAnAdmin").Call(); return r != 0 }

func relaunchAdmin(exe string) {
	v, _ := syscall.UTF16PtrFromString("runas")
	f, _ := syscall.UTF16PtrFromString(exe)
	var p *uint16
	if startHidden() {
		p, _ = syscall.UTF16PtrFromString("-tray")
	}
	shell32.NewProc("ShellExecuteW").Call(0, uintptr(unsafe.Pointer(v)), uintptr(unsafe.Pointer(f)), uintptr(unsafe.Pointer(p)), 0, 1)
}

func startHidden() bool {
	for _, a := range os.Args[1:] {
		if a == "-tray" {
			return true
		}
	}
	return false
}

// автозапуск: файл .vbs в папке «Автозагрузка» пользователя (без реестра и планировщика — на них реагирует Защитник);
// приложение само запросит права администратора при входе
func autostartSet(on bool) error {
	quiet := func(prog, args string) {
		c := exec.Command(prog)
		c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000, CmdLine: prog + " " + args}
		c.Run()
	}
	// следы прежних версий (запись Run и задача планировщика)
	quiet("reg", `delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v ZapretGUI /f`)
	quiet("schtasks", `/Delete /TN ZapretGUI /F`)
	dir := filepath.Join(os.Getenv("APPDATA"), `Microsoft\Windows\Start Menu\Programs\Startup`)
	os.Remove(filepath.Join(dir, "ZapretGUI.cmd")) // вариант 2.1.9
	f := filepath.Join(dir, "ZapretGUI.vbs")
	if !on {
		os.Remove(f)
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	// vbs запускает без окна консоли (0 = скрыто)
	return os.WriteFile(f, []byte("CreateObject(\"WScript.Shell\").Run \"\"\"\" & \""+exe+"\" & \"\"\" -tray\", 0, False\r\n"), 0644)
}

func shellOpen(file, params string) error {
	v, _ := syscall.UTF16PtrFromString("open")
	f, _ := syscall.UTF16PtrFromString(file)
	var p *uint16
	if params != "" {
		p, _ = syscall.UTF16PtrFromString(params)
	}
	r, _, _ := shell32.NewProc("ShellExecuteW").Call(0, uintptr(unsafe.Pointer(v)), uintptr(unsafe.Pointer(f)), uintptr(unsafe.Pointer(p)), 0, 1)
	if r <= 32 {
		return errors.New("не удалось открыть: " + file)
	}
	return nil
}

func paintFrame(hwnd uintptr) {
	dwm := syscall.NewLazyDLL("dwmapi.dll").NewProc("DwmSetWindowAttribute")
	set := func(attr, v uint32) { dwm.Call(hwnd, uintptr(attr), uintptr(unsafe.Pointer(&v)), 4) }
	set(20, 1)
	set(35, 0x003A2C26)
	set(34, 0x003A2C26)
	set(36, 0x00F5EBE8)
	br, _, _ := syscall.NewLazyDLL("gdi32.dll").NewProc("CreateSolidBrush").Call(0x003A2C26)
	syscall.NewLazyDLL("user32.dll").NewProc("SetClassLongPtrW").Call(hwnd, ^uintptr(9), br)
}

var (
	u32     = syscall.NewLazyDLL("user32.dll")
	hwnd    uintptr
	oldProc uintptr
)

func frameless(h uintptr) {
	hwnd = h
	st, _, _ := u32.NewProc("GetWindowLongPtrW").Call(h, ^uintptr(15))
	u32.NewProc("SetWindowLongPtrW").Call(h, ^uintptr(15), st&^0x00C00000)
	oldProc, _, _ = u32.NewProc("SetWindowLongPtrW").Call(h, ^uintptr(3), syscall.NewCallback(wndProc))
	u32.NewProc("SetWindowPos").Call(h, 0, 0, 0, 0, 0, 0x27)
}

const trayMsg = 0x8001

type notifyIcon struct {
	Size       uint32
	Wnd        uintptr
	ID         uint32
	Flags      uint32
	Callback   uint32
	Icon       uintptr
	Tip        [128]uint16
	State      uint32
	StateMask  uint32
	Info       [256]uint16
	Version    uint32
	InfoTitle  [64]uint16
	InfoFlags  uint32
	Guid       [16]byte
	BalloonIco uintptr
}

var (
	trayShown bool
	quitting  bool
	// иконка теряется, если панель задач ещё не создана (автозапуск при входе в систему)
	taskbarMsg uintptr
	sh32       = syscall.NewLazyDLL("shell32.dll").NewProc("Shell_NotifyIconW")
)

func trayData() *notifyIcon {
	n := &notifyIcon{Size: uint32(unsafe.Sizeof(notifyIcon{})), Wnd: hwnd, ID: 1, Flags: 0x7, Callback: trayMsg}
	inst, _, _ := syscall.NewLazyDLL("kernel32.dll").NewProc("GetModuleHandleW").Call(0)
	n.Icon, _, _ = u32.NewProc("LoadImageW").Call(inst, 2, 1, 16, 16, 0)
	t, _ := syscall.UTF16FromString("Zapret")
	copy(n.Tip[:], t)
	return n
}

func trayApply() {
	if uiRun != nil {
		uiRun(trayApplyNow)
		return
	}
	trayApplyNow()
}

func trayApplyNow() {
	if hwnd == 0 {
		return
	}
	on := trayEnabled()
	if taskbarMsg == 0 {
		t, _ := syscall.UTF16PtrFromString("TaskbarCreated")
		taskbarMsg, _, _ = u32.NewProc("RegisterWindowMessageW").Call(uintptr(unsafe.Pointer(t)))
	}
	if on && !trayShown {
		sh32.Call(0, uintptr(unsafe.Pointer(trayData())))
		trayShown = true
	} else if !on && trayShown {
		sh32.Call(2, uintptr(unsafe.Pointer(trayData())))
		trayShown = false
		u32.NewProc("ShowWindow").Call(hwnd, 5)
	}
}

func trayShowWindow() {
	u32.NewProc("ShowWindow").Call(hwnd, 5)
	if ic, _, _ := u32.NewProc("IsIconic").Call(hwnd); ic != 0 {
		u32.NewProc("ShowWindow").Call(hwnd, 9)
	}
	u32.NewProc("SetForegroundWindow").Call(hwnd)
}

func trayMenu() {
	m, _, _ := u32.NewProc("CreatePopupMenu").Call()
	tc := tgGet()
	for i, s := range []string{"Показать", "Остановить обход", "", "Открыть в Telegram (" + net.JoinHostPort(tgLinkHost(tc.Host), strconv.Itoa(tc.Port)) + ")", "Скопировать ссылку", "Перезапустить прокси", "", "Выход"} {
		if s == "" {
			u32.NewProc("AppendMenuW").Call(m, 0x800, 0, 0)
			continue
		}
		t, _ := syscall.UTF16PtrFromString(s)
		u32.NewProc("AppendMenuW").Call(m, 0, uintptr(i+1), uintptr(unsafe.Pointer(t)))
	}
	var pt [2]int32
	u32.NewProc("GetCursorPos").Call(uintptr(unsafe.Pointer(&pt)))
	u32.NewProc("SetForegroundWindow").Call(hwnd)
	c, _, _ := u32.NewProc("TrackPopupMenu").Call(m, 0x182, uintptr(pt[0]), uintptr(pt[1]), 0, hwnd, 0)
	u32.NewProc("PostMessageW").Call(hwnd, 0, 0, 0)
	u32.NewProc("DestroyMenu").Call(m)
	switch c {
	case 1:
		trayShowWindow()
	case 2:
		go killAll()
	case 4:
		go shellOpen(tgLink(tgGet()), "")
	case 5:
		clipText(tgLink(tgGet()))
	case 6:
		go func() {
			tgStop()
			if err := tgStart(); err != nil {
				logf("Перезапуск прокси: %v", err)
			}
		}()
	case 8:
		quitting = true
		u32.NewProc("PostMessageW").Call(hwnd, 0x10, 0, 0)
	}
}

// clipText кладёт строку в буфер обмена (CF_UNICODETEXT).
func clipText(s string) {
	u, err := syscall.UTF16FromString(s)
	if err != nil {
		return
	}
	k := syscall.NewLazyDLL("kernel32.dll")
	if r, _, _ := u32.NewProc("OpenClipboard").Call(hwnd); r == 0 {
		return
	}
	defer u32.NewProc("CloseClipboard").Call()
	u32.NewProc("EmptyClipboard").Call()
	h, _, _ := k.NewProc("GlobalAlloc").Call(0x2, uintptr(len(u)*2)) // GMEM_MOVEABLE
	if h == 0 {
		return
	}
	p, _, _ := k.NewProc("GlobalLock").Call(h)
	if p == 0 {
		return
	}
	copy(unsafe.Slice((*uint16)(*(*unsafe.Pointer)(unsafe.Pointer(&p))), len(u)), u)
	k.NewProc("GlobalUnlock").Call(h)
	u32.NewProc("SetClipboardData").Call(13, h)
}

func trayRemove() {
	if trayShown {
		sh32.Call(2, uintptr(unsafe.Pointer(trayData())))
		trayShown = false
	}
}

func wndProc(h, m, wp, lp uintptr) uintptr {
	switch {
	case taskbarMsg != 0 && m == taskbarMsg:
		if trayShown {
			sh32.Call(0, uintptr(unsafe.Pointer(trayData())))
		}
		return 0
	case m == 0x10 && !quitting && trayEnabled():
		trayApplyNow()
		u32.NewProc("ShowWindow").Call(h, 0)
		return 0
	case m == trayMsg:
		switch lp & 0xffff {
		case 0x202, 0x203:
			trayShowWindow()
		case 0x205:
			trayMenu()
		}
		return 0
	}
	if m == 0x83 && wp != 0 {
		if z, _, _ := u32.NewProc("IsZoomed").Call(h); z != 0 {
			gm := u32.NewProc("GetSystemMetrics")
			a, _, _ := gm.Call(32)
			b, _, _ := gm.Call(92)
			f := int32(a + b)
			r := (*[4]int32)(*(*unsafe.Pointer)(unsafe.Pointer(&lp)))
			r[0] += f
			r[1] += f
			r[2] -= f
			r[3] -= f
		}
		return 0
	}
	r, _, _ := u32.NewProc("CallWindowProcW").Call(oldProc, h, m, wp, lp)
	return r
}

var uiRun func(func())

func winCmd(a string) {
	if uiRun != nil {
		uiRun(func() { winDo(a) })
		return
	}
	winDo(a)
}

func winDo(a string) {
	if hwnd == 0 {
		return
	}
	show := func(n uintptr) { u32.NewProc("ShowWindow").Call(hwnd, n) }
	if len(a) == 3 && a[:2] == "rs" {
		u32.NewProc("ReleaseCapture").Call()
		u32.NewProc("SendMessageW").Call(hwnd, 0xA1, uintptr(10+a[2]-'0'), 0)
		return
	}
	switch a {
	case "min":
		show(6)
	case "max":
		if z, _, _ := u32.NewProc("IsZoomed").Call(hwnd); z != 0 {
			show(9)
		} else {
			show(3)
		}
	case "close":
		u32.NewProc("PostMessageW").Call(hwnd, 0x10, 0, 0)
	case "drag":
		u32.NewProc("ReleaseCapture").Call()
		u32.NewProc("SendMessageW").Call(hwnd, 0xA1, 2, 0)
	}
}

func singleInstance() bool {
	n, _ := syscall.UTF16PtrFromString("Local\\ZapretGUI.single")
	k32 := syscall.NewLazyDLL("kernel32.dll")
	wait := len(os.Args) > 1 && os.Args[1] == "-updated"
	for i := 0; ; i++ {
		h, _, e := k32.NewProc("CreateMutexW").Call(0, 0, uintptr(unsafe.Pointer(n)))
		if h == 0 || e != syscall.Errno(183) {
			return true
		}
		k32.NewProc("CloseHandle").Call(h)
		if !wait || i >= 40 {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	t, _ := syscall.UTF16PtrFromString("Zapret")
	if w, _, _ := u32.NewProc("FindWindowW").Call(0, uintptr(unsafe.Pointer(t))); w != 0 {
		u32.NewProc("ShowWindow").Call(w, 5)
		if ic, _, _ := u32.NewProc("IsIconic").Call(w); ic != 0 {
			u32.NewProc("ShowWindow").Call(w, 9)
		}
		u32.NewProc("SetForegroundWindow").Call(w)
	}
	return false
}
