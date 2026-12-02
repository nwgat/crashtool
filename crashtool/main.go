//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	idBtnApply     = 101
	idBtnApplyAll  = 105
	idBtnDefaults  = 102
	idBtnRestart   = 104
	idChkMemoryDmp = 107
	idChkMinidump  = 108
	idBtnZip       = 109
	idBtnCopyZip   = 110
	idChkAutoZip   = 111
	idChkRegBase   = 200
)

type checkSyncMode int

const (
	checkKeep checkSyncMode = iota
	checkAll
	checkRegAll
	checkDefaults
)

type crashToolApp struct {
	mainWnd     windows.HWND
	chkMemDmp   windows.HWND
	chkMinidump windows.HWND
	chkAutoZip  windows.HWND
	btnZip      windows.HWND
	btnCopyZip  windows.HWND

	bgBrush windows.Handle
	fonts   []windows.Handle

	zipMu       sync.Mutex
	lastZipRes  zipOutcome
	lastZipPath string
}

var app crashToolApp

func syncDumpCheckbox(hwnd windows.HWND, label string, available bool, mode checkSyncMode) {
	if hwnd == 0 {
		return
	}
	setControlText(hwnd, label)
	setControlEnabled(hwnd, available)
	if mode == checkAll {
		setChecked(hwnd, available)
	} else if !available {
		setChecked(hwnd, false)
	}
}

func (a *crashToolApp) syncUIState(mode checkSyncMode) {
	for i := range regSettings {
		s := &regSettings[i]
		if s.CheckboxHwnd == 0 {
			continue
		}

		s.Enabled = s.isCustomApplied()
		if s.StatusHwnd != 0 {
			if s.Enabled {
				setControlText(s.StatusHwnd, "Enabled")
			} else {
				setControlText(s.StatusHwnd, "Not Enabled")
			}
			procInvalidateRect.Call(uintptr(s.StatusHwnd), 0, 1)
		}

		switch mode {
		case checkAll, checkRegAll:
			setChecked(s.CheckboxHwnd, true)
		case checkDefaults:
			setChecked(s.CheckboxHwnd, s.isDefaultChecked())
		}
	}

	memLabel, memOK := checkMemoryDump()
	syncDumpCheckbox(a.chkMemDmp, memLabel, memOK, mode)

	miniLabel, miniOK := checkMinidumps()
	syncDumpCheckbox(a.chkMinidump, miniLabel, miniOK, mode)
}

func (a *crashToolApp) startDumpExport(hwnd windows.HWND, incMem, incMini bool) {
	zipPath, err := defaultAppZipPath()
	if err != nil {
		alert(hwnd, "Path Error", err.Error(), windows.MB_ICONERROR)
		return
	}

	setControlEnabled(a.btnZip, false)
	setControlText(a.btnZip, "Compressing...")

	go func() {
		outcome := createCrashDumpArchive(zipPath, incMem, incMini)
		a.zipMu.Lock()
		a.lastZipRes = outcome
		a.zipMu.Unlock()
		procPostMessageW.Call(uintptr(a.mainWnd), wmAppZipDone, 0, 0)
	}()
}

func (a *crashToolApp) maybeAutoZipOnStartup() {
	if !isChecked(a.chkAutoZip) {
		return
	}
	incMem := isChecked(a.chkMemDmp)
	incMini := isChecked(a.chkMinidump)
	if incMem || incMini {
		a.startDumpExport(a.mainWnd, incMem, incMini)
	}
}

func (a *crashToolApp) onCtlColor(hdc windows.Handle, ctrl windows.HWND) uintptr {
	procSetBkMode.Call(uintptr(hdc), transparentMode)

	color := uintptr(colorTextDefault)
	for _, s := range regSettings {
		if s.StatusHwnd != 0 && s.StatusHwnd == ctrl {
			if s.Enabled {
				color = colorGreen
			} else {
				color = colorRed
			}
			break
		}
	}

	procSetTextColor.Call(uintptr(hdc), color)
	return uintptr(a.bgBrush)
}

func (a *crashToolApp) onZipDone(hwnd windows.HWND) {
	setControlText(a.btnZip, "Zip Selected Dumps")
	setControlEnabled(a.btnZip, true)

	a.zipMu.Lock()
	res := a.lastZipRes
	a.zipMu.Unlock()

	if res.success && res.zipPath != "" {
		a.lastZipPath = res.zipPath
		setControlEnabled(a.btnCopyZip, true)
	}

	alert(hwnd, res.title, res.message, res.flags)
}

func (a *crashToolApp) onCopyZip(hwnd windows.HWND) {
	if a.lastZipPath == "" {
		alert(hwnd, "No Archive", "Please create a crash dump zip archive first.", windows.MB_ICONWARNING)
		return
	}
	if _, err := os.Stat(a.lastZipPath); err != nil {
		setControlEnabled(a.btnCopyZip, false)
		alert(hwnd, "File Not Found", fmt.Sprintf("The archive no longer exists at:\n%s", a.lastZipPath), windows.MB_ICONERROR)
		return
	}
	if err := copyFileToClipboard(hwnd, a.lastZipPath); err != nil {
		alert(hwnd, "Clipboard Error", err.Error(), windows.MB_ICONERROR)
	} else {
		alert(hwnd, "Copied to Clipboard", fmt.Sprintf("Copied file to clipboard:\n%s", a.lastZipPath), windows.MB_ICONINFORMATION)
	}
}

func (a *crashToolApp) onCommand(hwnd windows.HWND, cmdID, notifyCode uint16) {
	switch cmdID {
	case idBtnApply:
		if err := applyCheckedRegistrySettings(); err != nil {
			alert(hwnd, "Registry Error", err.Error(), windows.MB_ICONERROR)
			return
		}
		a.syncUIState(checkKeep)
		alert(
			hwnd,
			"Applied",
			"Custom settings applied for checked items.\nRestart Windows for changes to take effect.",
			windows.MB_ICONINFORMATION,
		)

	case idBtnApplyAll:
		if err := applyAllRegistrySettings(); err != nil {
			alert(hwnd, "Registry Error", err.Error(), windows.MB_ICONERROR)
			return
		}
		a.syncUIState(checkRegAll)
		alert(
			hwnd,
			"All Settings Applied",
			"All custom registry settings have been applied.\nRestart Windows for changes to take effect.",
			windows.MB_ICONINFORMATION,
		)

	case idBtnDefaults:
		if err := restoreDefaultRegistrySettings(); err != nil {
			alert(hwnd, "Registry Error", err.Error(), windows.MB_ICONERROR)
			return
		}
		a.syncUIState(checkDefaults)
		alert(
			hwnd,
			"Defaults Restored",
			"All settings and checkboxes restored to Windows defaults.\nRestart Windows for changes to take effect.",
			windows.MB_ICONINFORMATION,
		)

	case idBtnRestart:
		triggerSystemRestart(hwnd)

	case idBtnZip:
		incMem := isChecked(a.chkMemDmp)
		incMini := isChecked(a.chkMinidump)
		if !incMem && !incMini {
			alert(hwnd, "No Selection", "Please check at least one crash dump option first.", windows.MB_ICONWARNING)
			return
		}
		a.startDumpExport(hwnd, incMem, incMini)

	case idBtnCopyZip:
		a.onCopyZip(hwnd)

	case idChkAutoZip:
		if notifyCode == bnClicked {
			if err := setAutoZipOnStartupEnabled(isChecked(a.chkAutoZip)); err != nil {
				alert(hwnd, "Registry Error", err.Error(), windows.MB_ICONERROR)
			}
		}
	}
}

func (a *crashToolApp) addFont(face string, ptSize, weight int32) windows.Handle {
	f := makeFont(face, ptSize, weight)
	a.fonts = append(a.fonts, f)
	return f
}

func (a *crashToolApp) createWindow(hInst windows.Handle) {
	className := mustUTF16("CrashToolModernClass")
	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   syscall.NewCallback(wndProc),
		hInstance:     hInst,
		hbrBackground: a.bgBrush,
		lpszClassName: className,
	}
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	style := uint32(wsOverlapped | wsCaption | wsSysMenu | wsMinimizeBox | wsVisible)
	rc := rect{0, 0, px(700), px(538)}
	procAdjustWindowRectEx.Call(uintptr(unsafe.Pointer(&rc)), uintptr(style), 0, 0)

	hwndRet, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(mustUTF16("CrashTool"))),
		uintptr(style),
		cwUseDefault, cwUseDefault,
		uintptr(rc.right-rc.left), uintptr(rc.bottom-rc.top),
		0, 0,
		uintptr(hInst),
		0,
	)
	a.mainWnd = windows.HWND(hwndRet)

	cornerPref := uint32(dwmwcpRound)
	procDwmSetWindowAttribute.Call(
		uintptr(a.mainWnd),
		dwmwaWindowCornerPreference,
		uintptr(unsafe.Pointer(&cornerPref)),
		unsafe.Sizeof(cornerPref),
	)
}

func (a *crashToolApp) buildUI(hInst windows.Handle) {
	fontTitle := a.addFont("Segoe UI Variable Display", 15, 600)
	fontSection := a.addFont("Segoe UI", 10, 600)
	fontBold := a.addFont("Segoe UI", 9, 600)
	fontBody := a.addFont("Segoe UI", 9, 400)

	ui := uiBuilder{parent: a.mainWnd, hInst: hInst}

	// Header
	ui.label("Windows Crash && TDR Configuration", 24, 18, 480, 30, fontTitle)
	ui.button("Restart PC", idBtnRestart, 566, 18, 110, 30, fontBody, false)

	// Registry Section
	ui.label("Registry Settings", 24, 62, 460, 22, fontSection)
	ui.rightLabel("Current Registry Status", 496, 62, 180, 22, fontBold)

	y := int32(90)
	lastKey := ""
	for i := range regSettings {
		if regSettings[i].SubKey != lastKey {
			if lastKey != "" {
				y += 10
			}
			ui.label(`HKLM\`+regSettings[i].SubKey, 24, y, 652, 20, fontBold)
			y += 24
			lastKey = regSettings[i].SubKey
		}

		regSettings[i].CheckboxHwnd = ui.checkbox(regSettings[i].Description, idChkRegBase+i, 36, y, 490, 24, fontBody)
		regSettings[i].StatusHwnd = ui.rightLabel("Not Enabled", 536, y+3, 140, 20, fontBold)
		y += 27
	}

	// Registry Action Bar
	y += 14
	btnApply := ui.button("Apply", idBtnApply, 24, y, 115, 34, fontBody, true)
	ui.addTooltip(btnApply, "Apply checked")
	ui.button("Apply All", idBtnApplyAll, 149, y, 115, 34, fontBody, false)
	ui.button("Defaults", idBtnDefaults, 274, y, 115, 34, fontBody, false)

	// Divider
	y += 52
	ui.divider(24, y, 652)

	// Crash Dump Export Section
	y += 14
	ui.label("Export Crash Dumps", 24, y, 652, 22, fontSection)
	a.chkMemDmp = ui.checkbox(`Kernel Memory Dump — C:\Windows\MEMORY.DMP`, idChkMemoryDmp, 36, y+28, 640, 24, fontBody)
	a.chkMinidump = ui.checkbox(`Small Memory Dump (Minidump) — C:\Windows\Minidump\`, idChkMinidump, 36, y+56, 640, 24, fontBody)
	a.chkAutoZip = ui.checkbox("Auto-zip available crash dumps to this folder on startup", idChkAutoZip, 36, y+84, 640, 24, fontBody)
	a.btnZip = ui.button("Zip Selected Dumps", idBtnZip, 24, y+120, 180, 34, fontBody, false)
	a.btnCopyZip = ui.button("Copy .zip to Clipboard", idBtnCopyZip, 214, y+120, 180, 34, fontBody, false)
	setControlEnabled(a.btnCopyZip, false)
}

func (a *crashToolApp) cleanup() {
	for _, f := range a.fonts {
		deleteObject(f)
	}
	deleteObject(a.bgBrush)
}

func triggerSystemRestart(hwnd windows.HWND) {
	ans := alert(
		hwnd,
		"Confirm Restart",
		"Are you sure you want to restart Windows immediately?\nAny unsaved work will be lost.",
		windows.MB_YESNO|windows.MB_ICONWARNING,
	)
	if ans != idYes {
		return
	}

	cmd := exec.Command("shutdown", "-r", "-t", "0")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Run(); err != nil {
		alert(hwnd, "Restart Error", fmt.Sprintf("Failed to trigger restart:\n%v", err), windows.MB_ICONERROR)
	}
}

func wndProc(hwnd windows.HWND, uMsg uint32, wParam, lParam uintptr) uintptr {
	switch uMsg {
	case wmCtlColorStatic, wmCtlColorBtn:
		return app.onCtlColor(windows.Handle(wParam), windows.HWND(lParam))

	case wmAppZipDone:
		app.onZipDone(hwnd)
		return 0

	case wmCommand:
		app.onCommand(hwnd, loWord(wParam), hiWord(wParam))
		return 0

	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}

	ret, _, _ := procDefWindowProcW.Call(uintptr(hwnd), uintptr(uMsg), wParam, lParam)
	return ret
}

func runMessageLoop() {
	var m msg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func main() {
	runtime.LockOSThread()
	initWin32()

	brushRet, _, _ := procCreateSolidBrush.Call(colorBgSurface)
	app.bgBrush = windows.Handle(brushRet)
	defer app.cleanup()

	var hInst windows.Handle
	_ = windows.GetModuleHandleEx(0, nil, &hInst)

	app.createWindow(hInst)
	app.buildUI(hInst)
	app.syncUIState(checkAll)
	setChecked(app.chkAutoZip, isAutoZipOnStartupEnabled())
	app.maybeAutoZipOnStartup()

	runMessageLoop()
}
