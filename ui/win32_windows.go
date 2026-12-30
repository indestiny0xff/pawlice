//go:build windows

package ui

import (
	"image"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
	"time"
)

var (
	user32  = windows.NewLazySystemDLL("user32.dll")
	gdi32   = windows.NewLazySystemDLL("gdi32.dll")
	shell32 = windows.NewLazySystemDLL("shell32.dll")
	kernel  = windows.NewLazySystemDLL("kernel32.dll")

	pRegisterClassEx     = user32.NewProc("RegisterClassExW")
	pCreateWindowEx      = user32.NewProc("CreateWindowExW")
	pDefWindowProc       = user32.NewProc("DefWindowProcW")
	pDestroyWindow       = user32.NewProc("DestroyWindow")
	pShowWindow          = user32.NewProc("ShowWindow")
	pGetMessage          = user32.NewProc("GetMessageW")
	pTranslateMessage    = user32.NewProc("TranslateMessage")
	pDispatchMessage     = user32.NewProc("DispatchMessageW")
	pPostMessage         = user32.NewProc("PostMessageW")
	pPostQuitMessage     = user32.NewProc("PostQuitMessage")
	pSetTimer            = user32.NewProc("SetTimer")
	pKillTimer           = user32.NewProc("KillTimer")
	pGetDC               = user32.NewProc("GetDC")
	pReleaseDC           = user32.NewProc("ReleaseDC")
	pUpdateLayeredWindow = user32.NewProc("UpdateLayeredWindow")
	pSetWindowPos        = user32.NewProc("SetWindowPos")
	pSystemParametersInf = user32.NewProc("SystemParametersInfoW")
	pGetDpiForSystem     = user32.NewProc("GetDpiForSystem")
	pSetDpiCtx           = user32.NewProc("SetProcessDpiAwarenessContext")
	pLoadCursor          = user32.NewProc("LoadCursorW")
	pSetCursor           = user32.NewProc("SetCursor")
	pGetCursorPos        = user32.NewProc("GetCursorPos")
	pScreenToClient      = user32.NewProc("ScreenToClient")
	pInvalidateRect      = user32.NewProc("InvalidateRect")
	pBeginPaint          = user32.NewProc("BeginPaint")
	pEndPaint            = user32.NewProc("EndPaint")
	pAdjustWindowRectEx  = user32.NewProc("AdjustWindowRectEx")
	pSetForegroundWindow = user32.NewProc("SetForegroundWindow")
	pCreatePopupMenu     = user32.NewProc("CreatePopupMenu")
	pAppendMenu          = user32.NewProc("AppendMenuW")
	pTrackPopupMenu      = user32.NewProc("TrackPopupMenu")
	pDestroyMenu         = user32.NewProc("DestroyMenu")
	pCreateIconIndirect  = user32.NewProc("CreateIconIndirect")
	pSendMessage         = user32.NewProc("SendMessageW")
	pAddClipListener     = user32.NewProc("AddClipboardFormatListener")
	pOpenClipboard       = user32.NewProc("OpenClipboard")
	pCloseClipboard      = user32.NewProc("CloseClipboard")
	pEmptyClipboard      = user32.NewProc("EmptyClipboard")
	pGetClipboardData    = user32.NewProc("GetClipboardData")
	pSetClipboardData    = user32.NewProc("SetClipboardData")
	pGetClipboardOwner   = user32.NewProc("GetClipboardOwner")
	pGetWindowThreadPID  = user32.NewProc("GetWindowThreadProcessId")
	pMessageBox          = user32.NewProc("MessageBoxW")

	pCreateCompatibleDC = gdi32.NewProc("CreateCompatibleDC")
	pCreateDIBSection   = gdi32.NewProc("CreateDIBSection")
	pCreateBitmap       = gdi32.NewProc("CreateBitmap")
	pSelectObject       = gdi32.NewProc("SelectObject")
	pDeleteObject       = gdi32.NewProc("DeleteObject")
	pDeleteDC           = gdi32.NewProc("DeleteDC")
	pSetDIBitsToDevice  = gdi32.NewProc("SetDIBitsToDevice")

	pShellNotifyIcon = shell32.NewProc("Shell_NotifyIconW")

	pGlobalLock   = kernel.NewProc("GlobalLock")
	pGlobalUnlock = kernel.NewProc("GlobalUnlock")
	pGlobalSize   = kernel.NewProc("GlobalSize")
	pGlobalAlloc  = kernel.NewProc("GlobalAlloc")
	pGlobalFree   = kernel.NewProc("GlobalFree")
)

// setClipboardText puts text in the clipboard, in the name of a window of ours.
func setClipboardText(hwnd uintptr, text string) bool {
	u, err := windows.UTF16FromString(text)
	if err != nil {
		return false
	}
	h := call(pGlobalAlloc, 0x0002, uintptr(len(u)*2)) // GMEM_MOVEABLE
	if h == 0 {
		return false
	}
	p := call(pGlobalLock, h)
	if p == 0 {
		call(pGlobalFree, h)
		return false
	}
	copy(unsafe.Slice((*uint16)(unsafe.Pointer(p)), len(u)), u)
	call(pGlobalUnlock, h)
	for i := 0; call(pOpenClipboard, hwnd) == 0; i++ {
		if i >= 4 {
			call(pGlobalFree, h)
			return false
		}
		time.Sleep(30 * time.Millisecond)
	}
	defer call(pCloseClipboard)
	call(pEmptyClipboard)
	if call(pSetClipboardData, 13, h) == 0 { // CF_UNICODETEXT
		call(pGlobalFree, h)
		return false
	}
	return true
}

const (
	wmDestroy         = 0x0002
	wmPaint           = 0x000F
	wmClose           = 0x0010
	wmEraseBkgnd      = 0x0014
	wmSetCursor       = 0x0020
	wmMouseActivate   = 0x0021
	wmSetIcon         = 0x0080
	wmKeyDown         = 0x0100
	wmTimer           = 0x0113
	wmMouseMove       = 0x0200
	wmLButtonDown     = 0x0201
	wmLButtonUp       = 0x0202
	wmRButtonUp       = 0x0205
	wmMouseWheel      = 0x020A
	wmClipboardUpdate = 0x031D
	wmApp             = 0x8000
	wmAppCall         = wmApp + 1
	wmAppTray         = wmApp + 2

	wsPopup       = 0x80000000
	wsCaption     = 0x00C00000
	wsSysMenu     = 0x00080000
	wsMinimizeBox = 0x00020000
	wsExLayered   = 0x00080000
	wsExTopmost   = 0x00000008
	wsExToolWin   = 0x00000080
	wsExNoActiv   = 0x08000000

	swHide           = 0
	swShow           = 5
	swShowNoActivate = 4
	idcArrow         = 32512
	idcHand          = 32649
)

type point struct{ X, Y int32 }
type rect struct{ L, T, R, B int32 }

type wndClassEx struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   uintptr
	Icon       uintptr
	Cursor     uintptr
	Background uintptr
	MenuName   *uint16
	ClassName  *uint16
	IconSm     uintptr
}

type msg struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
	Private uint32
}

type bitmapInfoHeader struct {
	Size          uint32
	Width, Height int32
	Planes        uint16
	BitCount      uint16
	Compression   uint32
	SizeImage     uint32
	XPels, YPels  int32
	ClrUsed       uint32
	ClrImportant  uint32
}

func call(p *windows.LazyProc, a ...uintptr) uintptr {
	r, _, _ := p.Call(a...)
	return r
}

type handler func(hwnd uintptr, m uint32, wp, lp uintptr) (uintptr, bool)

var (
	hInstance  uintptr
	className  *uint16
	handlers   = map[uintptr]handler{}
	mainHwnd   uintptr
	mainExtra  handler
	postMu     sync.Mutex
	postQueue  []func()
	uiScale    = 1.0
	curArrow   uintptr
	curHand    uintptr
	wndProcPtr = windows.NewCallback(wndProc)
)

func wndProc(hwnd uintptr, m uint32, wp, lp uintptr) uintptr {
	if h, ok := handlers[hwnd]; ok {
		if r, done := h(hwnd, m, wp, lp); done {
			return r
		}
	}
	return call(pDefWindowProc, hwnd, uintptr(m), wp, lp)
}

// Init prepares the UI. Everything in this package must then be used from the
// calling goroutine (it becomes the UI thread), except Post.
func Init() {
	runtime.LockOSThread()
	if pSetDpiCtx.Find() == nil {
		call(pSetDpiCtx, ^uintptr(1)) // system DPI aware
	}
	if pGetDpiForSystem.Find() == nil {
		if d := call(pGetDpiForSystem); d >= 96 {
			uiScale = float64(d) / 96
		}
	}
	var h windows.Handle
	windows.GetModuleHandleEx(0, nil, &h)
	hInstance = uintptr(h)
	curArrow = call(pLoadCursor, 0, idcArrow)
	curHand = call(pLoadCursor, 0, idcHand)
	className, _ = windows.UTF16PtrFromString("PawliceWindow")
	wc := wndClassEx{WndProc: wndProcPtr, Instance: hInstance, Cursor: curArrow, ClassName: className}
	wc.Size = uint32(unsafe.Sizeof(wc))
	call(pRegisterClassEx, uintptr(unsafe.Pointer(&wc)))
	mainHwnd = createWindow(0, wsPopup, "Pawlice", 0, 0, 0, 0)
	handlers[mainHwnd] = func(hwnd uintptr, m uint32, wp, lp uintptr) (uintptr, bool) {
		if m == wmAppCall {
			postMu.Lock()
			q := postQueue
			postQueue = nil
			postMu.Unlock()
			for _, f := range q {
				f()
			}
			return 0, true
		}
		if mainExtra != nil {
			return mainExtra(hwnd, m, wp, lp)
		}
		return 0, false
	}
}

// Scale is the display scaling factor (1.0 = 100%).
func Scale() float64 { return uiScale }

func createWindow(exStyle, style uint32, title string, x, y, w, h int) uintptr {
	t, _ := windows.UTF16PtrFromString(title)
	return call(pCreateWindowEx, uintptr(exStyle), uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(t)), uintptr(style),
		uintptr(x), uintptr(y), uintptr(w), uintptr(h), 0, 0, hInstance, 0)
}

// Post runs f on the UI thread. Safe to call from any goroutine.
func Post(f func()) {
	postMu.Lock()
	postQueue = append(postQueue, f)
	postMu.Unlock()
	call(pPostMessage, mainHwnd, wmAppCall, 0, 0)
}

var loopMsg msg

// Loop runs the message loop until Quit.
func Loop() {
	// The message must not live on the goroutine stack: drawing happens inside
	// DispatchMessage, and if the stack grows there Go moves it, leaving
	// Windows with a dead address (the window then dies without a word).
	m := &loopMsg
	for {
		r := int32(call(pGetMessage, uintptr(unsafe.Pointer(m)), 0, 0, 0))
		if r <= 0 {
			return
		}
		call(pTranslateMessage, uintptr(unsafe.Pointer(m)))
		call(pDispatchMessage, uintptr(unsafe.Pointer(m)))
	}
}

// Quit ends Loop.
func Quit() { call(pPostQuitMessage, 0) }

func workArea() rect {
	var r rect
	call(pSystemParametersInf, 0x0030, 0, uintptr(unsafe.Pointer(&r)), 0)
	if r.R == 0 {
		r = rect{0, 0, 1280, 720}
	}
	return r
}

func cursorIn(hwnd uintptr) (int, int) {
	var p point
	call(pGetCursorPos, uintptr(unsafe.Pointer(&p)))
	call(pScreenToClient, hwnd, uintptr(unsafe.Pointer(&p)))
	return int(p.X), int(p.Y)
}

func lpXY(lp uintptr) (int, int) { return int(int16(lp & 0xFFFF)), int(int16((lp >> 16) & 0xFFFF)) }

// layer is a 32-bit bitmap selected in a memory DC, ready to be shown.
type layer struct {
	dc, bmp, old uintptr
	w, h         int
}

func dib(dc uintptr, w, h int) (bmp uintptr, bits []byte) {
	bi := bitmapInfoHeader{Width: int32(w), Height: -int32(h), Planes: 1, BitCount: 32}
	bi.Size = uint32(unsafe.Sizeof(bi))
	var p unsafe.Pointer
	bmp = call(pCreateDIBSection, dc, uintptr(unsafe.Pointer(&bi)), 0, uintptr(unsafe.Pointer(&p)), 0, 0)
	if bmp == 0 || p == nil {
		return 0, nil
	}
	return bmp, unsafe.Slice((*byte)(p), w*h*4)
}

func newLayer(img *image.RGBA) *layer {
	w, h := img.Bounds().Dx(), img.Bounds().Dy()
	screen := call(pGetDC, 0)
	dc := call(pCreateCompatibleDC, screen)
	call(pReleaseDC, 0, screen)
	bmp, bits := dib(dc, w, h)
	if bmp == 0 {
		call(pDeleteDC, dc)
		return nil
	}
	src := img.Pix
	for i := 0; i+3 < len(src) && i+3 < len(bits); i += 4 {
		bits[i], bits[i+1], bits[i+2], bits[i+3] = src[i+2], src[i+1], src[i], src[i+3]
	}
	return &layer{dc: dc, bmp: bmp, old: call(pSelectObject, dc, bmp), w: w, h: h}
}

func (l *layer) free() {
	if l == nil {
		return
	}
	call(pSelectObject, l.dc, l.old)
	call(pDeleteObject, l.bmp)
	call(pDeleteDC, l.dc)
}

// makeIcon turns a picture into a Windows icon.
func makeIcon(img *image.RGBA) uintptr {
	l := newLayer(img)
	if l == nil {
		return 0
	}
	call(pSelectObject, l.dc, l.old)
	mask := call(pCreateBitmap, uintptr(l.w), uintptr(l.h), 1, 1, 0)
	ii := struct {
		IsIcon   int32
		X, Y     uint32
		Mask     uintptr
		ColorBmp uintptr
	}{1, 0, 0, mask, l.bmp}
	icon := call(pCreateIconIndirect, uintptr(unsafe.Pointer(&ii)))
	call(pDeleteObject, mask)
	call(pDeleteObject, l.bmp)
	call(pDeleteDC, l.dc)
	return icon
}

var catIconCache = map[int]uintptr{}

// catIcon is Officer Whiskers' face as an icon of the given pixel size.
func catIcon(px int) uintptr {
	if ic, ok := catIconCache[px]; ok {
		return ic
	}
	c := NewCanvas(float64(px), float64(px), 1)
	k := float64(px) / 150
	DrawCat(c, -25*k, -12*k, k, 1, 0)
	ic := makeIcon(c.Img)
	catIconCache[px] = ic
	return ic
}

// MessageBox shows a plain Windows message.
func MessageBox(title, text string) {
	t, _ := windows.UTF16PtrFromString(title)
	x, _ := windows.UTF16PtrFromString(text)
	call(pMessageBox, 0, uintptr(unsafe.Pointer(x)), uintptr(unsafe.Pointer(t)), 0x40)
}
