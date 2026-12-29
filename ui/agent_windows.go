//go:build windows

package ui

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"pawlice/core"
	"pawlice/fix"
	"pawlice/guard"
	"pawlice/rules"
)

// agent is the part that lives in the user's session: it shows the cat, owns
// the tray icon and watches the two things only a user session can see (the
// clipboard and the Downloads folder).
type agent struct {
	overlay *Overlay
	engine  *rules.Engine
	cfg     core.Config
	queue   []*rules.Alert
	current *rules.Alert
	paused  time.Time
	demo    bool
	mine    map[string]bool // alerts raised by the cat itself (clipboard, Downloads)
	pasted  rules.Pasted    // what was copied lately, to recognise "copied, then run"
	nid     notifyIconData
}

type notifyIconData struct {
	Size            uint32
	Hwnd            uintptr
	ID              uint32
	Flags           uint32
	CallbackMessage uint32
	Icon            uintptr
	Tip             [128]uint16
	State           uint32
	StateMask       uint32
	Info            [256]uint16
	Version         uint32
	InfoTitle       [64]uint16
	InfoFlags       uint32
	Guid            windows.GUID
	BalloonIcon     uintptr
}

func spawnSelf(args ...string) {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	_ = exec.Command(exe, args...).Start()
}

// RunAgent shows the tray icon and the cat until the user quits. If demo is
// non-zero, it only plays sample alerts (no install needed) and then exits.
func RunAgent(demo int) {
	if demo == 0 {
		name, _ := windows.UTF16PtrFromString(`Local\PawliceAgent`)
		if _, err := windows.CreateMutex(nil, false, name); err == windows.ERROR_ALREADY_EXISTS {
			spawnSelf("notebook") // already on patrol: open the notebook instead
			return
		}
	}
	Init()
	a := &agent{overlay: NewOverlay(), engine: rules.NewEngine(), cfg: core.LoadConfig(), mine: map[string]bool{}}
	go a.engine.FollowAllow(make(chan struct{}), func(string, ...any) {}, core.AllowFile(), core.UserAllowFile())
	go a.engine.FollowCustom(core.CustomRulesFile(), make(chan struct{}), func(string, ...any) {})
	a.overlay.OnChoice = a.choice
	mainExtra = a.mainMsg

	if demo != 0 {
		a.demo = true
		s := Samples()
		if demo >= 1 && demo <= len(s) {
			a.queue = []*rules.Alert{s[demo-1]}
		} else {
			a.queue = s
		}
		a.next()
		Loop()
		return
	}

	a.tray()
	if a.cfg.Clipboard {
		call(pAddClipListener, mainHwnd)
	}
	go a.follow()
	if a.cfg.Downloads {
		go a.watchDownloads()
	}
	Loop()
	a.nid.Flags = 0
	call(pShellNotifyIcon, 2, uintptr(unsafe.Pointer(&a.nid)))
}

// follow reads the alerts written by the background service.
func (a *agent) follow() {
	t := &core.Tail{Path: core.AlertsFile()}
	for {
		for _, al := range t.Next() {
			al := al
			Post(func() { a.push(&al) })
		}
		time.Sleep(400 * time.Millisecond)
	}
}

func (a *agent) local(al *rules.Alert) {
	a.mine[al.ID] = true
	_ = core.AppendAlert(core.UserAlertsFile(), al)
	a.push(al)
}

func (a *agent) push(al *rules.Alert) {
	if !a.mine[al.ID] {
		a.pasted.Mark(al, time.Now(), true) // copied from a web page a moment ago, now running?
	}
	if al.Level < rules.LevelCurious || (!a.demo && !rules.Shown(currentMode(), al)) {
		return // written in the notebook only
	}
	if time.Now().Before(a.paused) && al.Level < rules.LevelFurious {
		return
	}
	a.queue = append(a.queue, al)
	sort.SliceStable(a.queue, func(i, j int) bool { return a.queue[i].Score > a.queue[j].Score })
	if len(a.queue) > 8 {
		a.queue = a.queue[:8]
	}
	if !a.overlay.Visible() {
		a.next()
	}
}

func (a *agent) next() {
	if len(a.queue) == 0 {
		a.current = nil
		return
	}
	a.current = a.queue[0]
	a.queue = a.queue[1:]
	a.overlay.Show(a.current, len(a.queue))
}

func (a *agent) choice(c int) {
	al := a.current
	a.current = nil
	if c == ChoiceAllow {
		if r := allowChoice(al, al != nil && a.mine[al.ID]); r != nil {
			a.queue = append([]*rules.Alert{r}, a.queue...)
		}
	}
	if c == ChoiceNo && al != nil && al.Paused && al.Fix != nil && al.Fix.Kind == "demo" {
		a.queue = append([]*rules.Alert{guard.Result("This was only a demonstration, so nothing was really on pause. In real life it would now continue where it was.", nil)}, a.queue...)
	} else if c == ChoiceNo && al != nil && al.Paused {
		// It was put on pause: "No" tells the background service to let it continue.
		_ = os.WriteFile(filepath.Join(core.RequestsDir(), al.ID+".no"), nil, 0o644)
	}
	if c == ChoiceYes && al != nil && al.Fix != nil {
		f := al.Fix
		switch {
		case f.Kind == "demo":
			a.queue = append([]*rules.Alert{guard.Result("This was only a demonstration, so there was nothing to stop. In real life I would have taken care of it.", nil)}, a.queue...)
		case f.Kind == rules.FixClipClear:
			var err error
			if call(pOpenClipboard, mainHwnd) != 0 {
				call(pEmptyClipboard)
				call(pCloseClipboard)
			} else {
				err = errString("another program was using the clipboard")
			}
			a.queue = append([]*rules.Alert{guard.Result("I emptied your clipboard. There is nothing dangerous left to paste.", err)}, a.queue...)
		case f.Kind == rules.FixUserFileOff:
			msg, err := "", error(errString("that file is not in your Downloads folder"))
			if strings.EqualFold(filepath.Dir(f.Target), downloadsDir()) {
				msg, err = fix.Quarantine(f.Target, filepath.Join(core.UserDir(), "quarantine"))
			}
			a.queue = append([]*rules.Alert{guard.Result(msg, err)}, a.queue...)
		default:
			// Ask the background service: it has the power, we only pass the alert number.
			_ = os.WriteFile(filepath.Join(core.RequestsDir(), al.ID+".yes"), nil, 0o644)
		}
	}
	if len(a.queue) > 0 {
		call(pSetTimer, mainHwnd, 7, 350, 0) // short pause before the next one
	} else if a.demo {
		Quit()
	}
}

type errString string

func (e errString) Error() string { return string(e) }

// ------------------------------------------------------------------- tray

func (a *agent) tray() {
	a.nid = notifyIconData{Hwnd: mainHwnd, ID: 1, Flags: 0x1 | 0x2 | 0x4, CallbackMessage: wmAppTray, Icon: catIcon(int(32 * uiScale))}
	a.nid.Size = uint32(unsafe.Sizeof(a.nid))
	copy(a.nid.Tip[:], windows.StringToUTF16(core.Name+": "+core.CatName+" is on patrol"))
	call(pShellNotifyIcon, 0, uintptr(unsafe.Pointer(&a.nid)))
}

func (a *agent) menu() {
	m := call(pCreatePopupMenu)
	add := func(id uintptr, s string) {
		if s == "" {
			call(pAppendMenu, m, 0x800, 0, 0)
			return
		}
		p, _ := windows.UTF16PtrFromString(s)
		call(pAppendMenu, m, 0, id, uintptr(unsafe.Pointer(p)))
	}
	add(1, "Open the cat's notebook")
	add(2, "Test the cat")
	add(0, "")
	if time.Now().Before(a.paused) {
		add(3, "Resume patrol")
	} else {
		add(3, "Pause for 1 hour")
	}
	add(4, "Settings and uninstall...")
	add(0, "")
	add(5, "Send the cat home (quit)")
	var p point
	call(pGetCursorPos, uintptr(unsafe.Pointer(&p)))
	call(pSetForegroundWindow, mainHwnd)
	cmd := call(pTrackPopupMenu, m, 0x0100|0x0002, uintptr(p.X), uintptr(p.Y), 0, mainHwnd, 0)
	call(pDestroyMenu, m)
	switch cmd {
	case 1:
		spawnSelf("notebook")
	case 2:
		s := Samples()
		a.push(s[int(time.Now().Unix())%len(s)])
	case 3:
		if time.Now().Before(a.paused) {
			a.paused = time.Time{}
		} else {
			a.paused = time.Now().Add(time.Hour)
		}
	case 4:
		spawnSelf("setup")
	case 5:
		Quit()
	}
}

func (a *agent) mainMsg(hwnd uintptr, m uint32, wp, lp uintptr) (uintptr, bool) {
	switch m {
	case wmAppTray:
		switch lp & 0xFFFF {
		case wmLButtonUp:
			spawnSelf("notebook")
		case wmRButtonUp:
			a.menu()
		}
		return 0, true
	case wmClipboardUpdate:
		call(pSetTimer, hwnd, 8, 150, 0) // let the copying program finish
		return 0, true
	case wmTimer:
		call(pKillTimer, hwnd, wp)
		switch wp {
		case 7:
			if !a.overlay.Visible() {
				a.next()
			}
		case 8:
			a.checkClipboard()
		}
		return 0, true
	}
	return 0, false
}

// -------------------------------------------------------------- clipboard

// Programs from which a command copied to the clipboard deserves a look:
// browsers, mail and chat apps. Copying inside a terminal or an editor is
// normal work and is ignored.
var reClipSource = regexp.MustCompile(`(?i)^(chrome|msedge|firefox|brave|opera|opera_gx|vivaldi|arc|iexplore|chromium|zen|librewolf|waterfox|msedgewebview2|outlook|olk|thunderbird|discord|telegram|whatsapp|slack|teams|ms-teams|signal)\.exe$`)

func clipboardOwner() string {
	h := call(pGetClipboardOwner)
	if h == 0 {
		return ""
	}
	var pid uint32
	call(pGetWindowThreadPID, h, uintptr(unsafe.Pointer(&pid)))
	if pid == 0 {
		return ""
	}
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(p)
	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(p, 0, &buf[0], &n) != nil {
		return ""
	}
	return filepath.Base(windows.UTF16ToString(buf[:n]))
}

func clipboardText() string {
	for i := 0; ; i++ {
		if call(pOpenClipboard, mainHwnd) != 0 {
			break
		}
		if i >= 4 {
			return ""
		}
		time.Sleep(30 * time.Millisecond)
	}
	defer call(pCloseClipboard)
	h := call(pGetClipboardData, 13) // CF_UNICODETEXT
	if h == 0 {
		return ""
	}
	p := call(pGlobalLock, h)
	if p == 0 {
		return ""
	}
	defer call(pGlobalUnlock, h)
	n := int(call(pGlobalSize, h) / 2)
	if n <= 0 {
		return ""
	}
	if n > 6000 {
		n = 6000
	}
	u := unsafe.Slice((*uint16)(unsafe.Pointer(p)), n)
	return windows.UTF16ToString(u)
}

func (a *agent) checkClipboard() {
	owner := clipboardOwner()
	if owner != "" && !reClipSource.MatchString(owner) {
		return
	}
	text := strings.TrimSpace(clipboardText())
	if len(text) < 12 || len(text) > 4000 {
		return
	}
	if owner != "" {
		a.pasted.Note(text, owner, time.Now())
	}
	src := "Clipboard"
	if owner != "" {
		src = "Clipboard (copied from " + owner + ")"
	}
	if al := a.engine.Evaluate(&rules.Event{Kind: rules.KindClipboard, Source: src, Text: text, Time: time.Now()}); al != nil {
		a.local(al)
	}
}

// -------------------------------------------------------------- downloads

func downloadsDir() string { return filepath.Join(os.Getenv("USERPROFILE"), "Downloads") }

var reTempDL = regexp.MustCompile(`(?i)\.(crdownload|part|partial|tmp|download|opdownload)$|^~|^\.`)

func (a *agent) watchDownloads() {
	dir := downloadsDir()
	known := map[string]bool{}
	first := true
	for {
		ents, err := os.ReadDir(dir)
		if err == nil {
			for _, e := range ents {
				n := e.Name()
				if e.IsDir() || known[n] || reTempDL.MatchString(n) {
					continue
				}
				known[n] = true
				if first {
					continue
				}
				go func(n string) {
					link, page := fileOrigin(filepath.Join(dir, n))
					ev := rules.DownloadEvent(n, filepath.Join(dir, n), link, page)
					ev.Time = time.Now()
					if al := a.engine.Evaluate(ev); al != nil {
						Post(func() { a.local(al) })
					}
				}(n)
			}
			first = false
		}
		time.Sleep(3 * time.Second)
	}
}
