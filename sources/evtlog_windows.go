//go:build windows

// Package sources collects raw observations from Windows: event logs, the
// registry and a few folders. It never blocks or changes anything.
package sources

import (
	"encoding/xml"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"pawlice/rules"
)

// Channel is one Windows event log Pawlice listens to.
type Channel struct {
	Path  string
	Short string
	Label string
	Group string // which setup switch controls it
	IDs   []int
	Extra []string // extra XPath selectors
}

// Channels lists every log and the event IDs that have rules.
var Channels = []Channel{
	{Path: "Security", Short: "security", Label: "Windows Security log", Group: "security",
		IDs:   []int{1102, 4688, 4719, 4720, 4722, 4724, 4732, 4625, 4663},
		Extra: []string{`*[System[(EventID=4624)]] and *[EventData[Data[@Name='LogonType']='10']]`}},
	{Path: "System", Short: "system", Label: "Windows System log", Group: "security", IDs: []int{104, 7045}},
	{Path: "Microsoft-Windows-Bits-Client/Operational", Short: "bits", Label: "Background downloads log", Group: "security", IDs: []int{59}},
	{Path: "Microsoft-Windows-WMI-Activity/Operational", Short: "wmi", Label: "WMI log", Group: "security", IDs: []int{5861}},
	{Path: "Microsoft-Windows-VHDMP-Operational", Short: "vhdmp", Label: "Disk image log", Group: "security", IDs: []int{1}},
	{Path: "Microsoft-Windows-PowerShell/Operational", Short: "powershell", Label: "PowerShell log", Group: "powershell", IDs: []int{4104}},
	{Path: "Windows PowerShell", Short: "powershell-classic", Label: "PowerShell log", Group: "powershell", IDs: []int{400}},
	{Path: "Microsoft-Windows-Windows Defender/Operational", Short: "defender", Label: "Windows Defender", Group: "defender",
		IDs: []int{1006, 1015, 1116, 1118, 1119, 5001, 5007, 5010, 5012, 5013}},
	{Path: "Microsoft-Windows-Sysmon/Operational", Short: "sysmon", Label: "Sysmon", Group: "sysmon",
		IDs: []int{1, 3, 4, 6, 7, 8, 10, 11, 17, 18, 20, 22, 25}},
}

var (
	wevtapi          = windows.NewLazySystemDLL("wevtapi.dll")
	procEvtSubscribe = wevtapi.NewProc("EvtSubscribe")
	procEvtNext      = wevtapi.NewProc("EvtNext")
	procEvtRender    = wevtapi.NewProc("EvtRender")
	procEvtClose     = wevtapi.NewProc("EvtClose")
)

const (
	evtSubscribeToFutureEvents = 1
	evtRenderEventXML          = 1
	errNoMoreItems             = syscall.Errno(259)
	errInsufficientBuffer      = syscall.Errno(122)
)

func (c Channel) query() string {
	var sb strings.Builder
	sb.WriteString(`<QueryList><Query Id="0">`)
	if len(c.IDs) > 0 {
		parts := make([]string, len(c.IDs))
		for i, id := range c.IDs {
			parts[i] = fmt.Sprintf("EventID=%d", id)
		}
		fmt.Fprintf(&sb, `<Select Path="%s">*[System[(%s)]]</Select>`, c.Path, strings.Join(parts, " or "))
	}
	for _, x := range c.Extra {
		fmt.Fprintf(&sb, `<Select Path="%s">%s</Select>`, c.Path, x)
	}
	sb.WriteString(`</Query></QueryList>`)
	return sb.String()
}

// Subscribe follows one channel until stop is closed, calling emit for each
// new record. If the channel is missing (e.g. Sysmon not installed yet) it
// retries every minute.
func Subscribe(c Channel, stop <-chan struct{}, emit func(*rules.Event), logf func(string, ...any)) {
	warned := false
	for {
		err := subscribeOnce(c, stop, emit)
		if err == nil {
			return // stopped
		}
		if !warned {
			logf("log %q not available yet: %v", c.Path, err)
			warned = true
		}
		select {
		case <-stop:
			return
		case <-time.After(time.Minute):
		}
	}
}

// CanRead reports whether a channel can be subscribed to right now.
func CanRead(c Channel) error {
	sig, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(sig)
	q, _ := windows.UTF16PtrFromString(c.query())
	h, _, e := procEvtSubscribe.Call(0, uintptr(sig), 0, uintptr(unsafe.Pointer(q)), 0, 0, 0, evtSubscribeToFutureEvents)
	if h == 0 {
		return e
	}
	procEvtClose.Call(h)
	return nil
}

func subscribeOnce(c Channel, stop <-chan struct{}, emit func(*rules.Event)) error {
	// The event must start signalled: Windows only signals it again after we have
	// drained the subscription once with EvtNext.
	sig, err := windows.CreateEvent(nil, 1, 1, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(sig)
	q, _ := windows.UTF16PtrFromString(c.query())
	sub, _, e := procEvtSubscribe.Call(0, uintptr(sig), 0, uintptr(unsafe.Pointer(q)), 0, 0, 0, evtSubscribeToFutureEvents)
	if sub == 0 {
		return e
	}
	defer procEvtClose.Call(sub)

	buf := make([]uint16, 32<<10)
	handles := make([]uintptr, 16)
	for {
		select {
		case <-stop:
			return nil
		default:
		}
		if s, _ := windows.WaitForSingleObject(sig, 500); s != windows.WAIT_OBJECT_0 {
			continue
		}
		for {
			var got uint32
			r, _, e := procEvtNext.Call(sub, uintptr(len(handles)), uintptr(unsafe.Pointer(&handles[0])), 0, 0, uintptr(unsafe.Pointer(&got)))
			if r == 0 {
				if e == errNoMoreItems || e == syscall.Errno(258) || e == syscall.Errno(1460) {
					windows.ResetEvent(sig)
					break
				}
				return e // subscription broke (log cleared, service restarted...): resubscribe
			}
			for i := 0; i < int(got); i++ {
				xmlText := render(handles[i], &buf)
				procEvtClose.Call(handles[i])
				if xmlText == "" {
					continue
				}
				if ev := parse(c, xmlText); ev != nil {
					if ev.Channel == "sysmon" && ev.ID == 10 && rules.IsBrowserExe(ev.F("targetimage")) {
						// Starting a program also opens it with every right: wait
						// for the record of the start, to tell "opened the browser
						// it just started" (a link clicked in an application) from
						// "reached into a browser that was running".
						go func() {
							time.Sleep(3 * time.Second)
							if procTree.StartedBy(winPid(ev.F("targetprocessid")), winPid(ev.F("sourceprocessid"))) {
								ev.Fields["child"] = "yes"
							}
							emit(ev)
						}()
						continue
					}
					emit(ev)
				}
			}
		}
	}
}

func render(h uintptr, buf *[]uint16) string {
	var used, count uint32
	for try := 0; try < 2; try++ {
		r, _, e := procEvtRender.Call(0, h, evtRenderEventXML, uintptr(len(*buf)*2), uintptr(unsafe.Pointer(&(*buf)[0])),
			uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&count)))
		if r != 0 {
			n := int(used / 2)
			if n > len(*buf) {
				n = len(*buf)
			}
			return strings.TrimRight(windows.UTF16ToString((*buf)[:n]), "\x00")
		}
		if e != errInsufficientBuffer || used > 4<<20 {
			return ""
		}
		*buf = make([]uint16, used/2+16)
	}
	return ""
}

type xData struct {
	Name  string `xml:"Name,attr"`
	Value string `xml:",chardata"`
}

type xEvent struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID   string `xml:"EventID"`
		Execution struct {
			ProcessID string `xml:"ProcessID,attr"`
		} `xml:"Execution"`
	} `xml:"System"`
	EventData struct {
		Data []xData `xml:"Data"`
	} `xml:"EventData"`
	UserData struct {
		Inner string `xml:",innerxml"`
	} `xml:"UserData"`
}

var (
	reBadRef   = regexp.MustCompile(`&#x?[0-9a-fA-F]+;`)
	reLeaf     = regexp.MustCompile(`<([A-Za-z_][\w.-]*)(?:\s[^>]*)?>([^<]*)</[\w.:-]+>`)
	reHostApp  = regexp.MustCompile(`HostApplication=([^\r\n]*)`)
	rePSSystem = regexp.MustCompile(`(?i)^[a-z]:\\(windows\\|program files\\windowspowershell\\modules\\|programdata\\microsoft\\windows defender)`)
	unescape   = strings.NewReplacer("&lt;", "<", "&gt;", ">", "&quot;", `"`, "&apos;", "'", "&amp;", "&")
)

func parse(c Channel, text string) *rules.Event {
	var x xEvent
	if err := xml.Unmarshal([]byte(text), &x); err != nil {
		// Control characters make Go's XML parser give up: drop them and retry.
		if err = xml.Unmarshal([]byte(reBadRef.ReplaceAllString(text, " ")), &x); err != nil {
			return nil
		}
	}
	id := 0
	fmt.Sscanf(strings.TrimSpace(x.System.EventID), "%d", &id)
	f := map[string]string{}
	var all []string
	for i, d := range x.EventData.Data {
		name := strings.ToLower(d.Name)
		if name == "" {
			name = fmt.Sprintf("p%d", i)
		}
		f[name] = d.Value
		all = append(all, d.Value)
	}
	for _, m := range reLeaf.FindAllStringSubmatch(x.UserData.Inner, 64) {
		v := unescape.Replace(m[2])
		f[strings.ToLower(m[1])] = v
		all = append(all, v)
	}
	e := &rules.Event{Kind: rules.KindWinEvent, Source: c.Label, Channel: c.Short, ID: id, Fields: f,
		Text: strings.Join(all, "\n"), Time: time.Now()}

	asProc := func(image, cmd, parent string) {
		e.Kind = rules.KindProc
		f["image"], f["cmdline"], f["parent"] = image, cmd, parent
		// a program started from a browser's own folder: is it really signed?
		if rules.InBrowserHome(image) {
			f["signed"] = "yes"
			if !signedCached(image) {
				f["signed"] = "no"
			}
		}
		// who started the program that started this one, and so on upwards
		pid, _ := strconv.Atoi(f["pid"])
		ppid := winPid(f["parentpid"])
		if pid > 0 {
			chain, pids := procTree.Chain(ppid, parent, e.Time, 6)
			f["ancestors"], f["ancestorpids"] = rules.JoinAncestors(chain), rules.JoinPids(pids)
			procTree.Add(pid, ppid, image, parent, e.Time)
		}
		e.Text = cmd
		if image != "" && !strings.Contains(strings.ToLower(cmd), strings.ToLower(image)) {
			e.Text = strings.TrimSpace(cmd + "\n" + image)
		}
	}
	switch {
	case c.Short == "sysmon" && id == 1:
		f["origname"] = f["originalfilename"]
		f["pid"] = f["processid"]
		f["parentpid"] = f["parentprocessid"]
		asProc(f["image"], f["commandline"], f["parentimage"])
	case c.Short == "security" && id == 4688:
		if n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(f["newprocessid"]), "0x"), 16, 32); err == nil {
			f["pid"] = fmt.Sprint(n)
		}
		f["parentpid"] = f["processid"] // in this record "ProcessId" is the creator
		asProc(f["newprocessname"], f["commandline"], f["parentprocessname"])
	case c.Short == "security" && id == 4663:
		// "a program read a file that carries the audit mark" (see fileaudit_windows.go)
		if !strings.EqualFold(strings.TrimSpace(f["objecttype"]), "File") || winPid(f["accessmask"])&1 == 0 {
			return nil
		}
		path := strings.TrimSpace(f["objectname"])
		what := rules.WinAccessWhat(path)
		if isDecoy(path) {
			what = "decoy"
		}
		if what == "" {
			return nil // one of the other files of a watched folder
		}
		image, pid := strings.TrimSpace(f["processname"]), winPid(f["processid"])
		if !firstAccess(pid, path, e.Time) {
			return nil // the same program opening the same file again
		}
		e.Kind, e.Text = rules.KindAccess, path
		f["what"], f["image"], f["path"] = what, image, path
		f["processid"], f["pid"] = fmt.Sprint(pid), fmt.Sprint(pid)
		noteSigned(f, image)
	case c.Short == "sysmon" && id == 10:
		noteSigned(f, f["sourceimage"])
	case c.Short == "powershell-classic" && id == 400:
		m := reHostApp.FindStringSubmatch(e.Text)
		if m == nil || strings.TrimSpace(m[1]) == "" {
			return nil
		}
		asProc("", strings.TrimSpace(m[1]), "")
	case c.Short == "powershell" && id == 4104:
		if rePSSystem.MatchString(f["path"]) {
			return nil // Windows' own scripts
		}
		e.Kind = rules.KindScript
		f["pid"] = x.System.Execution.ProcessID
		e.Text = f["scriptblocktext"]
	}
	return e
}

// noteSigned says, for a program installed under Program Files, whether it
// carries a valid signature: the rules trust installed programs only then.
func noteSigned(f map[string]string, image string) {
	if !rules.InProgramFiles(image) {
		return
	}
	f["signed"] = "yes"
	if !signedCached(image) {
		f["signed"] = "no"
	}
}

var accessSeen = struct {
	sync.Mutex
	m map[string]time.Time
}{m: map[string]time.Time{}}

// firstAccess reports whether this program opening this file is news: the
// same pair is passed on once a minute at most.
func firstAccess(pid int, path string, now time.Time) bool {
	key := fmt.Sprint(pid) + "|" + strings.ToLower(path)
	accessSeen.Lock()
	defer accessSeen.Unlock()
	if t, ok := accessSeen.m[key]; ok && now.Sub(t) < time.Minute {
		return false
	}
	if len(accessSeen.m) > 5000 {
		accessSeen.m = map[string]time.Time{}
	}
	accessSeen.m[key] = now
	return true
}

// procTree links program starts into chains (parent, grandparent...).
var procTree rules.ProcTree

// winPid reads a process number written as decimal (Sysmon) or as 0x... (Security log).
func winPid(s string) int {
	s = strings.ToLower(strings.TrimSpace(s))
	base := 10
	if strings.HasPrefix(s, "0x") {
		s, base = s[2:], 16
	}
	n, err := strconv.ParseUint(s, base, 32)
	if err != nil {
		return 0
	}
	return int(n)
}
