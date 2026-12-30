//go:build windows

package sources

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"pawlice/rules"
)

// The memory check looks inside a program that just started, without waiting
// for a rule: only programs that run from an unusual folder or carry no valid
// signature, a few seconds after they start and once more a minute later.
//
// It only READS. It reports two things that honest software rarely shows:
//   - a whole program (its header) sitting in executable memory that does not
//     come from a file on disk;
//   - a thread that was started inside such memory.
// Plain "private executable memory" is not reported: browsers, .NET, Java
// and many others create it all day.

// MemFinding is what one look inside a program found.
type MemFinding struct {
	Programs int     // program headers found in private executable memory
	Threads  int     // threads started inside private executable memory
	Regions  int     // private executable regions seen (context only)
	Bytes    uintptr // their total size
}

// Bad reports whether there is anything worth an alert.
func (f MemFinding) Bad() bool { return f.Programs > 0 || f.Threads > 0 }

func (f MemFinding) kind() string {
	var k []string
	if f.Programs > 0 {
		k = append(k, "program")
	}
	if f.Threads > 0 {
		k = append(k, "thread")
	}
	return strings.Join(k, "+")
}

func (f MemFinding) detail() string {
	var p []string
	if f.Programs > 0 {
		p = append(p, "a hidden program in its memory")
	}
	if f.Threads > 0 {
		p = append(p, plural(f.Threads, "part", "parts")+" running from memory that is not a file")
	}
	return "(" + strings.Join(p, ", ") + "; " + strconv.Itoa(int(f.Bytes/1024)) + " KB of such memory)"
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

const (
	memCommit  = 0x1000
	memPrivate = 0x20000
	pageGuard  = 0x100
	pageExec   = 0x10 | 0x20 | 0x40 | 0x80 // execute, execute-read, execute-readwrite, execute-writecopy
	// never read more than this from one program, however much it has
	memMaxRegions = 4096
)

func execPrivate(m *windows.MemoryBasicInformation) bool {
	return m.State == memCommit && m.Type == memPrivate && m.Protect&pageExec != 0 && m.Protect&pageGuard == 0
}

var pNtQueryInformationThread = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtQueryInformationThread")

// ScanMemory looks inside one program. image, when given, must still be the
// program behind that number (numbers are reused).
func ScanMemory(pid uint32, image string) (MemFinding, error) {
	var f MemFinding
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		return f, err
	}
	defer windows.CloseHandle(h)
	if image != "" {
		buf := make([]uint16, 1024)
		n := uint32(len(buf))
		if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) == nil &&
			!strings.EqualFold(filepath.Base(windows.UTF16ToString(buf[:n])), filepath.Base(image)) {
			return f, fmt.Errorf("the number now belongs to another program")
		}
	}
	var m windows.MemoryBasicInformation
	head := make([]byte, 1024)
	for addr, i := uintptr(0), 0; i < 200000; i++ {
		if windows.VirtualQueryEx(h, addr, &m, unsafe.Sizeof(m)) != nil || m.RegionSize == 0 {
			break
		}
		if execPrivate(&m) && f.Regions < memMaxRegions {
			f.Regions++
			f.Bytes += m.RegionSize
			var got uintptr
			if windows.ReadProcessMemory(h, m.BaseAddress, &head[0], uintptr(len(head)), &got) == nil && isProgramHeader(head[:got]) {
				f.Programs++
			}
		}
		next := m.BaseAddress + m.RegionSize
		if next <= addr {
			break
		}
		addr = next
	}
	if f.Regions > 0 { // threads can only start in such memory if there is some
		f.Threads = threadsInPrivate(h, pid)
	}
	return f, nil
}

// isProgramHeader recognises the start of a Windows program ("MZ" ... "PE").
func isProgramHeader(b []byte) bool {
	if len(b) < 0x40 || b[0] != 'M' || b[1] != 'Z' {
		return false
	}
	off := int(b[0x3c]) | int(b[0x3d])<<8 | int(b[0x3e])<<16 | int(b[0x3f])<<24
	return off >= 0x40 && off+4 <= len(b) && b[off] == 'P' && b[off+1] == 'E' && b[off+2] == 0 && b[off+3] == 0
}

func threadsInPrivate(proc windows.Handle, pid uint32) int {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(snap)
	var te windows.ThreadEntry32
	te.Size = uint32(unsafe.Sizeof(te))
	n := 0
	const threadQueryInformation, startAddress = 0x0040, 9 // ThreadQuerySetWin32StartAddress
	for err = windows.Thread32First(snap, &te); err == nil; err = windows.Thread32Next(snap, &te) {
		if te.OwnerProcessID != pid {
			continue
		}
		th, err := windows.OpenThread(threadQueryInformation, false, te.ThreadID)
		if err != nil {
			continue
		}
		var start uintptr
		st, _, _ := pNtQueryInformationThread.Call(uintptr(th), startAddress, uintptr(unsafe.Pointer(&start)), unsafe.Sizeof(start), 0)
		windows.CloseHandle(th)
		if st != 0 || start == 0 {
			continue
		}
		var m windows.MemoryBasicInformation
		if windows.VirtualQueryEx(proc, start, &m, unsafe.Sizeof(m)) == nil && execPrivate(&m) {
			n++
		}
	}
	return n
}

// Signed reports whether a file carries a valid signature inside it. No
// network is used.
func Signed(path string) bool {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	data := &windows.WinTrustData{
		Size:             uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:         windows.WTD_UI_NONE,
		RevocationChecks: windows.WTD_REVOKE_NONE,
		UnionChoice:      windows.WTD_CHOICE_FILE,
		StateAction:      windows.WTD_STATEACTION_VERIFY,
		ProvFlags:        windows.WTD_REVOCATION_CHECK_NONE | windows.WTD_CACHE_ONLY_URL_RETRIEVAL,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&windows.WinTrustFileInfo{
			Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: p}),
	}
	err = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	_ = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	return err == nil
}

// MemScanner decides which new programs get a look and when.
type MemScanner struct {
	emit func(*rules.Event)
	logf func(string, ...any)
	stop <-chan struct{}

	// When to look after the start. Two looks: early for what unpacks at
	// once, later for what waits.
	Delays []time.Duration

	mu      sync.Mutex
	seen    map[string]time.Time // pid|image -> when noted (the logs report a start twice)
	perFile map[string][]time.Time
	signed  map[string]sigInfo
	waiting int
	sem     chan struct{}
}

type sigInfo struct {
	ok   bool
	mod  time.Time
	size int64
}

// NewMemScanner prepares the memory check. emit receives what it finds.
func NewMemScanner(stop <-chan struct{}, emit func(*rules.Event), logf func(string, ...any)) *MemScanner {
	return &MemScanner{emit: emit, logf: logf, stop: stop, Delays: []time.Duration{5 * time.Second, 60 * time.Second},
		seen: map[string]time.Time{}, perFile: map[string][]time.Time{}, signed: map[string]sigInfo{}, sem: make(chan struct{}, 2)}
}

func (m *MemScanner) isSigned(path string) bool {
	st, err := os.Stat(path)
	if err != nil {
		return true // cannot look at the file: do not call it unsigned
	}
	m.mu.Lock()
	c, ok := m.signed[strings.ToLower(path)]
	m.mu.Unlock()
	if ok && c.mod.Equal(st.ModTime()) && c.size == st.Size() {
		return c.ok
	}
	c = sigInfo{Signed(path), st.ModTime(), st.Size()}
	m.mu.Lock()
	if len(m.signed) > 2000 {
		m.signed = map[string]sigInfo{}
	}
	m.signed[strings.ToLower(path)] = c
	m.mu.Unlock()
	return c.ok
}

// Wanted reports whether a program deserves a look: it runs from an unusual
// folder, or it is outside Windows' own folder and carries no valid signature.
func (m *MemScanner) Wanted(image string) bool {
	if image == "" || !filepath.IsAbs(image) {
		return false
	}
	if rules.MemInteresting(image) {
		return true
	}
	return !rules.MemSystemPlace(image) && !m.isSigned(image)
}

// Debugged reports whether another program is attached to this one as a
// debugger (and so can stop it and read everything it holds).
func Debugged(pid uint32) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var port uintptr
	const processDebugPort = 7
	if err := windows.NtQueryInformationProcess(h, processDebugPort, unsafe.Pointer(&port), uint32(unsafe.Sizeof(port)), nil); err != nil {
		return false
	}
	return port != 0
}

// Note is told about every program start and schedules the looks.
func (m *MemScanner) Note(ev *rules.Event) {
	if ev == nil || ev.Kind != rules.KindProc {
		return
	}
	image := strings.TrimSpace(ev.F("image"))
	pid64, err := strconv.ParseUint(strings.TrimSpace(ev.F("pid")), 10, 32)
	if err != nil || pid64 <= 4 || uint32(pid64) == uint32(os.Getpid()) || image == "" {
		return
	}
	pid := uint32(pid64)
	if self, _ := os.Executable(); strings.EqualFold(self, image) {
		return
	}
	key := strconv.Itoa(int(pid)) + "|" + strings.ToLower(image)
	now := time.Now()
	m.mu.Lock()
	if t, ok := m.seen[key]; ok && now.Sub(t) < 5*time.Minute {
		m.mu.Unlock()
		return
	}
	if len(m.seen) > 4000 {
		m.seen = map[string]time.Time{}
	}
	m.seen[key] = now
	// the same file started over and over (a build, an updater): a few looks are enough
	fk := strings.ToLower(image)
	var recent []time.Time
	for _, t := range m.perFile[fk] {
		if now.Sub(t) < 10*time.Minute {
			recent = append(recent, t)
		}
	}
	if len(recent) >= 4 || m.waiting >= 300 {
		m.perFile[fk] = recent
		m.mu.Unlock()
		return
	}
	if len(m.perFile) > 2000 {
		m.perFile = map[string][]time.Time{}
	}
	m.perFile[fk] = append(recent, now)
	m.waiting++
	m.mu.Unlock()

	// a browser started by a program from an unusual folder: looked at even
	// though the browser itself is signed and properly installed
	odd := rules.BrowserFromOddStarter(image, ev.F("parent"))
	if odd {
		// is the program that started it steering it as a debugger? Looked at
		// right away: the key is taken within the first seconds.
		go func() {
			for _, d := range []time.Duration{300 * time.Millisecond, 1200 * time.Millisecond, 3 * time.Second, 6 * time.Second} {
				select {
				case <-m.stop:
					return
				case <-time.After(d):
				}
				if Debugged(pid) {
					m.emit(&rules.Event{Kind: rules.KindMemory, Source: "Memory check", Channel: "mem", Time: time.Now(),
						Text: image + " is being debugged by " + ev.F("parent"),
						Fields: map[string]string{"image": image, "processid": strconv.Itoa(int(pid)), "pid": strconv.Itoa(int(pid)),
							"finding": "debugged", "detail": "a debugger is attached", "parent": ev.F("parent"), "parentpid": ev.F("parentpid")}})
					return
				}
			}
		}()
	}
	go func() {
		defer func() { m.mu.Lock(); m.waiting--; m.mu.Unlock() }()
		if !odd && !m.Wanted(image) {
			return
		}
		told := ""
		last := time.Duration(0)
		for _, d := range m.Delays {
			select {
			case <-m.stop:
				return
			case <-time.After(d - last):
			}
			last = d
			m.sem <- struct{}{}
			f, err := ScanMemory(pid, image)
			<-m.sem
			if err != nil {
				return // finished, protected, or the number was reused
			}
			if k := f.kind(); f.Bad() && k != told {
				told = k
				m.emit(&rules.Event{Kind: rules.KindMemory, Source: "Memory check", Channel: "mem", Time: time.Now(),
					Text: image + " " + f.detail(),
					Fields: map[string]string{"image": image, "processid": strconv.Itoa(int(pid)), "pid": strconv.Itoa(int(pid)),
						"finding": k, "detail": f.detail(), "parent": ev.F("parent")}})
			}
		}
	}()
}
