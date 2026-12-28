//go:build windows

package sources

import (
	"os"
	"strconv"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"pawlice/rules"
)

// The scan is tried on this test program itself. To look like "a program
// hidden in memory" we copy the first bytes of our own file (its header) into
// a private, executable piece of memory. Nothing in it is ever run.
func TestScanMemory(t *testing.T) {
	pid := uint32(os.Getpid())
	self, _ := os.Executable()

	before, err := ScanMemory(pid, self)
	if err != nil {
		t.Fatalf("scan of ourselves: %v", err)
	}
	if before.Bad() {
		t.Fatalf("an ordinary program must be clean, got %+v", before)
	}

	head := make([]byte, 1024)
	f, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.Read(head)
	f.Close()
	if err != nil || !isProgramHeader(head) {
		t.Fatalf("could not read our own header (%v)", err)
	}
	const size = 64 << 10
	addr, err := windows.VirtualAlloc(0, size, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.VirtualFree(addr, 0, windows.MEM_RELEASE)
	copy(unsafe.Slice((*byte)(unsafe.Pointer(addr)), len(head)), head)

	// readable and writable only: not reported
	if got, _ := ScanMemory(pid, self); got.Bad() {
		t.Errorf("memory that cannot run must not be reported: %+v", got)
	}
	var old uint32
	if err := windows.VirtualProtect(addr, size, windows.PAGE_EXECUTE_READ, &old); err != nil {
		t.Fatal(err)
	}
	got, err := ScanMemory(pid, self)
	if err != nil || got.Programs != 1 || got.Threads != 0 {
		t.Fatalf("want one hidden program and no thread, got %+v (%v)", got, err)
	}
	if got.kind() != "program" || got.Bytes < size {
		t.Errorf("kind %q, %d bytes", got.kind(), got.Bytes)
	}

	// executable private memory WITHOUT a program header (what browsers,
	// .NET and Java create all day): not reported
	head[0] = 0
	_ = windows.VirtualProtect(addr, size, windows.PAGE_READWRITE, &old)
	copy(unsafe.Slice((*byte)(unsafe.Pointer(addr)), len(head)), head)
	_ = windows.VirtualProtect(addr, size, windows.PAGE_EXECUTE_READ, &old)
	if got, _ := ScanMemory(pid, self); got.Bad() || got.Regions == 0 {
		t.Errorf("plain executable memory must not be reported (but must be seen): %+v", got)
	}

	// a wrong name for the number: refuse
	if _, err := ScanMemory(pid, `C:\somewhere\another.exe`); err == nil {
		t.Error("a reused number must be refused")
	}
}

func TestMemWanted(t *testing.T) {
	m := NewMemScanner(make(chan struct{}), func(*rules.Event) {}, func(string, ...any) {})
	sys := os.Getenv("SystemRoot")
	for path, want := range map[string]bool{
		`C:\Users\bob\Downloads\setup.exe`:         true,
		`C:\Users\bob\AppData\Local\Temp\a1\x.exe`: true,
		`C:\Users\bob\AppData\Roaming\upd\svc.exe`: true,
		`C:\Users\Public\run.exe`:                  true,
		`C:\ProgramData\x.exe`:                     true,
		sys + `\System32\notepad.exe`:              false, // part of Windows
		sys + `\explorer.exe`:                      false,
		`C:\Program Files\DoesNotExist\ghost.exe`:  false, // cannot be read: not called unsigned
		``: false,
	} {
		if got := m.Wanted(path); got != want {
			t.Errorf("Wanted(%q) = %v, want %v", path, got, want)
		}
	}
	// this test program is not signed and not in Windows' folder
	if self, _ := os.Executable(); !m.Wanted(self) {
		t.Error("an unsigned program should be wanted")
	}
	// a signed program outside the odd folders is left alone (if this PC has one)
	if ps := sys + `\System32\WindowsPowerShell\v1.0\powershell.exe`; Signed(ps) {
		t.Log("signature check works on", ps)
	}
}

// The scheduler: a start is noted, the look happens after the delay, and
// what is found reaches the rules as an alert.
func TestMemScannerFlow(t *testing.T) {
	const size = 64 << 10
	self, _ := os.Executable()
	head := make([]byte, 1024)
	f, _ := os.Open(self)
	_, _ = f.Read(head)
	f.Close()
	addr, err := windows.VirtualAlloc(0, size, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.VirtualFree(addr, 0, windows.MEM_RELEASE)
	copy(unsafe.Slice((*byte)(unsafe.Pointer(addr)), len(head)), head)
	var old uint32
	_ = windows.VirtualProtect(addr, size, windows.PAGE_EXECUTE_READ, &old)

	got := make(chan *rules.Event, 4)
	stop := make(chan struct{})
	defer close(stop)
	m := NewMemScanner(stop, func(e *rules.Event) { got <- e }, func(string, ...any) {})
	m.Delays = []time.Duration{200 * time.Millisecond, 600 * time.Millisecond}
	// Note() refuses our own process number, so call the look the way it would
	fnd, _ := ScanMemory(uint32(os.Getpid()), self)
	ev := &rules.Event{Kind: rules.KindMemory, Source: "Memory check", Channel: "mem", Text: self + " " + fnd.detail(),
		Fields: map[string]string{"image": self, "processid": strconv.Itoa(os.Getpid()), "pid": strconv.Itoa(os.Getpid()), "finding": fnd.kind(), "detail": fnd.detail()}}
	al := rules.NewEngine().Evaluate(ev)
	if al == nil || al.RuleID != "MEM-PROGRAM" || al.Score < 50 || al.Fix == nil || al.Allow == nil {
		t.Fatalf("want a MEM-PROGRAM alert with a remedy and an exception, got %+v", al)
	}
	// our own start is never looked at
	m.Note(&rules.Event{Kind: rules.KindProc, Fields: map[string]string{"image": self, "pid": strconv.Itoa(os.Getpid())}})
	select {
	case e := <-got:
		t.Errorf("we must never look at ourselves: %+v", e.Fields)
	case <-time.After(1200 * time.Millisecond):
	}
}
