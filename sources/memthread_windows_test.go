//go:build windows

package sources

import (
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"pawlice/rules"
)

// sleepingThread makes this process look like one that runs code from memory:
// it writes a few bytes of machine code into fresh private memory and starts
// a thread there. The code does one thing only: it calls Windows' own Sleep
// and waits forever. It reads nothing, writes nothing, and uses no processor
// time. It ends with the process.
func sleepingThread(t *testing.T) uintptr {
	if runtime.GOARCH != "amd64" {
		t.Skip("the test code is written for 64-bit Intel/AMD processors")
	}
	k32 := windows.NewLazySystemDLL("kernel32.dll")
	sleep := k32.NewProc("Sleep")
	if err := sleep.Find(); err != nil {
		t.Skip(err)
	}
	code := []byte{
		0x48, 0x83, 0xEC, 0x28, // sub rsp, 40        room for the call
		0xB9, 0xFF, 0xFF, 0xFF, 0xFF, // mov ecx, -1  "forever"
		0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, // mov rax, <address of Sleep>
		0xFF, 0xD0, // call rax
		0x48, 0x83, 0xC4, 0x28, // add rsp, 40
		0xC3, // ret
	}
	binary.LittleEndian.PutUint64(code[11:], uint64(sleep.Addr()))
	addr, err := windows.VirtualAlloc(0, 4096, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		t.Fatal(err)
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(addr)), len(code)), code)
	var old uint32
	if err := windows.VirtualProtect(addr, 4096, windows.PAGE_EXECUTE_READ, &old); err != nil {
		t.Fatal(err)
	}
	h, _, e := k32.NewProc("CreateThread").Call(0, 0, addr, 0, 0, 0)
	if h == 0 {
		t.Fatalf("could not start the test thread: %v", e)
	}
	windows.CloseHandle(windows.Handle(h))
	time.Sleep(200 * time.Millisecond)
	return addr
}

// The helper: a separate process with such a thread, which then just waits.
func TestHelperSleepingThread(t *testing.T) {
	if os.Getenv("PAWLICE_TEST_HELPER") != "thread" {
		t.Skip("only run as a helper by TestMemThread")
	}
	sleepingThread(t)
	time.Sleep(20 * time.Second)
}

// A real case of "a thread started inside memory that is not a file", in a
// separate process, found the same way the service would find it.
func TestMemThread(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("64-bit Intel/AMD only")
	}
	self, _ := os.Executable()

	// 1. an ordinary child of the same program: nothing to report
	plain := exec.Command(self, "-test.run=TestHelperSleepingThread")
	plain.Env = append(os.Environ(), "PAWLICE_TEST_HELPER=")
	// (it skips at once; scan a longer-lived ordinary program instead)
	_ = plain.Run()
	ping := exec.Command("ping", "-n", "4", "127.0.0.1")
	if err := ping.Start(); err == nil {
		time.Sleep(500 * time.Millisecond)
		if f, err := ScanMemory(uint32(ping.Process.Pid), ping.Path); err != nil || f.Bad() {
			t.Errorf("an ordinary program must be clean: %+v (%v)", f, err)
		}
		_ = ping.Process.Kill()
		_ = ping.Wait()
	}

	// 2. the helper with the sleeping thread. It runs from its own copy of
	// this program: the scanner never looks at the program it is part of.
	helper := filepath.Join(t.TempDir(), "helper.exe")
	if b, err := os.ReadFile(self); err != nil || os.WriteFile(helper, b, 0o755) != nil {
		t.Fatal("could not copy the helper")
	}
	self = helper
	child := exec.Command(self, "-test.run=TestHelperSleepingThread")
	child.Env = append(os.Environ(), "PAWLICE_TEST_HELPER=thread")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	pid := uint32(child.Process.Pid)
	var f MemFinding
	var err error
	for i := 0; i < 40; i++ { // wait for the helper to get going
		time.Sleep(250 * time.Millisecond)
		if f, err = ScanMemory(pid, self); err == nil && f.Threads > 0 {
			break
		}
	}
	if err != nil || f.Threads != 1 || f.Programs != 0 {
		t.Fatalf("want exactly one thread in private memory and no hidden program, got %+v (%v)", f, err)
	}
	if f.kind() != "thread" {
		t.Errorf("kind = %q", f.kind())
	}

	// 3. the whole path: a start is noted, the look happens, the rule fires
	got := make(chan *rules.Event, 4)
	stop := make(chan struct{})
	defer close(stop)
	m := NewMemScanner(stop, func(e *rules.Event) { got <- e }, func(string, ...any) {})
	m.Delays = []time.Duration{200 * time.Millisecond, 800 * time.Millisecond}
	m.Note(&rules.Event{Kind: rules.KindProc, Fields: map[string]string{"image": self, "pid": strconv.Itoa(int(pid))}})
	select {
	case e := <-got:
		al := rules.NewEngine().Evaluate(e)
		if al == nil || al.RuleID != "MEM-THREAD" || al.Score < 70 {
			t.Fatalf("want a MEM-THREAD alert of 70 or more, got %+v", al)
		}
		if al.Fix == nil || al.Fix.Kind != rules.FixKill || al.Fix.Target != strconv.Itoa(int(pid)) {
			t.Errorf("the remedy should stop the helper (pid %d): %+v", pid, al.Fix)
		}
		t.Logf("alert: %s, score %d, %s", al.RuleID, al.Score, al.Evidence)
	case <-time.After(5 * time.Second):
		t.Fatal("the memory check reported nothing")
	}
	// the second look must not repeat the same finding
	select {
	case e := <-got:
		t.Errorf("the same finding was reported twice: %+v", e.Fields)
	case <-time.After(1500 * time.Millisecond):
	}
}

// Both findings at once in this very process: the score must go up.
func TestMemBoth(t *testing.T) {
	sleepingThread(t)
	self, _ := os.Executable()
	head := make([]byte, 1024)
	fh, _ := os.Open(self)
	_, _ = fh.Read(head)
	fh.Close()
	addr, err := windows.VirtualAlloc(0, 8192, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		t.Fatal(err)
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(addr)), len(head)), head)
	var old uint32
	_ = windows.VirtualProtect(addr, 8192, windows.PAGE_EXECUTE_READ, &old)

	f, err := ScanMemory(uint32(os.Getpid()), self)
	if err != nil || f.Programs < 1 || f.Threads < 1 {
		t.Fatalf("want both findings, got %+v (%v)", f, err)
	}
	al := rules.NewEngine().Evaluate(&rules.Event{Kind: rules.KindMemory, Text: self,
		Fields: map[string]string{"image": self, "processid": strconv.Itoa(os.Getpid()), "finding": f.kind(), "detail": f.detail()}})
	if al == nil || al.Score < 84 {
		t.Fatalf("both findings should score 84 or more, got %+v", al)
	}
	t.Logf("both: %s, score %d", al.RuleID, al.Score)
}
