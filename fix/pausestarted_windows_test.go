//go:build windows

package fix

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A program known by its process number is paused with what it started; when
// it has already finished, what it left running is paused in its place.
func TestPauseStarted(t *testing.T) {
	stop := func(list []Frozen) {
		for _, f := range list {
			if p, err := os.FindProcess(f.PID); err == nil {
				_ = p.Kill()
			}
		}
	}
	// still running: cmd waits for ping
	cmd := exec.Command("cmd", "/c", "ping -n 20 127.0.0.1 >nul")
	if cmd.Start() != nil {
		t.Skip("cannot start the test program")
	}
	go func() { _ = cmd.Wait() }()
	time.Sleep(500 * time.Millisecond)
	list, name, err := pauseStarted([]int{cmd.Process.Pid})
	defer stop(list)
	if err != nil || len(list) < 2 || list[0].PID != cmd.Process.Pid || !strings.EqualFold(name, "cmd.exe") {
		t.Fatalf("running program: %+v %q %v", list, name, err)
	}
	ping := false
	for _, f := range list {
		ping = ping || strings.EqualFold(f.Name, "PING.EXE")
	}
	if !ping {
		t.Errorf("what it started was not paused: %+v", list)
	}

	// already finished: cmd starts ping and leaves
	gone := exec.Command("cmd", "/c", "start", "", "/b", "ping", "-n", "20", "127.0.0.1")
	if gone.Start() != nil {
		t.Skip("cannot start the test program")
	}
	_ = gone.Wait()
	time.Sleep(300 * time.Millisecond)
	left, name, err := pauseStarted([]int{gone.Process.Pid})
	defer stop(left)
	if err != nil || len(left) == 0 || !strings.EqualFold(name, "PING.EXE") {
		t.Fatalf("finished program: %+v %q %v", left, name, err)
	}
	for _, f := range left {
		if f.PID == gone.Process.Pid {
			t.Errorf("the finished program cannot be in the list: %+v", left)
		}
	}
	// the same through the door every other alert uses
	resumeProcs(left)
	again, _, err := pauseLeftBy(strconv.Itoa(gone.Process.Pid))
	defer stop(again)
	if err != nil || len(again) == 0 {
		t.Fatalf("pauseLeftBy: %+v %v", again, err)
	}
	if _, _, err := pauseLeftBy(strconv.Itoa(os.Getpid())); err == nil {
		t.Error("a running program's number: must fail")
	}
	// nothing known, or a number nobody has
	if _, _, err := pauseStarted(nil); err == nil {
		t.Error("no number: must fail")
	}
	if _, _, err := pauseStarted([]int{3999996}); err == nil {
		t.Error("unknown number: must fail")
	}
}
