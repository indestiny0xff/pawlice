package fix

import (
	"os/exec"
	"runtime"
	"strconv"
	"testing"
	"time"
)

// A harmless program we start ourselves is put on pause: it must not finish
// while paused, however long we wait, and must finish once it is resumed.
func TestPauseAndResume(t *testing.T) {
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("ping", "-n", "3", "127.0.0.1") // about two seconds
	} else {
		cmd = exec.Command("sleep", "2")
	}
	if err := cmd.Start(); err != nil {
		t.Skip("cannot start the test program:", err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	defer func() { _ = cmd.Process.Kill() }()
	time.Sleep(300 * time.Millisecond)

	procs, name, err := pauseTree(strconv.Itoa(cmd.Process.Pid), cmd.Path)
	if err != nil {
		t.Fatalf("pause: %v", err)
	}
	if len(procs) == 0 || procs[0].PID != cmd.Process.Pid || name == "" {
		t.Fatalf("paused %+v (%q)", procs, name)
	}
	if !alive(procs[0]) {
		t.Error("a paused program should still be there")
	}
	select {
	case <-done:
		t.Fatal("the program finished although it was on pause")
	case <-time.After(5 * time.Second): // well past its normal running time
	}
	if n := resumeProcs(procs); n != len(procs) {
		t.Errorf("resumed %d of %d", n, len(procs))
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the program did not continue after being resumed")
	}
	if alive(procs[0]) {
		t.Error("it finished: it should be gone")
	}
	// resuming something that is gone does nothing and must not fail
	if n := resumeProcs(procs); n != 0 {
		t.Errorf("resumed %d gone program(s)", n)
	}
	// a wrong name for the number: refuse (the number was reused)
	if _, _, err := pauseTree(strconv.Itoa(cmd.Process.Pid), "something-else.exe"); err == nil {
		t.Error("pausing a program that is gone should fail")
	}
}
