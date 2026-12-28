//go:build windows

package fix

import (
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"
)

// A harmless command we start ourselves is found by its command line, the
// way a Run box alert finds it, and paused; an unrelated one is left alone.
func TestPauseByCommand(t *testing.T) {
	// a mark that no other program has in its command line
	mark := strconv.Itoa(1000 + int(time.Now().UnixNano()%8000))
	typed := "ping -n 3 127.0.0.1 -w " + mark // about two seconds
	cmd := exec.Command("ping", "-n", "3", "127.0.0.1", "-w", mark)
	other := exec.Command("ping", "-n", "3", "127.0.0.1", "-w", "9"+mark)
	if cmd.Start() != nil || other.Start() != nil {
		t.Skip("cannot start the test programs")
	}
	done, odone := make(chan struct{}), make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	go func() { _ = other.Wait(); close(odone) }()
	defer func() { _ = cmd.Process.Kill(); _ = other.Process.Kill() }()
	time.Sleep(300 * time.Millisecond)

	procs, name, err := pauseByCommand(typed)
	if err != nil || len(procs) != 1 || procs[0].PID != cmd.Process.Pid || name == "" {
		t.Fatalf("paused %+v (%q): %v", procs, name, err)
	}
	select {
	case <-odone: // the other one was not touched
	case <-time.After(10 * time.Second):
		t.Fatal("an unrelated program was paused too")
	}
	select {
	case <-done:
		t.Fatal("the command finished although it was on pause")
	case <-time.After(3 * time.Second):
	}
	// "Yes": the paused command can still be found and stopped
	if msg, err := killByCommand(typed); err != nil {
		t.Fatalf("stop: %q %v", msg, err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("it was not stopped")
	}
	if _, _, err := pauseByCommand(typed); err == nil {
		t.Error("nothing is running that command any more: pausing must fail")
	}
	// a program that has been running for a while is never "what the Run box
	// just started", whatever its command line says
	if age, ok := runningFor(uint32(os.Getppid())); !ok || age <= 0 {
		t.Errorf("start time of the parent: %v %v", age, ok)
	}
	if _, _, err := pauseByCommand("calc"); err == nil {
		t.Error("a command too short to find safely must be refused")
	}
}
