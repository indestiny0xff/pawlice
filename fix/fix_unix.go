//go:build !windows

// Package fix carries out the remedies the cat proposes. On Linux and Mac it
// can stop a program (and what it started), lock a file away, take a line
// out of a start-up file, and lock a user account.
package fix

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"pawlice/core"
	"pawlice/rules"
)

// Apply carries out one remedy and returns a short sentence for the user.
func Apply(f *rules.Fix) (string, error) {
	switch f.Kind {
	case rules.FixKill:
		return killPID(f.Target, f.Arg)
	case rules.FixQuarantine:
		return Quarantine(f.Target, filepath.Join(core.DataDir(), "quarantine"))
	case rules.FixLineDel:
		return lineDel(f.Target, f.Arg)
	case rules.FixUserOff:
		return userOff(f.Target)
	}
	return "", fmt.Errorf("I don't know how to do that here")
}

// Programs the computer cannot live without: never stop these.
var reVital = regexp.MustCompile(`^(systemd.*|init|launchd|kernel_task|windowserver|loginwindow|xorg|xwayland|gnome-shell|gnome-session.*|plasmashell|kwin.*|sddm.*|gdm.*|lightdm.*|dbus-daemon|dbus-broker.*|networkmanager|wpa_supplicant|pipewire.*|pulseaudio|wireplumber|finder|dock|systemuiserver|pawlice|sshd|login|agetty)$`)

type proc struct {
	pid, ppid int
	name      string
}

func snapshot() []proc {
	out, err := exec.Command("ps", "-axo", "pid=,ppid=,comm=").Output()
	if err != nil {
		return nil
	}
	var ps []proc
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		if len(f) < 3 {
			continue
		}
		pid, _ := strconv.Atoi(f[0])
		ppid, _ := strconv.Atoi(f[1])
		ps = append(ps, proc{pid, ppid, strings.Join(f[2:], " ")})
	}
	return ps
}

func imageOf(pid int, ps []proc) string {
	if runtime.GOOS == "linux" {
		if t, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe"); err == nil {
			return strings.TrimSuffix(t, " (deleted)")
		}
	}
	for _, p := range ps {
		if p.pid == pid {
			return p.name
		}
	}
	return ""
}

func killPID(pidText, image string) (string, error) {
	pid, err := strconv.Atoi(strings.TrimSpace(pidText))
	if err != nil || pid <= 1 || pid == os.Getpid() {
		return "", errors.New("that is not something I can stop")
	}
	ps := snapshot()
	now := imageOf(pid, ps)
	if now == "" {
		return "It had already stopped by itself: nothing left to do.", nil
	}
	name := filepath.Base(now)
	// The number of a finished program can be given to a new one: make sure
	// it is still the same program before touching it.
	if image != "" && filepath.Base(image) != name {
		return "It had already stopped by itself: nothing left to do.", nil
	}
	if reVital.MatchString(strings.ToLower(name)) {
		return "", fmt.Errorf("%s is a vital part of the system, I won't stop it", name)
	}
	kids := map[int][]int{}
	for _, p := range ps {
		kids[p.ppid] = append(kids[p.ppid], p.pid)
	}
	var all []int
	var walk func(int, int)
	walk = func(p, depth int) {
		if depth > 12 || len(all) > 400 {
			return
		}
		for _, k := range kids[p] {
			walk(k, depth+1)
		}
		all = append(all, p)
	}
	walk(pid, 0)
	_ = syscall.Kill(pid, syscall.SIGSTOP) // freeze it first so it cannot start anything new
	n := 0
	for _, p := range all {
		if p > 1 && p != os.Getpid() && syscall.Kill(p, syscall.SIGKILL) == nil {
			n++
		}
	}
	if n == 0 {
		return "", fmt.Errorf("I could not stop %s", name)
	}
	if n > 1 {
		return fmt.Sprintf("I stopped %s and everything it had started.", name), nil
	}
	return fmt.Sprintf("I stopped %s.", name), nil
}

// Quarantine moves a file into a locked folder. Nothing is deleted.
func Quarantine(path, dir string) (string, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return "", errors.New("the file was already gone")
	}
	if st.IsDir() {
		return "", errors.New("that is a folder, not a file")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	dst := filepath.Join(dir, time.Now().Format("20060102-150405")+"-"+filepath.Base(path)+".locked")
	if err := os.Rename(path, dst); err != nil {
		if err := copyFile(path, dst); err != nil {
			return "", err
		}
		if err := os.Remove(path); err != nil {
			return "", err
		}
	}
	_ = os.Chmod(dst, 0o400)
	return fmt.Sprintf("I locked %s away. It can no longer start, and nothing was deleted.", filepath.Base(path)), nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o400)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// lineDel takes one line out of a text file, keeping a copy of the file as it
// was in the quarantine folder.
func lineDel(path, line string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", errors.New("I could not read that file")
	}
	want := strings.TrimSpace(line)
	var keep []string
	removed := 0
	for _, l := range strings.Split(string(b), "\n") {
		if want != "" && strings.TrimSpace(l) == want {
			removed++
			continue
		}
		keep = append(keep, l)
	}
	if removed == 0 {
		return "The line was already gone: nothing left to do.", nil
	}
	qdir := filepath.Join(core.DataDir(), "quarantine")
	if os.MkdirAll(qdir, 0o700) == nil {
		_ = os.WriteFile(filepath.Join(qdir, time.Now().Format("20060102-150405")+"-"+filepath.Base(path)+".before"), b, 0o400)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0) // same file: owner and rights stay as they were
	if err != nil {
		return "", err
	}
	if _, err := f.WriteString(strings.Join(keep, "\n")); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return fmt.Sprintf("I removed that line from %s. I kept a copy of the file as it was, just in case.", filepath.Base(path)), nil
}

var reUser = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)

func userOff(name string) (string, error) {
	if !reUser.MatchString(name) || name == "root" {
		return "", errors.New("that is not an account I can lock")
	}
	var err error
	if runtime.GOOS == "darwin" {
		err = exec.Command("/usr/bin/pwpolicy", "-u", name, "disableuser").Run()
	} else {
		if err = exec.Command("usermod", "-L", "-e", "1", name).Run(); err != nil {
			err = exec.Command("passwd", "-l", name).Run()
		}
	}
	if err != nil {
		return "", fmt.Errorf("I could not lock the account %s", name)
	}
	return fmt.Sprintf("I locked the account %s. Nobody can log in with it any more, and nothing was deleted.", name), nil
}

// ------------------------------------------------------------------- pause

// The Run box only exists on Windows.
func pauseByCommand(string) ([]Frozen, string, error) {
	return nil, "", errors.New("not on this system")
}

func pauseStarted([]int) ([]Frozen, string, error) {
	return nil, "", errors.New("not on this system")
}

func pauseLeftBy(string) ([]Frozen, string, error) {
	return nil, "", errors.New("not on this system")
}

// pauseTree freezes a program and everything it started. Nothing is closed
// or lost: resumeProcs sets it going again exactly where it was.
func pauseTree(pidText, image string) ([]Frozen, string, error) {
	pid, err := strconv.Atoi(strings.TrimSpace(pidText))
	if err != nil || pid <= 1 || pid == os.Getpid() {
		return nil, "", errors.New("that is not something I can pause")
	}
	ps := snapshot()
	now := imageOf(pid, ps)
	if now == "" {
		return nil, "", errors.New("it had already finished")
	}
	name := filepath.Base(now)
	if image != "" && filepath.Base(image) != name {
		return nil, "", errors.New("it had already finished")
	}
	if reVital.MatchString(strings.ToLower(name)) {
		return nil, "", fmt.Errorf("%s is a vital part of the system", name)
	}
	kids := map[int][]int{}
	for _, p := range ps {
		kids[p.ppid] = append(kids[p.ppid], p.pid)
	}
	order := []int{pid} // parents first, so they cannot start anything new
	var walk func(int, int)
	walk = func(p, depth int) {
		if depth > 12 || len(order) > 400 {
			return
		}
		for _, k := range kids[p] {
			order = append(order, k)
			walk(k, depth+1)
		}
	}
	walk(pid, 0)
	var out []Frozen
	for _, p := range order {
		n := filepath.Base(imageOf(p, ps))
		if p <= 1 || p == os.Getpid() || n == "." || reVital.MatchString(strings.ToLower(n)) {
			continue
		}
		if syscall.Kill(p, syscall.SIGSTOP) == nil {
			out = append(out, Frozen{PID: p, Name: n})
		}
	}
	if len(out) == 0 || out[0].PID != pid {
		resumeProcs(out)
		return nil, "", fmt.Errorf("I could not pause %s", name)
	}
	return out, name, nil
}

func alive(f Frozen) bool {
	return filepath.Base(imageOf(f.PID, snapshot())) == f.Name
}

// resumeProcs sets paused programs going again, children first.
func resumeProcs(list []Frozen) int {
	ps := snapshot()
	n := 0
	for i := len(list) - 1; i >= 0; i-- {
		f := list[i]
		if filepath.Base(imageOf(f.PID, ps)) != f.Name {
			continue // gone, or the number now belongs to another program
		}
		if syscall.Kill(f.PID, syscall.SIGCONT) == nil {
			n++
		}
	}
	return n
}
