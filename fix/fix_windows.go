//go:build windows

// Package fix carries out the one-tap remedies the cat offers ("Want me to
// stop it?"). Each remedy is small, targeted and, where possible, reversible.
package fix

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"pawlice/core"
	"pawlice/rules"
)

// Apply runs a remedy and returns a short, plain sentence about what was done.
func Apply(f *rules.Fix) (string, error) {
	switch f.Kind {
	case rules.FixKill:
		return killPID(f.Target, f.Arg)
	case rules.FixKillCmd:
		return killByCommand(f.Arg)
	case rules.FixRegDelete:
		return regDelete(f.Target, f.Arg)
	case rules.FixRegSet:
		return regSet(f.Target, f.Arg, f.Old)
	case rules.FixQuarantine:
		return Quarantine(f.Target, filepath.Join(core.DataDir(), "quarantine"))
	case rules.FixTaskOff:
		return taskOff(f.Target)
	case rules.FixSvcOff:
		return svcOff(f.Target)
	case rules.FixUserOff:
		return userOff(f.Target)
	}
	return "", errors.New("I don't know how to do that")
}

// ---------------------------------------------------------------- processes

var protected = map[string]bool{"system": true, "smss.exe": true, "csrss.exe": true, "wininit.exe": true, "winlogon.exe": true,
	"services.exe": true, "lsass.exe": true, "svchost.exe": true, "dwm.exe": true, "explorer.exe": true, "fontdrvhost.exe": true,
	"registry": true, "memory compression": true, strings.ToLower(core.ExeName): true}

type procInfo struct {
	pid, ppid uint32
	exe       string
}

func snapshot() []procInfo {
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(h)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	var out []procInfo
	for err = windows.Process32First(h, &e); err == nil; err = windows.Process32Next(h, &e) {
		out = append(out, procInfo{e.ProcessID, e.ParentProcessID, windows.UTF16ToString(e.ExeFile[:])})
	}
	return out
}

func imagePath(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

func commandLine(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]byte, 16<<10)
	var n uint32
	const processCommandLineInformation = 60
	if err := windows.NtQueryInformationProcess(h, processCommandLineInformation, unsafe.Pointer(&buf[0]), uint32(len(buf)), &n); err != nil {
		return ""
	}
	us := (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0]))
	return us.String()
}

// killTree ends a process and everything it started.
func killTree(root uint32, procs []procInfo) int {
	kids := map[uint32][]uint32{}
	for _, p := range procs {
		kids[p.ppid] = append(kids[p.ppid], p.pid)
	}
	var order []uint32
	seen := map[uint32]bool{}
	var walk func(uint32)
	walk = func(pid uint32) {
		if seen[pid] || len(order) > 200 {
			return
		}
		seen[pid] = true
		for _, k := range kids[pid] {
			walk(k)
		}
		order = append(order, pid) // children first
	}
	walk(root)
	names := map[uint32]string{}
	for _, p := range procs {
		names[p.pid] = strings.ToLower(p.exe)
	}
	n := 0
	self := uint32(os.Getpid())
	for _, pid := range order {
		if pid <= 4 || pid == self || protected[names[pid]] {
			continue
		}
		h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid)
		if err != nil {
			continue
		}
		if windows.TerminateProcess(h, 1) == nil {
			n++
		}
		windows.CloseHandle(h)
	}
	return n
}

func killPID(pidText, image string) (string, error) {
	p, err := strconv.ParseUint(strings.TrimSpace(pidText), 10, 32)
	if err != nil || p <= 4 {
		return "", errors.New("I lost track of that program")
	}
	pid := uint32(p)
	procs := snapshot()
	name := ""
	for _, pr := range procs {
		if pr.pid == pid {
			name = pr.exe
		}
	}
	if name == "" {
		return "", errors.New("it had already finished by itself, so there was nothing left to stop")
	}
	if protected[strings.ToLower(name)] {
		return "", errors.New("that is a part of Windows itself; stopping it would crash the PC, so I left it alone")
	}
	// Make sure the number still belongs to the same program.
	now := imagePath(pid)
	if image != "" && now != "" && !strings.EqualFold(filepath.Base(image), filepath.Base(now)) {
		return "", errors.New("it had already finished by itself, so there was nothing left to stop")
	}
	if image == "" && !regexp.MustCompile(`(?i)^(powershell|pwsh|powershell_ise)\.exe$`).MatchString(name) {
		return "", errors.New("it had already finished by itself, so there was nothing left to stop")
	}
	if killTree(pid, procs) == 0 {
		return "", errors.New("Windows did not let me stop it")
	}
	return "I stopped " + name + " and everything it had started.", nil
}

// runningCommand finds the programs whose command line contains what was
// typed in the Run box.
func runningCommand(cmd string, procs []procInfo) ([]procInfo, error) {
	if len(strings.TrimSpace(cmd)) < 8 {
		return nil, errors.New("the command was too short for me to find it safely")
	}
	self := uint32(os.Getpid())
	var out []procInfo
	for _, p := range procs {
		if p.pid <= 4 || p.pid == self || protected[strings.ToLower(p.exe)] {
			continue
		}
		if cl := commandLine(p.pid); cl != "" && rules.RunBoxMatch(cmd, cl) {
			out = append(out, p)
		}
	}
	return out, nil
}

// How long after it started a program can still be "what the Run box just
// started". The Run box is checked every second.
const runBoxWindow = 2 * time.Minute

// runningFor tells how long ago a program started.
func runningFor(pid uint32) (time.Duration, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0, false
	}
	defer windows.CloseHandle(h)
	var c, e, k, u windows.Filetime
	if windows.GetProcessTimes(h, &c, &e, &k, &u) != nil {
		return 0, false
	}
	return time.Since(time.Unix(0, c.Nanoseconds())), true
}

// pauseStarted freezes the programs with these process numbers, each with
// all it started. A program that has already finished cannot be frozen, but
// what it started and left running can: those are frozen in its place.
func pauseStarted(pids []int) ([]Frozen, string, error) {
	if len(pids) == 0 {
		return nil, "", errors.New("no program known")
	}
	procs := snapshot()
	live := map[uint32]procInfo{}
	for _, p := range procs {
		live[p.pid] = p
	}
	recent := func(pid uint32) bool {
		age, ok := runningFor(pid)
		return ok && age <= runBoxWindow
	}
	var roots []procInfo
	for _, n := range pids {
		pid := uint32(n)
		if p, ok := live[pid]; ok && recent(pid) {
			roots = append(roots, p)
			continue
		}
		// gone (or its number was given to another program since): its children
		for _, p := range procs {
			if p.ppid == pid && recent(p.pid) {
				roots = append(roots, p)
			}
		}
	}
	var all []Frozen
	seen := map[int]bool{}
	name := ""
	for _, p := range roots {
		if seen[int(p.pid)] {
			continue
		}
		list, n, err := pauseTree(strconv.Itoa(int(p.pid)), p.exe)
		if err != nil {
			continue
		}
		if name == "" {
			name = n
		}
		for _, f := range list {
			if !seen[f.PID] {
				seen[f.PID] = true
				all = append(all, f)
			}
		}
	}
	if len(all) == 0 {
		return nil, "", errors.New("it had already finished")
	}
	return all, name, nil
}

// pauseLeftBy freezes what a program that has already finished had started
// and left running. Nothing is done when the number belongs to a running
// program: it may have been given to another one since.
func pauseLeftBy(pidText string) ([]Frozen, string, error) {
	n, err := strconv.ParseUint(strings.TrimSpace(pidText), 10, 32)
	if err != nil || n <= 4 {
		return nil, "", errors.New("I lost track of that program")
	}
	for _, p := range snapshot() {
		if p.pid == uint32(n) {
			return nil, "", errors.New("that number belongs to another program now")
		}
	}
	return pauseStarted([]int{int(n)})
}

// pauseByCommand freezes every program running that command, with all it started.
func pauseByCommand(cmd string) ([]Frozen, string, error) {
	found, err := runningCommand(cmd, snapshot())
	if err != nil {
		return nil, "", err
	}
	var all []Frozen
	seen := map[int]bool{}
	name := ""
	for _, p := range found {
		if seen[int(p.pid)] { // already frozen as the child of another match
			continue
		}
		// Only what started a moment ago: an older program that merely has the
		// same words in its command line (a terminal, an editor) is not it.
		if age, ok := runningFor(p.pid); !ok || age > runBoxWindow {
			continue
		}
		list, n, err := pauseTree(strconv.Itoa(int(p.pid)), p.exe)
		if err != nil {
			continue
		}
		if name == "" {
			name = n
		}
		for _, f := range list {
			if !seen[f.PID] {
				seen[f.PID] = true
				all = append(all, f)
			}
		}
	}
	if len(all) == 0 {
		return nil, "", errors.New("it had already finished")
	}
	return all, name, nil
}

func killByCommand(cmd string) (string, error) {
	procs := snapshot()
	found, err := runningCommand(cmd, procs)
	if err != nil {
		return "", err
	}
	n := 0
	for _, p := range found {
		n += killTree(p.pid, procs)
	}
	if n == 0 {
		return "", errors.New("it had already finished, so there was nothing left to stop. Please follow the advice I gave you")
	}
	return fmt.Sprintf("I stopped it (%d program(s) ended).", n), nil
}

// ----------------------------------------------------------------- registry

func openKey(target string, access uint32) (registry.Key, error) {
	var root registry.Key
	var path string
	switch {
	case strings.HasPrefix(target, `HKLM\`):
		root, path = registry.LOCAL_MACHINE, target[5:]
	case strings.HasPrefix(target, `HKU\`):
		root, path = registry.USERS, target[4:]
	default:
		return 0, errors.New("I don't recognise that setting")
	}
	return registry.OpenKey(root, path, access)
}

func regDelete(target, name string) (string, error) {
	k, err := openKey(target, registry.SET_VALUE)
	if err != nil {
		return "", errors.New("the setting was already gone")
	}
	defer k.Close()
	if err := k.DeleteValue(name); err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return "", errors.New("the setting was already gone")
		}
		return "", errors.New("Windows did not let me remove it")
	}
	return "I removed it. It won't start by itself anymore.", nil
}

func regSet(target, name, old string) (string, error) {
	k, err := openKey(target, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return "", errors.New("Windows did not let me change it back")
	}
	defer k.Close()
	_, typ, gerr := k.GetValue(name, nil)
	if gerr != nil {
		typ = registry.SZ
		if _, e := strconv.ParseUint(old, 10, 32); e == nil && old != "" {
			typ = registry.DWORD
		}
	}
	switch typ {
	case registry.DWORD:
		v, e := strconv.ParseUint(old, 10, 32)
		if e != nil {
			err = k.DeleteValue(name)
		} else {
			err = k.SetDWordValue(name, uint32(v))
		}
	case registry.QWORD:
		v, _ := strconv.ParseUint(old, 10, 64)
		err = k.SetQWordValue(name, v)
	case registry.MULTI_SZ:
		err = k.SetStringsValue(name, strings.Split(old, "; "))
	case registry.EXPAND_SZ:
		err = k.SetExpandStringValue(name, old)
	default:
		err = k.SetStringValue(name, old)
	}
	if err != nil {
		return "", errors.New("Windows did not let me change it back")
	}
	return "I put the setting back the way it was.", nil
}

// -------------------------------------------------------------------- files

// Quarantine moves a file into a locked-away folder, where it can no longer
// run by accident. Nothing is deleted.
func Quarantine(path, dir string) (string, error) {
	if _, err := os.Stat(path); err != nil {
		return "", errors.New("the file was already gone")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", errors.New("I could not prepare the locked folder")
	}
	dst := filepath.Join(dir, time.Now().Format("20060102-150405")+"_"+filepath.Base(path)+".locked")
	if err := os.Rename(path, dst); err != nil {
		if err = copyFile(path, dst); err != nil {
			return "", errors.New("Windows did not let me move the file")
		}
		if err = os.Remove(path); err != nil {
			os.Remove(dst)
			return "", errors.New("Windows did not let me move the file")
		}
	}
	return "I locked the file away in " + dir + ". Nothing was deleted.", nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err = io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(dst)
		return err
	}
	return out.Close()
}

// ------------------------------------------------- tasks, services, accounts

func run(name string, args ...string) error {
	cmd := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", name), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	return cmd.Run()
}

func taskOff(name string) (string, error) {
	if strings.ContainsAny(name, `"/`) {
		return "", errors.New("that task has an odd name, I left it alone")
	}
	if err := run("schtasks.exe", "/Change", "/TN", `\`+name, "/DISABLE"); err != nil {
		return "", errors.New("Windows did not let me switch the task off")
	}
	return "I switched the task off. It is still there (Task Scheduler) but it won't run.", nil
}

func svcOff(name string) (string, error) {
	m, err := mgr.Connect()
	if err != nil {
		return "", errors.New("Windows did not let me reach its services")
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return "", errors.New("the service was already gone")
	}
	defer s.Close()
	s.Control(svc.Stop)
	c, err := s.Config()
	if err == nil {
		c.StartType = mgr.StartDisabled
		err = s.UpdateConfig(c)
	}
	if err != nil {
		return "", errors.New("Windows did not let me switch the service off")
	}
	return "I stopped the service and told Windows not to start it again.", nil
}

var reUser = regexp.MustCompile(`^[^"/\\\[\]:;|=,+*?<>\s][^"/\\\[\]:;|=,+*?<>]{0,19}$`)

func userOff(name string) (string, error) {
	if !reUser.MatchString(name) {
		return "", errors.New("that account has an odd name, I left it alone")
	}
	if err := run("net.exe", "user", name, "/active:no"); err != nil {
		return "", errors.New("Windows did not let me lock the account")
	}
	return "I locked the account '" + name + "'. Nobody can sign in with it now.", nil
}

// ------------------------------------------------------------------- pause

var (
	ntdll             = windows.NewLazySystemDLL("ntdll.dll")
	pNtSuspendProcess = ntdll.NewProc("NtSuspendProcess")
	pNtResumeProcess  = ntdll.NewProc("NtResumeProcess")
)

const processSuspendResume = 0x0800

func suspendResume(pid uint32, p *windows.LazyProc) bool {
	h, err := windows.OpenProcess(processSuspendResume, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	st, _, _ := p.Call(uintptr(h))
	return st == 0
}

// pauseTree freezes a program and everything it started. Nothing is closed
// or lost: resumeProcs sets it going again exactly where it was.
func pauseTree(pidText, image string) ([]Frozen, string, error) {
	p, err := strconv.ParseUint(strings.TrimSpace(pidText), 10, 32)
	if err != nil || p <= 4 || uint32(p) == uint32(os.Getpid()) {
		return nil, "", errors.New("I lost track of that program")
	}
	root := uint32(p)
	procs := snapshot()
	names := map[uint32]string{}
	kids := map[uint32][]uint32{}
	for _, pr := range procs {
		names[pr.pid] = pr.exe
		kids[pr.ppid] = append(kids[pr.ppid], pr.pid)
	}
	name := names[root]
	if name == "" {
		return nil, "", errors.New("it had already finished")
	}
	if protected[strings.ToLower(name)] {
		return nil, "", errors.New("that is a part of Windows itself")
	}
	// Make sure the number still belongs to the same program.
	if now := imagePath(root); image == "" || (now != "" && !strings.EqualFold(filepath.Base(image), filepath.Base(now))) {
		return nil, "", errors.New("it had already finished")
	}
	var order []uint32
	seen := map[uint32]bool{}
	var walk func(uint32)
	walk = func(pid uint32) {
		if seen[pid] || len(order) > 200 {
			return
		}
		seen[pid] = true
		order = append(order, pid) // parents first, so they cannot start anything new
		for _, k := range kids[pid] {
			walk(k)
		}
	}
	walk(root)
	var out []Frozen
	self := uint32(os.Getpid())
	for _, pid := range order {
		if pid <= 4 || pid == self || protected[strings.ToLower(names[pid])] {
			continue
		}
		if suspendResume(pid, pNtSuspendProcess) {
			out = append(out, Frozen{PID: int(pid), Name: names[pid]})
		}
	}
	if len(out) == 0 || out[0].PID != int(root) {
		resumeProcs(out)
		return nil, "", errors.New("Windows did not let me pause it")
	}
	return out, name, nil
}

func alive(f Frozen) bool {
	for _, pr := range snapshot() {
		if int(pr.pid) == f.PID {
			return strings.EqualFold(pr.exe, f.Name)
		}
	}
	return false
}

// resumeProcs sets paused programs going again, children first.
func resumeProcs(list []Frozen) int {
	names := map[int]string{}
	for _, pr := range snapshot() {
		names[int(pr.pid)] = pr.exe
	}
	n := 0
	for i := len(list) - 1; i >= 0; i-- {
		f := list[i]
		if !strings.EqualFold(names[f.PID], f.Name) {
			continue // gone, or the number now belongs to another program
		}
		if suspendResume(uint32(f.PID), pNtResumeProcess) {
			n++
		}
	}
	return n
}
