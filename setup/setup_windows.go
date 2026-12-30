//go:build windows

// Package setup installs and removes Pawlice. Everything here needs
// administrator rights.
package setup

import (
	"archive/zip"
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"pawlice/core"
	"pawlice/fix"
	"pawlice/rules"
	"pawlice/sources"
)

//go:embed sysmon.xml
var sysmonConfig []byte

// Step states.
const (
	Pending = iota
	Running
	OK
	Warn
	Failed
	Skipped
)

// Step is one line of the progress list shown during setup.
type Step struct {
	Label string
	State int
	Note  string
}

// Progress is called each time a step changes.
type Progress func(steps []Step)

const (
	runKey       = `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
	uninstallKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\` + core.Name
	auditKey     = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit`
	sbKey        = `SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`
	sbKey32      = `SOFTWARE\WOW6432Node\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`
	procCreation = "{0CCE922B-69AE-11D9-BED3-505054503030}"
	sysmonURL    = "https://download.sysinternals.com/files/Sysmon.zip"
)

// IsElevated reports whether this process has administrator rights.
func IsElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// Elevate restarts this program as administrator with the given arguments.
func Elevate(args string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	a, _ := windows.UTF16PtrFromString(args)
	return windows.ShellExecute(0, verb, file, a, nil, windows.SW_SHOWNORMAL)
}

func run(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func sys32(name string) string {
	return filepath.Join(os.Getenv("SystemRoot"), "System32", name)
}

// ServiceState returns "running", "stopped" or "missing".
func ServiceState(name string) string {
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return "missing"
	}
	defer windows.CloseServiceHandle(h)
	n, _ := windows.UTF16PtrFromString(name)
	s, err := windows.OpenService(h, n, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return "missing"
	}
	defer windows.CloseServiceHandle(s)
	var st windows.SERVICE_STATUS
	if windows.QueryServiceStatus(s, &st) != nil {
		return "stopped"
	}
	if st.CurrentState == windows.SERVICE_RUNNING {
		return "running"
	}
	return "stopped"
}

// SysmonInstalled reports whether Sysmon is present on this PC.
func SysmonInstalled() bool {
	for _, n := range []string{"Sysmon64", "Sysmon", "Sysmon64a"} {
		if ServiceState(n) != "missing" {
			return true
		}
	}
	return false
}

// ------------------------------------------------------------------ install

// Install sets everything up according to cfg.
func Install(cfg core.Config, report Progress) error {
	steps := []Step{
		{Label: "Putting " + core.CatName + " in his office"},
		{Label: "Asking Windows to note which programs start"},
		{Label: "Asking Windows to note PowerShell scripts"},
		{Label: "Sysmon, the extra pair of eyes"},
		{Label: "Starting the background patrol"},
		{Label: "Making the cat come back at every login"},
	}
	set := func(i, state int, note string) {
		steps[i].State, steps[i].Note = state, note
		if report != nil {
			report(append([]Step(nil), steps...))
		}
	}
	var firstErr error
	fail := func(i int, err error) {
		set(i, Failed, err.Error())
		if firstErr == nil {
			firstErr = fmt.Errorf("%s: %w", steps[i].Label, err)
		}
	}

	// 0. files
	set(0, Running, "")
	stopEverything()
	if err := copySelf(); err != nil {
		fail(0, err)
		return firstErr
	}
	if err := os.MkdirAll(core.DataDir(), 0o755); err != nil {
		fail(0, err)
		return firstErr
	}
	// Only the system and administrators may write here; everybody may read.
	run(sys32("icacls.exe"), core.DataDir(), "/inheritance:r", "/grant:r",
		"*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX")
	// The cat (running as the normal user) drops its "yes, fix it" notes here.
	os.MkdirAll(core.RequestsDir(), 0o755)
	run(sys32("icacls.exe"), core.RequestsDir(), "/grant:r", "*S-1-5-32-545:(OI)(CI)M")
	set(0, OK, core.InstallDir())

	prev := core.LoadConfig() // remember what an earlier setup changed
	cfg.Did = prev.Did

	// 1. process creation auditing
	if cfg.ProcAudit {
		set(1, Running, "")
		if err := enableProcAudit(&cfg); err != nil {
			set(1, Warn, "could not switch it on: "+err.Error())
		} else {
			set(1, OK, "")
		}
	} else {
		set(1, Skipped, "not selected")
	}
	// ... and who opens saved passwords and wallets (the service marks the folders)
	if cfg.FileAudit && cfg.SecurityLog {
		if err := enableFileAudit(&cfg); err != nil {
			set(1, Warn, "could not switch on the watch over saved passwords: "+err.Error())
		}
	}

	// 2. script block logging
	if cfg.ScriptBlock {
		set(2, Running, "")
		if err := enableScriptBlock(&cfg); err != nil {
			set(2, Warn, err.Error())
		} else {
			set(2, OK, "")
		}
	} else {
		set(2, Skipped, "not selected")
	}

	// 3. Sysmon
	switch {
	case SysmonInstalled() && (cfg.SysmonUpdate || cfg.Did.Sysmon):
		// Already there (put by an earlier setup of mine, or by someone else):
		// give it my settings, so that every rule has the records it needs.
		set(3, Running, "already installed: giving it my settings...")
		if err := updateSysmonConfig(); err != nil {
			set(3, Warn, "already installed; it kept its own settings ("+err.Error()+")")
		} else {
			if !cfg.Did.Sysmon {
				cfg.Did.SysmonConfig = true
			}
			set(3, OK, "already installed; it now uses my settings")
		}
	case SysmonInstalled():
		set(3, OK, "already installed, I'll use it as it is")
	case !cfg.InstallSysmon:
		set(3, Skipped, "not selected")
	default:
		set(3, Running, "downloading from Microsoft...")
		if err := installSysmon(); err != nil {
			set(3, Warn, "skipped ("+err.Error()+"). Everything else still works.")
		} else {
			cfg.Did.Sysmon = true
			set(3, OK, "installed")
		}
	}

	if err := core.SaveConfig(cfg); err != nil {
		fail(4, err)
		return firstErr
	}

	// 4. service
	set(4, Running, "")
	if err := createService(); err != nil {
		fail(4, err)
	} else {
		set(4, OK, "")
	}

	// 5. agent autostart + uninstall entry
	set(5, Running, "")
	if err := registerAgent(); err != nil {
		fail(5, err)
	} else {
		set(5, OK, "")
	}
	if firstErr == nil {
		func() {
			_ = core.AppendAlert(core.AlertsFile(), &rules.Alert{
				ID: fmt.Sprint(time.Now().UnixMilli()), Time: time.Now(), RuleID: "WELCOME", Score: 30, Level: 1,
				Title:   core.CatName + " reporting for duty!",
				Explain: "Hi! I'm your new police cat. I'll stay out of sight and only pop up when something on this PC looks fishy. The angrier I look, the more serious it is. I never block anything: I just warn you.",
				Advice:  "Nothing to do. Click on me and I'll go back on patrol. You can find me next to the clock (the little cat icon).",
				Source:  core.Name,
			})
		}()
		StartAgent()
	}
	return firstErr
}

func stopEverything() {
	if m, err := mgr.Connect(); err == nil {
		if s, err := m.OpenService(core.ServiceName); err == nil {
			s.Control(svc.Stop)
			for i := 0; i < 40; i++ {
				st, err := s.Query()
				if err != nil || st.State == svc.Stopped {
					break
				}
				time.Sleep(250 * time.Millisecond)
			}
			s.Delete()
			s.Close()
		}
		m.Disconnect()
	}
	run(sys32("taskkill.exe"), "/F", "/IM", core.ExeName, "/FI", fmt.Sprintf("PID ne %d", os.Getpid()))
	time.Sleep(600 * time.Millisecond)
}

func copySelf() error {
	src, err := os.Executable()
	if err != nil {
		return err
	}
	dst := core.InstalledExe()
	if strings.EqualFold(filepath.Clean(src), filepath.Clean(dst)) {
		return nil
	}
	if err := os.MkdirAll(core.InstallDir(), 0o755); err != nil {
		return err
	}
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	for i := 0; ; i++ {
		if err = os.WriteFile(dst, b, 0o755); err == nil || i >= 8 {
			return err
		}
		time.Sleep(400 * time.Millisecond) // the old copy may still be closing
	}
}

func regDWORD(path, name string) (uint64, bool) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if err != nil {
		return 0, false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(name)
	return v, err == nil
}

func setDWORD(path, name string, v uint32) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, path, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetDWordValue(name, v)
}

func delValue(path, name string) {
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.SET_VALUE); err == nil {
		k.DeleteValue(name)
		k.Close()
	}
}

var (
	advapi32                 = windows.NewLazySystemDLL("advapi32.dll")
	procAuditQuerySystemPol  = advapi32.NewProc("AuditQuerySystemPolicy")
	procAuditFree            = advapi32.NewProc("AuditFree")
	procCreationGUID         = windows.GUID{Data1: 0x0CCE922B, Data2: 0x69AE, Data3: 0x11D9, Data4: [8]byte{0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30}}
	errAuditQueryUnavailable = errors.New("audit policy not readable")
)

// procAuditOn tells whether Windows already records program starts.
func procAuditOn() (bool, error) { return auditOn(&procCreationGUID) }

// "File System" audit setting: Windows notes who opens the files that carry an audit mark
const fileSystemAudit = "{0CCE921D-69AE-11D9-BED3-505054503030}"

var fileSystemGUID = windows.GUID{Data1: 0x0CCE921D, Data2: 0x69AE, Data3: 0x11D9, Data4: [8]byte{0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30}}

// enableFileAudit switches on the recording of who opens marked files. The
// marks themselves are put by the service, on password and wallet folders only.
func enableFileAudit(cfg *core.Config) error {
	on, qerr := auditOn(&fileSystemGUID)
	if on {
		return nil
	}
	if out, err := run(sys32("auditpol.exe"), "/set", "/subcategory:"+fileSystemAudit, "/success:enable"); err != nil {
		return fmt.Errorf("%v %s", err, out)
	}
	if qerr == nil {
		cfg.Did.FileAudit = true
	}
	return nil
}

// auditOn tells whether one of Windows' audit settings records successes.
func auditOn(sub *windows.GUID) (bool, error) {
	type info struct {
		Sub   windows.GUID
		Flags uint32
		Cat   windows.GUID
	}
	var p *info
	r, _, _ := procAuditQuerySystemPol.Call(uintptr(unsafe.Pointer(sub)), 1, uintptr(unsafe.Pointer(&p)))
	if r == 0 || p == nil {
		return false, errAuditQueryUnavailable
	}
	defer procAuditFree.Call(uintptr(unsafe.Pointer(p)))
	return p.Flags&1 != 0, nil
}

func enableProcAudit(cfg *core.Config) error {
	on, qerr := procAuditOn()
	if !on {
		if out, err := run(sys32("auditpol.exe"), "/set", "/subcategory:"+procCreation, "/success:enable"); err != nil {
			return fmt.Errorf("%v %s", err, out)
		}
		if qerr == nil {
			cfg.Did.ProcAudit = true
		}
	}
	if v, ok := regDWORD(auditKey, "ProcessCreationIncludeCmdLine_Enabled"); !ok || v != 1 {
		if err := setDWORD(auditKey, "ProcessCreationIncludeCmdLine_Enabled", 1); err != nil {
			return err
		}
		cfg.Did.CmdLine = true
	}
	return nil
}

func enableScriptBlock(cfg *core.Config) error {
	if v, ok := regDWORD(sbKey, "EnableScriptBlockLogging"); ok && v == 1 {
		return nil
	}
	if err := setDWORD(sbKey, "EnableScriptBlockLogging", 1); err != nil {
		return err
	}
	setDWORD(sbKey32, "EnableScriptBlockLogging", 1)
	cfg.Did.ScriptBlock = true
	return nil
}

func sysmonExeName() string {
	if runtime.GOARCH == "arm64" {
		return "Sysmon64a.exe"
	}
	return "Sysmon64.exe"
}

func sysmonDir() string { return filepath.Join(core.DataDir(), "sysmon") }

func installSysmon() error {
	client := &http.Client{Timeout: 90 * time.Second}
	resp, err := client.Get(sysmonURL)
	if err != nil {
		return errors.New("no internet connection to Microsoft")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("download failed (%s)", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return errors.New("download interrupted")
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return errors.New("downloaded file is not valid")
	}
	want := sysmonExeName()
	var exe []byte
	for _, f := range zr.File {
		if strings.EqualFold(f.Name, want) {
			rc, err := f.Open()
			if err != nil {
				return err
			}
			exe, err = io.ReadAll(io.LimitReader(rc, 64<<20))
			rc.Close()
			if err != nil {
				return err
			}
		}
	}
	if exe == nil {
		return errors.New(want + " not found in the download")
	}
	dir := sysmonDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	path := filepath.Join(dir, want)
	if err := os.WriteFile(path, exe, 0o755); err != nil {
		return err
	}
	if err := verifySignature(path); err != nil {
		os.Remove(path)
		return errors.New("the downloaded Sysmon is not properly signed, refusing to run it")
	}
	conf := filepath.Join(dir, "pawlice-sysmon.xml")
	if err := os.WriteFile(conf, sysmonConfig, 0o644); err != nil {
		return err
	}
	out, err := run(path, "-accepteula", "-i", conf)
	if err != nil && os.WriteFile(conf, plainSysmonConfig(), 0o644) == nil {
		// an older Sysmon may not understand my newest settings: the plain ones then
		run(path, "-u", "force")
		out, err = run(path, "-accepteula", "-i", conf)
	}
	if err != nil {
		lines := strings.Split(out, "\n")
		return fmt.Errorf("Sysmon setup said: %s", strings.TrimSpace(lines[len(lines)-1]))
	}
	return nil
}

// existingSysmon finds the Sysmon program already installed on this PC.
func existingSysmon() string {
	for _, n := range []string{"Sysmon64", "Sysmon", "Sysmon64a"} {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+n, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		v, _, err := k.GetStringValue("ImagePath")
		k.Close()
		if err != nil {
			continue
		}
		v = strings.TrimSpace(v)
		if strings.HasPrefix(v, `"`) {
			if i := strings.Index(v[1:], `"`); i >= 0 {
				v = v[1 : i+1]
			}
		} else if i := strings.Index(strings.ToLower(v), ".exe"); i >= 0 {
			v = v[:i+4]
		}
		v = strings.TrimPrefix(v, `\??\`)
		if !filepath.IsAbs(v) {
			v = filepath.Join(os.Getenv("SystemRoot"), v)
		}
		if _, err := os.Stat(v); err == nil {
			return v
		}
	}
	return ""
}

var reSysmonExtra = regexp.MustCompile(`(?s)[ \t]*<!-- extra:start -->.*?<!-- extra:else\r?\n(.*?)[ \t]*extra:end -->\r?\n`)

// plainSysmonConfig is the Sysmon configuration without its newest parts
// (the ones between "extra" marks), for a Sysmon that refuses the full one.
func plainSysmonConfig() []byte { return reSysmonExtra.ReplaceAll(sysmonConfig, []byte("$1")) }

// updateSysmonConfig gives an already installed Sysmon Pawlice's settings.
// Its former settings are replaced; Sysmon keeps running throughout.
func updateSysmonConfig() error {
	exe := existingSysmon()
	if exe == "" {
		return errors.New("I could not find where Sysmon is installed")
	}
	if err := verifySignature(exe); err != nil {
		return errors.New("the installed Sysmon is not properly signed, so I did not touch it")
	}
	dir := sysmonDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	conf := filepath.Join(dir, "pawlice-sysmon.xml")
	if err := os.WriteFile(conf, sysmonConfig, 0o644); err != nil {
		return err
	}
	out, err := run(exe, "-c", conf)
	if err != nil && os.WriteFile(conf, plainSysmonConfig(), 0o644) == nil {
		// an older Sysmon may not understand my newest settings: the plain ones then
		out, err = run(exe, "-c", conf)
	}
	if err != nil {
		lines := strings.Split(out, "\n")
		return fmt.Errorf("Sysmon said: %s", strings.TrimSpace(lines[len(lines)-1]))
	}
	return nil
}

// verifySignature checks that a file carries a valid Authenticode signature.
func verifySignature(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	fi := &windows.WinTrustFileInfo{Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: p}
	data := &windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_NONE,
		UnionChoice:                     windows.WTD_CHOICE_FILE,
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(fi),
	}
	verr := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	return verr
}

func createService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.CreateService(core.ServiceName, core.InstalledExe(), mgr.Config{
		DisplayName: core.Name + " - " + core.CatName + " on patrol",
		Description: "Watches Windows logs and settings for suspicious activity and warns you with a police cat. It never blocks anything.",
		StartType:   mgr.StartAutomatic,
	}, "service")
	if err != nil {
		return err
	}
	defer s.Close()
	s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: time.Minute},
	}, 86400)
	return s.Start()
}

func registerAgent() error {
	exe := core.InstalledExe()
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, runKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	err = k.SetStringValue(core.Name, `"`+exe+`" agent`)
	k.Close()
	if err != nil {
		return err
	}
	u, _, err := registry.CreateKey(registry.LOCAL_MACHINE, uninstallKey, registry.SET_VALUE)
	if err != nil {
		return nil // not essential
	}
	defer u.Close()
	u.SetStringValue("DisplayName", core.Name+" (police cat security)")
	u.SetStringValue("DisplayVersion", core.Version)
	u.SetStringValue("Publisher", core.Name)
	u.SetStringValue("DisplayIcon", exe)
	u.SetStringValue("InstallLocation", core.InstallDir())
	u.SetStringValue("UninstallString", `"`+exe+`" uninstall`)
	u.SetDWordValue("NoModify", 1)
	u.SetDWordValue("NoRepair", 1)
	return nil
}

// StartAgent launches the cat for the signed-in user, without administrator
// rights (Explorer starts it for us).
func StartAgent() {
	cmd := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "explorer.exe"), core.InstalledExe())
	_ = cmd.Start()
}

// ---------------------------------------------------------------- uninstall

// Uninstall removes Pawlice and puts back the Windows settings it changed.
func Uninstall(report Progress) error {
	steps := []Step{
		{Label: "Stopping the patrol"},
		{Label: "Putting Windows' logging settings back"},
		{Label: "Removing Sysmon (only if I installed it)"},
		{Label: "Cleaning up files"},
	}
	set := func(i, state int, note string) {
		steps[i].State, steps[i].Note = state, note
		if report != nil {
			report(append([]Step(nil), steps...))
		}
	}
	cfg := core.LoadConfig()

	set(0, Running, "")
	stopEverything()
	fix.ReleaseAll() // nothing may stay on pause with nobody left to answer
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, runKey, registry.SET_VALUE); err == nil {
		k.DeleteValue(core.Name)
		k.Close()
	}
	registry.DeleteKey(registry.LOCAL_MACHINE, uninstallKey)
	set(0, OK, "")

	set(1, Running, "")
	n := 0
	if cfg.Did.ProcAudit {
		run(sys32("auditpol.exe"), "/set", "/subcategory:"+procCreation, "/success:disable")
		n++
	}
	if cfg.Did.CmdLine {
		delValue(auditKey, "ProcessCreationIncludeCmdLine_Enabled")
		n++
	}
	if cfg.Did.FileAudit {
		run(sys32("auditpol.exe"), "/set", "/subcategory:"+fileSystemAudit, "/success:disable")
		n++
	}
	// the marks on password and wallet folders, and the bait wallets
	if sources.UnmarkSecrets() > 0 {
		n++
	}
	if cfg.Did.ScriptBlock {
		delValue(sbKey, "EnableScriptBlockLogging")
		delValue(sbKey32, "EnableScriptBlockLogging")
		n++
	}
	if n == 0 {
		set(1, OK, "nothing to undo")
	} else {
		set(1, OK, fmt.Sprintf("%d setting(s) restored", n))
	}

	if cfg.Did.Sysmon {
		set(2, Running, "")
		exe := filepath.Join(sysmonDir(), sysmonExeName())
		if _, err := run(exe, "-u", "force"); err != nil {
			set(2, Warn, "could not remove Sysmon automatically")
		} else {
			set(2, OK, "removed")
		}
	} else {
		if cfg.Did.SysmonConfig {
			set(2, Skipped, "it was there before me: I left it running, with the settings I gave it")
		} else {
			set(2, Skipped, "it was not mine, I left it alone")
		}
	}

	set(3, Running, "")
	// Keep the quarantine: files the user asked to lock away are never deleted.
	if ents, err := os.ReadDir(core.DataDir()); err == nil {
		for _, e := range ents {
			if e.Name() != "quarantine" {
				os.RemoveAll(filepath.Join(core.DataDir(), e.Name()))
			}
		}
		os.Remove(core.DataDir()) // only succeeds if nothing is left
	}
	// A running program cannot delete itself: let cmd do it a moment later.
	dir := core.InstallDir()
	cmd := exec.Command(sys32("cmd.exe"))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000,
		CmdLine: `cmd.exe /c for /l %i in (1,1,200) do (rmdir /s /q "` + dir + `" 2>nul & if not exist "` + dir + `" exit /b & ping -n 3 127.0.0.1 >nul)`}
	cmd.Dir = os.Getenv("SystemRoot")
	_ = cmd.Start()
	set(3, OK, "")
	return nil
}
