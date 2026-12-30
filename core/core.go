// Package core holds what every part of Pawlice shares: names, paths, the
// configuration chosen during setup and the alert notebook files.
package core

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"pawlice/rules"
)

const (
	Name        = "Pawlice"
	CatName     = "Officer Whiskers"
	ServiceName = "Pawlice"
	Version     = "1.0.3"
)

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

// InstalledExe is the installed program.
func InstalledExe() string { return filepath.Join(InstallDir(), ExeName) }

func AlertsFile() string     { return filepath.Join(DataDir(), "alerts.jsonl") }
func StateFile() string      { return filepath.Join(DataDir(), "state.json") }
func ConfigFile() string     { return filepath.Join(DataDir(), "config.json") }
func LogFile() string        { return filepath.Join(DataDir(), "pawlice.log") }
func UserAlertsFile() string { return filepath.Join(UserDir(), "alerts.jsonl") }

// CustomRulesFile is where the user's own rules live (administrator-writable only).
func CustomRulesFile() string { return filepath.Join(DataDir(), "rules.json") }

// AllowFile holds the exceptions ("always allow"). Only the service and an
// administrator can write it.
func AllowFile() string { return filepath.Join(DataDir(), "allow.json") }

// UserAllowFile holds the exceptions for what only the cat sees in a user's
// own session (clipboard, Downloads).
func UserAllowFile() string { return filepath.Join(UserDir(), "allow.json") }

// RequestsDir is where the cat drops "yes, fix it" notes for the service.
func RequestsDir() string { return filepath.Join(DataDir(), "requests") }

// IsInstalled reports whether setup has been completed on this PC.
func IsInstalled() bool {
	_, err1 := os.Stat(InstalledExe())
	_, err2 := os.Stat(ConfigFile())
	return err1 == nil && err2 == nil
}

// RunningInstalled reports whether this process is the installed copy.
func RunningInstalled() bool {
	exe, err := os.Executable()
	return err == nil && strings.EqualFold(filepath.Clean(exe), filepath.Clean(InstalledExe()))
}

// Config is what the user chose during setup.
type Config struct {
	// What the cat watches.
	RunBox      bool `json:"runbox"`      // Win+R history (ClickFix)
	Startup     bool `json:"startup"`     // autostart registry keys, Startup folder, scheduled tasks
	Settings    bool `json:"settings"`    // Windows safety settings
	SecurityLog bool `json:"securityLog"` // Security + System event logs
	PowerShell  bool `json:"powershell"`  // PowerShell logs
	Defender    bool `json:"defender"`    // Windows Defender log
	Sysmon      bool `json:"sysmon"`      // Sysmon log
	Clipboard   bool `json:"clipboard"`   // commands landing in the clipboard
	Downloads   bool `json:"downloads"`   // risky files in Downloads

	// Linux and Mac.
	Commands bool `json:"commands"` // commands and programs as they start
	Secrets  bool `json:"secrets"`  // who opens browser passwords, wallets and keys (Linux)
	Ransom   bool `json:"ransom"`   // bait files and mass renames among the documents

	// How much the cat tells: "beginner" (only what is frozen or as serious
	// as it gets), "intermediate" (serious alerts and up) or "expert"
	// (everything). See rules.Shown.
	Mode string `json:"mode"`

	// Put a very dangerous program on pause until the user answers.
	Pause bool `json:"pause"`
	// Windows: look inside the memory of new programs that run from an unusual
	// folder or carry no signature.
	MemScan bool `json:"memScan"`

	// Extra Windows logging switched on by setup.
	ProcAudit     bool `json:"procAudit"`   // "a program started" + its command line
	ScriptBlock   bool `json:"scriptBlock"` // PowerShell script recording
	InstallSysmon bool `json:"installSysmon"`
	// Windows: ask Windows to note which program opens saved passwords,
	// cookies and wallets (file auditing on those folders only), and keep a
	// few bait wallets.
	FileAudit bool `json:"fileAudit"`
	// When Sysmon is already on the PC: give it Pawlice's settings, so that
	// every Sysmon rule has the records it needs. Its former settings are replaced.
	SysmonUpdate bool `json:"sysmonUpdate"`

	// What setup actually changed, so that uninstall can put it back.
	Did struct {
		ProcAudit   bool `json:"procAudit"`
		CmdLine     bool `json:"cmdLine"`
		ScriptBlock bool `json:"scriptBlock"`
		Sysmon      bool `json:"sysmon"`
		FileAudit   bool `json:"fileAudit"` // the "File System" audit setting was switched on
		// Sysmon was already there and was given Pawlice's settings
		SysmonConfig bool `json:"sysmonConfig"`
	} `json:"did"`
}

// DefaultConfig is the one-click install: everything on.
func DefaultConfig() Config {
	return Config{RunBox: true, Startup: true, Settings: true, SecurityLog: true, PowerShell: true, Defender: true,
		Sysmon: true, Clipboard: true, Downloads: true, ProcAudit: true, ScriptBlock: true, InstallSysmon: true, SysmonUpdate: true, FileAudit: true,
		Commands: true, Secrets: true, Ransom: true, Pause: true, MemScan: true, Mode: rules.ModeBeginner}
}

// LoadConfig reads the saved configuration (defaults if there is none).
func LoadConfig() Config {
	c := DefaultConfig()
	if b, err := os.ReadFile(ConfigFile()); err == nil {
		c.Mode = "" // a configuration saved before levels existed keeps showing everything
		_ = json.Unmarshal(b, &c)
		c.Mode = rules.NormMode(c.Mode)
	}
	return c
}

// SaveConfig writes the configuration.
func SaveConfig(c Config) error {
	b, _ := json.MarshalIndent(c, "", "  ")
	return os.WriteFile(ConfigFile(), b, 0o644)
}

var appendMu sync.Mutex

// AppendAlert adds an alert to a notebook file.
func AppendAlert(path string, a *rules.Alert) error {
	appendMu.Lock()
	defer appendMu.Unlock()
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	if st, err := os.Stat(path); err == nil && st.Size() > 4<<20 {
		trim(path)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	b, _ := json.Marshal(a)
	_, err = f.Write(append(b, '\n'))
	return err
}

// trim keeps the newest half of a notebook that grew too big.
func trim(path string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	b = b[len(b)/2:]
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		b = b[i+1:]
	}
	_ = os.WriteFile(path, b, 0o644)
}

// ReadAlerts returns the alerts in a notebook, oldest first.
func ReadAlerts(path string) []rules.Alert {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []rules.Alert
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var a rules.Alert
		if json.Unmarshal(sc.Bytes(), &a) == nil && a.Title != "" {
			out = append(out, a)
		}
	}
	return out
}

// Tail follows a notebook file and returns alerts as they are added.
type Tail struct {
	Path string
	off  int64
	init bool
	rest []byte
}

// Next returns the alerts appended since the last call. The first call only
// remembers where the file ends.
func (t *Tail) Next() []rules.Alert {
	st, err := os.Stat(t.Path)
	if err != nil {
		t.init = true // file may be created later: read it from the start
		return nil
	}
	if !t.init {
		t.init, t.off = true, st.Size()
		var fresh []rules.Alert // alerts written moments before we started (e.g. the welcome)
		for _, a := range ReadAlerts(t.Path) {
			if time.Since(a.Time) < 20*time.Second {
				fresh = append(fresh, a)
			}
		}
		return fresh
	}
	if st.Size() < t.off { // notebook was trimmed
		t.off, t.rest = st.Size(), nil
		return nil
	}
	if st.Size() == t.off {
		return nil
	}
	f, err := os.Open(t.Path)
	if err != nil {
		return nil
	}
	defer f.Close()
	if _, err := f.Seek(t.off, io.SeekStart); err != nil {
		return nil
	}
	b, _ := io.ReadAll(io.LimitReader(f, 2<<20))
	t.off += int64(len(b))
	b = append(t.rest, b...)
	var out []rules.Alert
	for {
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			break
		}
		var a rules.Alert
		if json.Unmarshal(b[:i], &a) == nil && a.Title != "" {
			out = append(out, a)
		}
		b = b[i+1:]
	}
	t.rest = append([]byte(nil), b...)
	return out
}
