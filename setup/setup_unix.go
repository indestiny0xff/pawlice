//go:build !windows

// Package setup installs and removes Pawlice. On Linux and Mac it is a short
// command-line installer: "sudo ./pawlice install".
package setup

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"pawlice/core"
	"pawlice/fix"
	"pawlice/rules"
	"pawlice/sources"
)

// Options maps the "--no-..." switches of the installer to the configuration.
var Options = []struct {
	Flag, What string
	Set        func(*core.Config)
}{
	{"--no-commands", "commands and programs as they start", func(c *core.Config) { c.Commands = false }},
	{"--no-startup", "things set to start by themselves", func(c *core.Config) { c.Startup = false }},
	{"--no-settings", "accounts, remote-access keys and safety settings", func(c *core.Config) { c.Settings = false }},
	{"--no-secrets", "who opens browser passwords, wallets and keys (Linux)", func(c *core.Config) { c.Secrets = false }},
	{"--no-ransom", "bait files and mass renames among your documents", func(c *core.Config) { c.Ransom = false }},
	{"--no-clipboard", "commands copied by websites", func(c *core.Config) { c.Clipboard = false }},
	{"--no-downloads", "disguised programs in Downloads", func(c *core.Config) { c.Downloads = false }},
	{"--no-pause", "putting a very dangerous program on pause until you answer", func(c *core.Config) { c.Pause = false }},
}

// IsRoot reports whether we have administrator power.
func IsRoot() bool { return os.Geteuid() == 0 }

// Elevate restarts the same command through sudo.
func Elevate(args ...string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	sudo, err := exec.LookPath("sudo")
	if err != nil {
		return fmt.Errorf("please run this as administrator: sudo %s %s", self, strings.Join(args, " "))
	}
	fmt.Println(core.Name + " needs administrator rights for this. Your password may be asked once.")
	c := exec.Command(sudo, append([]string{self}, args...)...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	return c.Run()
}

func step(label string, err error) error {
	if err != nil {
		fmt.Printf("  [failed] %s: %v\n", label, err)
		return fmt.Errorf("%s: %w", label, err)
	}
	fmt.Printf("  [ok]     %s\n", label)
	return nil
}

func copySelf() error {
	src, err := os.Executable()
	if err != nil {
		return err
	}
	dst := core.InstalledExe()
	if filepath.Clean(src) == filepath.Clean(dst) {
		return nil
	}
	if err := os.MkdirAll(core.InstallDir(), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dst) // swap in one go, even if the old copy is running
}

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// sessionUser is the person sitting at the computer (the one who typed sudo).
func sessionUser() (uid, gid int, home string, ok bool) {
	uid, _ = strconv.Atoi(os.Getenv("SUDO_UID"))
	gid, _ = strconv.Atoi(os.Getenv("SUDO_GID"))
	if uid == 0 {
		return 0, 0, "", false
	}
	for _, h := range sources.Homes() {
		if h.UID == uid {
			return uid, gid, h.Dir, true
		}
	}
	return 0, 0, "", false
}

// Install sets everything up. It must run as administrator.
func Install(cfg core.Config) error {
	fmt.Println("Installing " + core.Name + "...")
	if err := step("Putting "+core.CatName+" in his office ("+core.InstallDir()+")", copySelf()); err != nil {
		return err
	}
	err := os.MkdirAll(core.RequestsDir(), 0o755)
	if err == nil {
		_ = os.Chmod(core.DataDir(), 0o755)
		// anyone may drop a "yes" note there, nobody but the patrol can read or remove them
		err = os.Chmod(core.RequestsDir(), 0o1733)
	}
	if err == nil {
		err = core.SaveConfig(cfg)
	}
	if err := step("Preparing his notebook ("+core.DataDir()+")", err); err != nil {
		return err
	}
	if err := step("Starting the background patrol", installService()); err != nil {
		return err
	}
	_ = step("Making the cat come back at every login", installAgent())
	_ = core.AppendAlert(core.AlertsFile(), &rules.Alert{
		ID: fmt.Sprintf("%d-0", time.Now().UnixMilli()), Time: time.Now(), RuleID: "WELCOME", Score: 30, Level: rules.LevelCurious,
		Title:   core.CatName + " reporting for duty!",
		Explain: "I'm now watching this computer. When something looks fishy I'll pop up and tell you in plain words. The angrier I look, the more serious it is.",
		Advice:  "Click on me to make me go away. I never do anything without asking you first.",
		Source:  core.Name,
	})
	_ = os.Chmod(core.AlertsFile(), 0o644)
	startAgentNow()
	fmt.Println("\nDone. " + core.CatName + " is on patrol.")
	fmt.Println("  pawlice status      is he running?")
	fmt.Println("  pawlice notebook    what he has seen")
	fmt.Println("  pawlice demo        see his four moods")
	fmt.Println("  sudo pawlice uninstall")
	if runtime.GOOS == "linux" {
		if _, e1 := exec.LookPath("xclip"); e1 != nil {
			if _, e2 := exec.LookPath("xsel"); e2 != nil && cfg.Clipboard {
				fmt.Println("\nTip: install 'xclip' so that he can also check commands copied by websites.")
			}
		}
	}
	return nil
}

// Uninstall removes everything setup added. Files locked away earlier stay.
func Uninstall() error {
	fmt.Println("Removing " + core.Name + "...")
	_ = step("Stopping the background patrol", removeService())
	if n := fix.ReleaseAll(); n > 0 {
		_ = step(fmt.Sprintf("Letting %d paused program(s) continue", n), nil)
	}
	removeAgent()
	_ = exec.Command("pkill", "-f", core.InstalledExe()+" agent").Run()
	sources.RemoveBait()
	_ = step("Removing the bait files from your documents", nil)
	for _, f := range []string{"alerts.jsonl", "state.json", "state.json.tmp", "config.json", "pawlice.log"} {
		_ = os.Remove(filepath.Join(core.DataDir(), f))
	}
	_ = os.RemoveAll(core.RequestsDir())
	if ents, _ := os.ReadDir(filepath.Join(core.DataDir(), "quarantine")); len(ents) == 0 {
		_ = os.RemoveAll(core.DataDir())
	} else {
		fmt.Printf("  [kept]   %d file(s) I locked away, in %s\n", len(ents), filepath.Join(core.DataDir(), "quarantine"))
	}
	_ = os.Remove("/usr/local/bin/pawlice")
	err := os.RemoveAll(core.InstallDir())
	_ = step("Removing the program", err)
	fmt.Println("\n" + core.CatName + " has left the building. Stay safe!")
	return err
}

// startAgentNow shows the cat right away in the session of the person who ran
// the installer (otherwise he would only appear at the next login).
func startAgentNow() {
	uid, gid, home, ok := sessionUser()
	if !ok {
		return
	}
	if runtime.GOOS == "darwin" {
		_ = exec.Command("launchctl", "bootstrap", "gui/"+strconv.Itoa(uid), agentPlist).Run()
		return
	}
	c := exec.Command(core.InstalledExe(), "agent")
	c.Env = []string{"HOME=" + home, "USER=" + os.Getenv("SUDO_USER"), "PATH=/usr/local/bin:/usr/bin:/bin",
		"XDG_RUNTIME_DIR=/run/user/" + strconv.Itoa(uid)}
	for _, k := range []string{"DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_CURRENT_DESKTOP", "DBUS_SESSION_BUS_ADDRESS", "LANG"} {
		if v := os.Getenv(k); v != "" {
			c.Env = append(c.Env, k+"="+v)
		}
	}
	c.Dir = home
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}, Setsid: true}
	_ = c.Start()
}

// Status prints whether the patrol is running.
func Status() {
	if !core.IsInstalled() {
		fmt.Println(core.Name + " is not installed on this computer. To install: sudo ./pawlice install")
		return
	}
	fmt.Printf("%s %s is installed in %s\n", core.Name, core.Version, core.InstallDir())
	if serviceRunning() {
		fmt.Println("Background patrol: running")
	} else {
		fmt.Println("Background patrol: NOT running   (try: sudo pawlice install)")
	}
	cfg := core.LoadConfig()
	fmt.Printf("Level: %s (he shows %s)\n", rules.NormMode(cfg.Mode), rules.ModeWords(cfg.Mode))
	onoff := func(b bool) string {
		if b {
			return "on "
		}
		return "off"
	}
	c := cfg
	vals := []bool{c.Commands, c.Startup, c.Settings, c.Secrets, c.Ransom, c.Clipboard, c.Downloads, c.Pause}
	for i, o := range Options {
		if runtime.GOOS == "darwin" && o.Flag == "--no-secrets" {
			continue
		}
		fmt.Printf("  %s  %s\n", onoff(vals[i]), o.What)
	}
}
