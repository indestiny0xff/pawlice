//go:build linux

package setup

import (
	"errors"
	"os"
	"os/exec"
	"strings"

	"pawlice/core"
)

const (
	unitPath  = "/etc/systemd/system/pawlice.service"
	startPath = "/etc/xdg/autostart/pawlice.desktop"
)

const agentPlist = "" // macOS only

func installService() error {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return errors.New("this system does not use systemd; start '" + core.InstalledExe() + " service' at boot with your own init system")
	}
	unit := "[Unit]\nDescription=Pawlice - police cat security patrol\nAfter=local-fs.target\n\n[Service]\nType=simple\nExecStart=" +
		core.InstalledExe() + " service\nRestart=always\nRestartSec=5\nNice=5\n\n[Install]\nWantedBy=multi-user.target\n"
	if err := os.WriteFile(unitPath, []byte(unit), 0o644); err != nil {
		return err
	}
	_ = os.Remove("/usr/local/bin/pawlice")
	_ = os.Symlink(core.InstalledExe(), "/usr/local/bin/pawlice")
	if err := run("systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := run("systemctl", "enable", "pawlice.service"); err != nil {
		return err
	}
	return run("systemctl", "restart", "pawlice.service")
}

func removeService() error {
	_ = exec.Command("systemctl", "disable", "--now", "pawlice.service").Run()
	err := os.Remove(unitPath)
	_ = exec.Command("systemctl", "daemon-reload").Run()
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func installAgent() error {
	if err := os.MkdirAll("/etc/xdg/autostart", 0o755); err != nil {
		return err
	}
	d := "[Desktop Entry]\nType=Application\nName=Pawlice\nComment=Officer Whiskers, the police cat\nExec=" + core.InstalledExe() +
		" agent\nTerminal=false\nNoDisplay=true\nX-GNOME-Autostart-enabled=true\n"
	return os.WriteFile(startPath, []byte(d), 0o644)
}

func removeAgent() { _ = os.Remove(startPath) }

func serviceRunning() bool {
	out, _ := exec.Command("systemctl", "is-active", "pawlice.service").Output()
	return strings.TrimSpace(string(out)) == "active"
}
