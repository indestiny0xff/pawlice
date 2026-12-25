//go:build darwin

package setup

import (
	"os"
	"os/exec"
	"strings"

	"pawlice/core"
)

const (
	daemonPlist = "/Library/LaunchDaemons/com.pawlice.service.plist"
	agentPlist  = "/Library/LaunchAgents/com.pawlice.agent.plist"
)

func plist(label, role string, keepAlive bool) string {
	keep := ""
	if keepAlive {
		keep = "\t<key>KeepAlive</key>\n\t<true/>\n"
	}
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + label + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + core.InstalledExe() + `</string>
		<string>` + role + `</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
` + keep + `</dict>
</plist>
`
}

func installService() error {
	_ = exec.Command("launchctl", "bootout", "system", daemonPlist).Run()
	if err := os.WriteFile(daemonPlist, []byte(plist("com.pawlice.service", "service", true)), 0o644); err != nil {
		return err
	}
	_ = os.MkdirAll("/usr/local/bin", 0o755)
	_ = os.Remove("/usr/local/bin/pawlice")
	_ = os.Symlink(core.InstalledExe(), "/usr/local/bin/pawlice")
	return run("launchctl", "bootstrap", "system", daemonPlist)
}

func removeService() error {
	_ = exec.Command("launchctl", "bootout", "system", daemonPlist).Run()
	err := os.Remove(daemonPlist)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func installAgent() error {
	return os.WriteFile(agentPlist, []byte(plist("com.pawlice.agent", "agent", false)), 0o644)
}

func removeAgent() {
	if uid, _, _, ok := sessionUser(); ok {
		_ = exec.Command("launchctl", "bootout", "gui/"+itoa(uid), agentPlist).Run()
	}
	_ = os.Remove(agentPlist)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for ; n > 0; n /= 10 {
		s = string(rune('0'+n%10)) + s
	}
	return s
}

func serviceRunning() bool {
	out, _ := exec.Command("launchctl", "print", "system/com.pawlice.service").Output()
	return strings.Contains(string(out), "state = running")
}
