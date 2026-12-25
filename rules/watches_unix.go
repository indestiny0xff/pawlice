package rules

import "strings"

// Watches for Linux and Mac. They are all plain files and folders: the poller
// remembers what was there and reports what is new. In Paths, {home} stands
// for every user's home folder and a trailing /* means "every file in there".
// For folder watches, Names lists the file endings that matter (empty = all).

const (
	expStart = "Something new was set up to start by itself, without you opening it. Most of the time it is a program you just installed, but it is also how malware makes sure it comes back after a restart."
	advStart = "If you just installed a program, this is normal. If not, say Yes so I lock it away."
)

func hasAny(s string, subs ...string) bool {
	s = strings.ToLower(s)
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

func sudoersScore(c *Change) int {
	if hasAny(c.New+" "+c.Detail, "nopasswd") {
		return 88
	}
	return 55
}

var sharedWatches = []Watch{
	{ID: "NIX-SHELLRC", Group: GroupStartup, Type: WFile, Every: 10, Base: 5, Content: true, Mitre: "T1546.004",
		Paths: []string{"{home}/.bashrc", "{home}/.bash_profile", "{home}/.bash_login", "{home}/.profile", "{home}/.zshrc", "{home}/.zprofile",
			"{home}/.zshenv", "{home}/.zlogin", "{home}/.config/fish/config.fish", "/etc/profile", "/etc/bash.bashrc", "/etc/zshrc",
			"/etc/zshenv", "/etc/zprofile", "/etc/zsh/zshrc", "/etc/zsh/zshenv", "/etc/profile.d/*"},
		Title:   "Something hooked itself into every terminal you open",
		Explain: "A new line was added to the file that runs each time you open a terminal or log in. Installers add harmless lines there all the time, but this one downloads or runs something unusual.",
		Advice:  advNixUndo},

	{ID: "NIX-SSH-KEY", Group: GroupSettings, Type: WFile, Every: 10, Base: 62, Mitre: "T1098.004",
		Paths:   []string{"{home}/.ssh/authorized_keys", "{home}/.ssh/authorized_keys2"},
		Title:   "Someone was given a key to log into this computer",
		Explain: "A new key was added to the list of people allowed to connect to this computer from far away, without any password.",
		Advice:  "If you added it yourself (to connect from another of your devices), fine. If not, say Yes so I remove it."},

	{ID: "NIX-SUDOERS", Group: GroupSettings, Type: WFile, Every: 15, Mitre: "T1548.003", Score: sudoersScore,
		Paths:   []string{"/etc/sudoers", "/etc/sudoers.d/*"},
		Title:   "The rules about who is administrator were changed",
		Explain: "A new rule was added about who can act as administrator on this computer. If it says 'NOPASSWD', no password is asked any more.",
		Advice:  advNixUndo},

	{ID: "NIX-HOSTS", Group: GroupSettings, Type: WFile, Every: 20, Base: 50, Mitre: "T1565.001",
		Paths:   []string{"/etc/hosts"},
		Title:   "The address book of this computer was changed",
		Explain: "A line was added to the 'hosts' file, which can silently send a website name (your bank, an update server) to another machine.",
		Advice:  advNixUndo,
		Cond: func(c *Change) bool {
			return !hasAny(c.New, "localhost", "ip6-", "broadcasthost", "host.docker.internal", "kubernetes.docker.internal", "wsl", ".local", ".test", ".internal", ".lan")
		}},
}

// LinuxWatches is the list for Linux.
var LinuxWatches = append([]Watch{
	{ID: "LNX-AUTOSTART", Group: GroupStartup, Type: WDir, Every: 10, Base: 32, Content: true, Mitre: "T1547.013",
		Paths: []string{"{home}/.config/autostart", "/etc/xdg/autostart"}, Names: []string{".desktop"},
		Title: "A program was set to open at every login", Explain: expStart, Advice: advStart},

	{ID: "LNX-SYSTEMD", Group: GroupStartup, Type: WDir, Every: 15, Base: 30, Content: true, Mitre: "T1543.002",
		Paths: []string{"/etc/systemd/system", "{home}/.config/systemd/user", "/etc/systemd/user"}, Names: []string{".service", ".timer", ".socket", ".path"},
		Title: "A new background service was installed", Explain: expStart, Advice: advStart},

	{ID: "LNX-CRON", Group: GroupStartup, Type: WFile, Every: 15, Base: 32, Content: true, Mitre: "T1053.003",
		Paths: []string{"/etc/crontab", "/var/spool/cron/crontabs/*", "/var/spool/cron/*", "/etc/cron.d/*", "/etc/anacrontab"},
		Title: "A task was scheduled to run by itself", Explain: "A new line was added to the list of jobs that the computer runs by itself at set times. " + expStart, Advice: advNixUndo},

	{ID: "LNX-CRON-DIR", Group: GroupStartup, Type: WDir, Every: 20, Base: 35, Content: true, Mitre: "T1053.003",
		Paths: []string{"/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"},
		Title: "A task was scheduled to run by itself", Explain: expStart, Advice: advStart},

	{ID: "LNX-RCLOCAL", Group: GroupStartup, Type: WFile, Every: 20, Base: 45, Content: true, Mitre: "T1037.004",
		Paths: []string{"/etc/rc.local", "/etc/rc.d/rc.local"},
		Title: "A command was added to the computer's boot script", Explain: expStart, Advice: advNixUndo},

	{ID: "LNX-PRELOAD", Group: GroupSettings, Type: WFile, Every: 10, Base: 90, Mitre: "T1574.006",
		Paths:   []string{"/etc/ld.so.preload"},
		Title:   "Something now slips its code into every program",
		Explain: "A library was registered to be loaded into every single program that starts on this computer. Honest software almost never does this; it is a classic way to hide malware.",
		Advice:  advNixUndo},

	{ID: "LNX-PASSWD", Group: GroupSettings, Type: WFile, Every: 10, Mitre: "T1136.001", Fix: "user",
		Paths:   []string{"/etc/passwd"},
		Title:   "A new user account appeared on this computer",
		Explain: "A new account was created. Programs sometimes create technical accounts when you install them, but attackers add accounts too, to come back later.",
		Advice:  "If you just installed a program or created the account yourself, fine. If not, say Yes so I lock this account.",
		Score: func(c *Change) int {
			f := strings.Split(c.New, ":")
			if len(f) < 7 {
				return 0
			}
			shell := f[6]
			switch {
			case f[2] == "0" && f[0] != "root":
				return 96 // a second all-powerful account
			case hasAny(shell, "nologin", "/false", "/sync", "/shutdown", "/halt"):
				return 20 // technical account that cannot log in
			}
			return 58
		}},

	{ID: "LNX-MODLOAD", Group: GroupSettings, Type: WDir, Every: 30, Base: 55, Mitre: "T1547.006",
		Paths: []string{"/etc/modules-load.d"}, Names: []string{".conf"},
		Title:   "Code was set to load into the heart of the system at boot",
		Explain: "A kernel module was registered to load at every start. Code running there can hide anything from you.",
		Advice:  advStart},
}, sharedWatches...)

// MacWatches is the list for macOS.
var MacWatches = append([]Watch{
	{ID: "MAC-LAUNCHAGENT", Group: GroupStartup, Type: WDir, Every: 10, Base: 32, Content: true, Mitre: "T1543.001",
		Paths: []string{"{home}/Library/LaunchAgents", "/Library/LaunchAgents"}, Names: []string{".plist"},
		Title: "A program was set to start at every login", Explain: expStart, Advice: advStart},

	{ID: "MAC-LAUNCHDAEMON", Group: GroupStartup, Type: WDir, Every: 10, Base: 38, Content: true, Mitre: "T1543.004",
		Paths: []string{"/Library/LaunchDaemons"}, Names: []string{".plist"},
		Title: "A new background service with full power was installed", Explain: expStart, Advice: advStart},

	{ID: "MAC-CRON", Group: GroupStartup, Type: WFile, Every: 15, Base: 40, Content: true, Mitre: "T1053.003",
		Paths: []string{"/usr/lib/cron/tabs/*", "/private/var/at/tabs/*", "/etc/crontab"},
		Title: "A task was scheduled to run by itself", Explain: "A new line was added to the list of jobs that the Mac runs by itself at set times. Almost nothing uses this on a Mac any more. " + expStart, Advice: advNixUndo},

	{ID: "MAC-PERIODIC", Group: GroupStartup, Type: WDir, Every: 30, Base: 55, Content: true, Mitre: "T1053",
		Paths: []string{"/etc/periodic/daily", "/etc/periodic/weekly", "/etc/periodic/monthly", "/Library/StartupItems", "/etc/emond.d/rules"},
		Title: "A script was planted in an old, forgotten start-up place", Explain: "A file was added to a start-up mechanism that normal Mac software stopped using years ago. " + expStart, Advice: advStart},

	{ID: "MAC-AUTHPLUGIN", Group: GroupSettings, Type: WDir, Every: 30, Base: 75, Mitre: "T1547.002",
		Paths:   []string{"/Library/Security/SecurityAgentPlugins"},
		Title:   "Something plugged itself into the Mac's login window",
		Explain: "A plug-in was added to the part of macOS that checks your password at login. It could see every password you type there.",
		Advice:  advStart},
}, sharedWatches...)

// WatchesFor returns the watch list of an operating system.
func WatchesFor(os string) []Watch {
	switch os {
	case "linux":
		return LinuxWatches
	case "darwin":
		return MacWatches
	}
	return Watches
}
