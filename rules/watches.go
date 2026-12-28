package rules

import (
	"regexp"
	"strings"
)

// Watch types.
const (
	WRegValues  = "reg-values"       // every value of a key
	WRegNamed   = "reg-named"        // only the values listed in Names
	WRegSubVal  = "reg-subkey-value" // for each subkey, the value Names[0]
	WRegSubkeys = "reg-subkeys"      // the list of subkeys
	WDir        = "dir"              // files in a folder
	WFile       = "file"             // the active lines of a text file
	WTasks      = "tasks"            // the scheduled tasks folder
)

// Groups let the user switch families of watches on and off during setup.
const (
	GroupStartup  = "startup"  // things that make programs start by themselves
	GroupSettings = "settings" // Windows safety settings
	GroupRunBox   = "runbox"   // Win+R / Explorer address bar history (ClickFix)
)

// Watch describes something whose state Pawlice remembers and compares over
// time. It works on any Windows PC without extra logging.
type Watch struct {
	ID    string
	Group string
	Type  string
	Hives []string // "HKLM", "HKU" (= every signed-in user)
	Paths []string // registry paths, or file paths with {profile} {programdata} {windir}
	Names []string
	Every int // seconds between checks

	Title, Explain, Advice, Mitre string
	Base                          int
	Content                       bool // judge what the new value points to
	OnDelete                      bool // a deletion is interesting too
	Cond                          func(*Change) bool
	Score                         func(*Change) int
	Kind                          string // if set, the new value is fed to the text rules as this event kind
	Fix                           string // Linux and Mac: "" = default remedy, "none", "user"
}

// Change is one difference found by a watch.
type Change struct {
	Watch   *Watch
	Scope   string // key or folder
	Name    string // value / file / subkey name
	Old     string
	New     string
	Detail  string // extra content (task action, shortcut target...)
	Created bool
	Deleted bool
}

func isNot(vals ...string) func(*Change) bool {
	return func(c *Change) bool {
		v := strings.ToLower(strings.TrimSpace(c.New))
		for _, x := range vals {
			if v == x {
				return false
			}
		}
		return true
	}
}
func isVal(vals ...string) func(*Change) bool {
	return func(c *Change) bool {
		v := strings.ToLower(strings.TrimSpace(c.New))
		for _, x := range vals {
			if v == x {
				return true
			}
		}
		return false
	}
}

var (
	reAccess     = regexp.MustCompile(`(?i)^(sethc|utilman|osk|magnify|narrator|displayswitch|atbroker)\.exe$`)
	reAutochk    = regexp.MustCompile(`(?i)autocheck autochk[^;]*`)
	reWinlogonOK = regexp.MustCompile(`(?i)^(explorer\.exe|c:\\windows\\system32\\userinit\.exe,?|userinit\.exe,?)$`)
	reSys32      = regexp.MustCompile(`(?i)^"?(c:\\windows\\system32\\|%systemroot%\\system32\\)?[\w .-]+\.scr"?$`)
)

const (
	cv  = `SOFTWARE\Microsoft\Windows\CurrentVersion`
	cv6 = `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion`
	nt  = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	nt6 = `SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion`
	ccs = `SYSTEM\CurrentControlSet`
)

var both = []string{"HKLM", "HKU"}
var hklm = []string{"HKLM"}
var hku = []string{"HKU"}

// Watches is the full list.
var Watches = []Watch{
	// ------------------------------------------------------------ ClickFix
	{ID: "RUNMRU", Group: GroupRunBox, Type: WRegValues, Hives: hku, Every: 1, Kind: KindRunMRU,
		Paths: []string{cv + `\Explorer\RunMRU`, cv + `\Explorer\TypedPaths`}},

	// ------------------------------------------------------------- Start-up
	{ID: "RUN-KEY", Group: GroupStartup, Type: WRegValues, Hives: both, Every: 5, Base: 35, Content: true, Mitre: "T1547.001",
		Paths:   []string{cv + `\Run`, cv + `\RunOnce`, cv6 + `\Run`, cv6 + `\RunOnce`, cv + `\Policies\Explorer\Run`},
		Title:   "A program signed up to start with Windows",
		Explain: "Something added itself to the list of programs that launch every time you turn on your PC. Apps you just installed do this all the time, and so does malware that wants to survive a restart.",
		Advice:  "If you just installed something, you're fine. If not: Task Manager (Ctrl+Shift+Esc) > Startup apps, and disable what you don't recognise."},

	{ID: "STARTUP-DIR", Group: GroupStartup, Type: WDir, Every: 5, Base: 40, Content: true, Mitre: "T1547.001",
		Paths:   []string{`{profile}\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`, `{programdata}\Microsoft\Windows\Start Menu\Programs\Startup`},
		Cond:    func(c *Change) bool { return !strings.EqualFold(c.Name, "desktop.ini") },
		Title:   "Something was dropped in your Startup folder",
		Explain: "A new file appeared in the folder whose contents Windows opens at every login. Some apps put a shortcut there, and malware does it to come back after a restart.",
		Advice:  "Press Win+R, type shell:startup and delete what you don't recognise."},

	{ID: "TASK", Group: GroupStartup, Type: WTasks, Every: 15, Base: 30, Content: true, Mitre: "T1053.005",
		Paths: []string{`{windir}\System32\Tasks`},
		Score: func(c *Change) int {
			if strings.HasPrefix(strings.ToLower(c.Name), `microsoft\`) || !c.Created {
				return 5 // Windows' own tasks and task updates: only if the content is suspicious
			}
			return 30
		},
		Title:   "A new scheduled task was created",
		Explain: "A task was added that Windows will run by itself (at login, at a certain time...). Updaters use these, and malware uses them to keep coming back.",
		Advice:  "If you just installed something, it's probably its updater. If not, open 'Task Scheduler' and disable the task."},

	{ID: "WINLOGON", Group: GroupStartup, Type: WRegNamed, Hives: both, Every: 5, Base: 85, Mitre: "T1547.004",
		Paths: []string{nt + `\Winlogon`}, Names: []string{"Shell", "Userinit", "Taskman"},
		Cond:    func(c *Change) bool { return !reWinlogonOK.MatchString(strings.TrimSpace(c.New)) },
		Title:   "The Windows login sequence was modified",
		Explain: "The setting that decides which programs Windows launches when you sign in was changed. Almost nothing legitimate touches this.",
		Advice:  advPw},

	{ID: "IFEO", Group: GroupStartup, Type: WRegSubVal, Hives: hklm, Every: 10, Base: 80, Mitre: "T1546.012",
		Paths: []string{nt + `\Image File Execution Options`, nt6 + `\Image File Execution Options`}, Names: []string{"Debugger"},
		Score: func(c *Change) int {
			if reAccess.MatchString(c.Name) {
				return 95
			}
			return 80
		},
		Title:   "A program was rigged to launch something else",
		Explain: "Windows was told: 'whenever this program starts, start that other one instead'. On the login-screen tools (like Sticky Keys) this is a classic backdoor.",
		Advice:  advPw},

	{ID: "APPINIT", Group: GroupStartup, Type: WRegNamed, Hives: hklm, Every: 10, Base: 80, Mitre: "T1546.010",
		Paths: []string{nt + `\Windows`, nt6 + `\Windows`}, Names: []string{"AppInit_DLLs"}, Cond: isNot(""),
		Title:   "A component was set to load into every program",
		Explain: "A setting was changed so that a piece of code gets loaded inside almost every program you start.",
		Advice:  advPw},

	{ID: "USER-LOAD", Group: GroupStartup, Type: WRegNamed, Hives: hku, Every: 10, Base: 75, Content: true, Mitre: "T1547.001",
		Paths: []string{nt + `\Windows`}, Names: []string{"Load", "Run"}, Cond: isNot(""),
		Title:   "A program was hidden in an old start-up setting",
		Explain: "A program was registered to start at login using a very old, rarely-checked Windows setting. Honest software doesn't use it anymore.",
		Advice:  advScan},

	{ID: "LSA-PKG", Group: GroupStartup, Type: WRegNamed, Hives: hklm, Every: 10, Base: 85, Mitre: "T1547.005",
		Paths:   []string{ccs + `\Control\Lsa`, ccs + `\Control\Lsa\OSConfig`},
		Names:   []string{"Security Packages", "Authentication Packages", "Notification Packages"},
		Title:   "A component was added to Windows' password handling",
		Explain: "A new module was plugged into the part of Windows that checks passwords. It will see every password typed on this PC.",
		Advice:  advPw},

	{ID: "BOOT-EXEC", Group: GroupStartup, Type: WRegNamed, Hives: hklm, Every: 15, Base: 80, Mitre: "T1547",
		Paths: []string{ccs + `\Control\Session Manager`}, Names: []string{"BootExecute"},
		Cond: func(c *Change) bool {
			rest := strings.Trim(reAutochk.ReplaceAllString(c.New, ""), "; ")
			return rest != ""
		},
		Title:   "A program was set to run before Windows even starts",
		Explain: "Something registered itself to run during the earliest part of Windows start-up, before your antivirus is awake.",
		Advice:  advPw},

	{ID: "APPCERT", Group: GroupStartup, Type: WRegValues, Hives: hklm, Every: 15, Base: 85, Mitre: "T1546.009",
		Paths:   []string{ccs + `\Control\Session Manager\AppCertDlls`},
		Title:   "A component was set to load into every program",
		Explain: "A setting was added so that a piece of code is loaded each time any program starts another one.",
		Advice:  advPw},

	{ID: "CMD-AUTORUN", Group: GroupStartup, Type: WRegNamed, Hives: both, Every: 10, Base: 70, Content: true, Mitre: "T1546",
		Paths: []string{`SOFTWARE\Microsoft\Command Processor`}, Names: []string{"AutoRun"}, Cond: isNot(""),
		Title:   "A command was attached to every Command Prompt",
		Explain: "A hidden command will now run each time a Command Prompt window opens.",
		Advice:  advDev},

	{ID: "LOGON-SCRIPT", Group: GroupStartup, Type: WRegNamed, Hives: hku, Every: 10, Base: 80, Content: true, Mitre: "T1037.001",
		Paths: []string{`Environment`}, Names: []string{"UserInitMprLogonScript"}, Cond: isNot(""),
		Title:   "A script was set to run at every login",
		Explain: "A script was registered to run each time you sign in, using a setting that home PCs basically never use.",
		Advice:  advScan},

	{ID: "SCREENSAVER", Group: GroupStartup, Type: WRegNamed, Hives: hku, Every: 15, Base: 60, Content: true, Mitre: "T1546.002",
		Paths: []string{`Control Panel\Desktop`}, Names: []string{"SCRNSAVE.EXE"},
		Cond:    func(c *Change) bool { return c.New != "" && !reSys32.MatchString(strings.TrimSpace(c.New)) },
		Title:   "Your screensaver was replaced by an unknown program",
		Explain: "A screensaver is a program. Yours was changed to one that isn't part of Windows, so it will run whenever you step away.",
		Advice:  advScan},

	{ID: "UAC-HIJACK", Group: GroupStartup, Type: WRegValues, Hives: hku, Every: 3, Base: 90, Mitre: "T1548.002",
		Paths: []string{`Software\Classes\ms-settings\Shell\Open\command`, `Software\Classes\mscfile\shell\open\command`,
			`Software\Classes\exefile\shell\open\command`, `Software\Classes\Folder\shell\open\command`},
		Title:   "Something is trying to get administrator rights without asking you",
		Explain: "A setting was planted that tricks a trusted Windows tool into starting another program with full powers, skipping the usual 'Do you want to allow this?' question.",
		Advice:  advPw},

	{ID: "ACTIVE-SETUP", Group: GroupStartup, Type: WRegSubVal, Hives: hklm, Every: 20, Base: 15, Content: true, Mitre: "T1547.014",
		Paths: []string{`SOFTWARE\Microsoft\Active Setup\Installed Components`}, Names: []string{"StubPath"},
		Title:   "A program was set to run once for every user",
		Explain: "Something registered a command that Windows will run the next time each user signs in.",
		Advice:  advScan},

	{ID: "NETSH-HELPER", Group: GroupStartup, Type: WRegValues, Hives: hklm, Every: 20, Base: 75, Mitre: "T1546.007",
		Paths:   []string{`SOFTWARE\Microsoft\NetSh`},
		Title:   "A component was plugged into a Windows network tool",
		Explain: "A new add-on was registered for netsh, a Windows network tool. It will be loaded each time that tool runs. It is a rare, sneaky way to stay on a PC.",
		Advice:  advScan},

	{ID: "OFFICE-TEST", Group: GroupStartup, Type: WRegValues, Hives: hku, Every: 20, Base: 85, Mitre: "T1137.002",
		Paths:   []string{`Software\Microsoft\Office test\Special\Perf`},
		Title:   "A hidden add-on was attached to Microsoft Office",
		Explain: "A setting was created that makes Office load a piece of code every time Word or Excel starts. It is not used by normal software.",
		Advice:  advPw},

	{ID: "EXT-FORCE", Group: GroupStartup, Type: WRegValues, Hives: both, Every: 20, Base: 65, Mitre: "T1176",
		Paths: []string{`SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist`, `SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist`,
			`SOFTWARE\Policies\BraveSoftware\Brave\ExtensionInstallForcelist`},
		Title:   "A browser extension was force-installed",
		Explain: "Something told your browser to install an extension that you can't remove from the browser itself. Adware and password stealers do that.",
		Advice:  "Open your browser's extensions page. If you see one 'installed by your administrator' that you don't know, run a full scan with Windows Security."},

	// ---------------------------------------------------- Safety settings
	{ID: "DEF-POLICY", Group: GroupSettings, Type: WRegNamed, Hives: hklm, Every: 5, Base: 90, Mitre: "T1562.001",
		Paths: []string{`SOFTWARE\Policies\Microsoft\Windows Defender`, `SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection`},
		Names: []string{"DisableAntiSpyware", "DisableAntiVirus", "DisableRealtimeMonitoring", "DisableBehaviorMonitoring",
			"DisableOnAccessProtection", "DisableScanOnRealtimeEnable", "DisableIOAVProtection"},
		Cond:    isVal("1"),
		Title:   "Your antivirus was switched off in Windows' settings",
		Explain: "A deep Windows setting was changed to disable Windows Defender. Malware does this first so nothing stops the rest.",
		Advice:  "Open Windows Security and check that protection is ON. " + advScan},

	{ID: "SVC-OFF", Group: GroupSettings, Type: WRegNamed, Hives: hklm, Every: 10, Base: 85, Mitre: "T1562.001",
		Paths: []string{ccs + `\Services\WinDefend`, ccs + `\Services\EventLog`, ccs + `\Services\mpssvc`,
			ccs + `\Services\wscsvc`, ccs + `\Services\SecurityHealthService`, ccs + `\Services\Sense`},
		Names: []string{"Start"}, Cond: isVal("4"),
		Title:   "A Windows protection service was disabled",
		Explain: "One of the Windows services that protect this PC (antivirus, firewall, security centre or activity log) was set to never start again.",
		Advice:  advPw},

	{ID: "BROWSER-LOCK-OFF", Group: GroupSettings, Type: WRegNamed, Hives: both, Every: 10, Base: 85, Mitre: "T1562.001",
		Paths: []string{`SOFTWARE\Policies\Google\Chrome`, `SOFTWARE\Policies\Microsoft\Edge`, `SOFTWARE\Policies\BraveSoftware\Brave`},
		Names: []string{"ApplicationBoundEncryptionEnabled"}, Cond: isVal("0"),
		Title:   "The lock on your browser's saved logins was switched off",
		Explain: "Your browser locks its saved passwords and login cookies so that only the browser itself can open them. A setting was just changed to remove that lock. No normal program does this; password stealers do, so that they can read everything the next time the browser starts.",
		Advice:  "Say Yes so I put the lock back. Then run a full scan with Windows Security and change your important passwords from another device."},

	{ID: "UAC-OFF", Group: GroupSettings, Type: WRegNamed, Hives: hklm, Every: 5, Base: 80, Mitre: "T1548.002",
		Paths: []string{cv + `\Policies\System`}, Names: []string{"EnableLUA", "ConsentPromptBehaviorAdmin", "PromptOnSecureDesktop"},
		Cond: isVal("0"),
		Score: func(c *Change) int {
			switch strings.ToLower(c.Name) {
			case "enablelua":
				return 85
			case "consentpromptbehavioradmin":
				return 75
			}
			return 50
		},
		Title:   "The 'Do you want to allow this app?' protection was weakened",
		Explain: "The Windows prompt that asks your permission before a program makes deep changes (UAC) was turned off or made silent.",
		Advice:  "Search 'Change User Account Control settings' in the Start menu and put the slider back to the default level."},

	{ID: "REMOTE-ADMIN", Group: GroupSettings, Type: WRegNamed, Hives: hklm, Every: 10, Base: 65, Mitre: "T1112",
		Paths: []string{cv + `\Policies\System`}, Names: []string{"LocalAccountTokenFilterPolicy"}, Cond: isVal("1"),
		Title:   "Remote administration of this PC was unlocked",
		Explain: "A setting was changed that lets someone with a local password fully control this PC over the network.",
		Advice:  advScan},

	{ID: "FW-REG", Group: GroupSettings, Type: WRegNamed, Hives: hklm, Every: 5, Base: 80, Mitre: "T1562.004",
		Paths: []string{ccs + `\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile`,
			ccs + `\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile`,
			ccs + `\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile`},
		Names: []string{"EnableFirewall"}, Cond: isVal("0"),
		Title:   "The Windows firewall was switched off",
		Explain: "The firewall, the wall that blocks unwanted connections coming from the network, was disabled.",
		Advice:  "Open Windows Security > Firewall & network protection and turn it back on."},

	{ID: "WDIGEST", Group: GroupSettings, Type: WRegNamed, Hives: hklm, Every: 10, Base: 90, Mitre: "T1003.001",
		Paths: []string{ccs + `\Control\SecurityProviders\WDigest`}, Names: []string{"UseLogonCredential"}, Cond: isVal("1"),
		Title:   "Windows was told to keep your password in plain text",
		Explain: "An old setting was re-enabled that makes Windows keep your password readable in memory. Attackers turn it on, then come back to read it.",
		Advice:  advPw},

	{ID: "LSA-PROT", Group: GroupSettings, Type: WRegNamed, Hives: hklm, Every: 10, Base: 75, OnDelete: true, Mitre: "T1562.001",
		Paths: []string{ccs + `\Control\Lsa`}, Names: []string{"RunAsPPL"},
		Cond:    func(c *Change) bool { return (c.Deleted || c.New == "0") && c.Old != "" && c.Old != "0" },
		Title:   "The lock on Windows' password keeper was removed",
		Explain: "The extra protection around the Windows component that holds your passwords was switched off.",
		Advice:  advScan},

	{ID: "RDP-ON", Group: GroupSettings, Type: WRegNamed, Hives: hklm, Every: 10, Base: 65, Mitre: "T1021.001",
		Paths: []string{ccs + `\Control\Terminal Server`}, Names: []string{"fDenyTSConnections"}, Cond: isVal("0"),
		Title:   "Remote Desktop was turned on",
		Explain: "This PC now accepts being controlled from another computer (Remote Desktop).",
		Advice:  "If you didn't want that: Settings > System > Remote Desktop > Off."},

	{ID: "HOSTS", Group: GroupSettings, Type: WFile, Every: 15, Base: 55, Mitre: "T1565.001",
		Paths: []string{`{windir}\System32\drivers\etc\hosts`},
		Score: func(c *Change) int {
			if reHostsBad.MatchString(c.Detail) {
				return 82
			}
			return 55
		},
		Title:   "Your PC's address book for websites was edited",
		Explain: "The 'hosts' file was changed. It can silently send you to a fake copy of a website, or block antivirus updates. Some ad-blockers and developer tools edit it too.",
		Advice:  advDev},

	{ID: "PROXY", Group: GroupSettings, Type: WRegNamed, Hives: hku, Every: 10, Base: 50, Mitre: "T1090",
		Paths: []string{cv + `\Internet Settings`}, Names: []string{"ProxyServer", "AutoConfigURL"}, Cond: isNot(""),
		Title:   "Your internet traffic was redirected through a proxy",
		Explain: "Windows was told to send your web browsing through another computer. VPN and company tools do that, and so does malware that wants to read what you do online.",
		Advice:  "If you didn't set this up: Settings > Network & internet > Proxy, and switch everything off."},

	{ID: "ROOT-CERT-REG", Group: GroupSettings, Type: WRegSubkeys, Hives: both, Every: 15, Base: 65, Mitre: "T1553.004",
		Paths:   []string{`SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates`},
		Title:   "A new 'trusted authority' certificate was installed",
		Explain: "A root certificate was added. Whoever owns it can make fake websites look genuine and read your secure traffic. Antivirus and company tools install these, and so does spyware.",
		Advice:  "If you didn't just install such a tool, run certmgr.msc, open Trusted Root Certification Authorities and remove what you don't recognise."},

	{ID: "LOCKOUT", Group: GroupSettings, Type: WRegNamed, Hives: hku, Every: 10, Base: 80, Mitre: "T1112",
		Paths: []string{cv + `\Policies\System`, `Software\Policies\Microsoft\Windows\System`},
		Names: []string{"DisableTaskMgr", "DisableRegistryTools", "DisableCMD"}, Cond: isNot("", "0"),
		Title:   "A Windows repair tool was disabled",
		Explain: "Task Manager, the Registry Editor or the Command Prompt was blocked for your account. Malware does that so you can't stop it.",
		Advice:  advPw},

	{ID: "SMARTSCREEN", Group: GroupSettings, Type: WRegNamed, Hives: hklm, Every: 15, Base: 70, Mitre: "T1562.001",
		Paths: []string{`SOFTWARE\Policies\Microsoft\Windows\System`, cv + `\Explorer`},
		Names: []string{"EnableSmartScreen", "SmartScreenEnabled"}, Cond: isVal("0", "off"),
		Title:   "The download safety check was switched off",
		Explain: "SmartScreen, the Windows feature that warns you before running unknown downloads, was disabled.",
		Advice:  "Open Windows Security > App & browser control > Reputation-based protection and turn the checks back on."},

	{ID: "PSLOG-OFF", Group: GroupSettings, Type: WRegNamed, Hives: hklm, Every: 15, Base: 65, OnDelete: true, Mitre: "T1562.002",
		Paths: []string{`SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`}, Names: []string{"EnableScriptBlockLogging"},
		Cond:    func(c *Change) bool { return c.Old == "1" && (c.Deleted || c.New == "0") },
		Title:   "PowerShell recording was switched off",
		Explain: "The setting that makes Windows write down PowerShell scripts was turned off. That is one of the ways I see threats, so now I see less.",
		Advice:  "If you didn't do this, re-run the Pawlice setup to turn it back on, and run a scan."},

	{ID: "WU-OFF", Group: GroupSettings, Type: WRegNamed, Hives: hklm, Every: 30, Base: 50, Mitre: "T1562",
		Paths: []string{`SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`}, Names: []string{"NoAutoUpdate"}, Cond: isVal("1"),
		Title:   "Automatic Windows updates were turned off",
		Explain: "Windows will no longer install security updates by itself. Updates fix the holes that attackers use.",
		Advice:  "Unless you really meant it, go to Settings > Windows Update and resume updates."},
}

var reHostsBad = regexp.MustCompile(`(?i)microsoft|windowsupdate|google|facebook|paypal|bank|apple|amazon|defender|kaspersky|avast|avg\.|bitdefender|malwarebytes|norton|eset|mcafee|virustotal|binance|coinbase`)

// WatchByID finds a watch.
func WatchByID(id string) *Watch {
	for i := range Watches {
		if Watches[i].ID == id {
			return &Watches[i]
		}
	}
	return nil
}
