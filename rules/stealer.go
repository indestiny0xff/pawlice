package rules

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Rules aimed at password stealers that do not go through the browser:
// reading its files directly, hiding inside Windows' own tools, loading a
// bad library next to an honest program, and the small habits they share
// (asking for the PC's public address, hiding their folder...).

// ------------------------------------------------- who opens which file

// WinAccessWhat says what kind of secret a Windows path holds: "browser"
// (saved passwords, cookies, the key that unlocks them), "wallet" (a crypto
// wallet's files) or "" (nothing watched).
func WinAccessWhat(path string) string {
	switch {
	case reWinBrowserFile.MatchString(path):
		return "browser"
	case reWinWalletFile.MatchString(path):
		return "wallet"
	}
	return ""
}

const (
	// wallet add-ons of browsers, by their fixed identifiers (MetaMask,
	// Phantom, Coinbase, Trust, Ronin, Binance, TronLink, Keplr, Rabby, OKX,
	// Exodus Web3, Solflare, Backpack)
	walletExtIDs = `nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|hnfanknocfeofbddgcijnmhnfnkdnaad|egjidjbpglichdcondbcbdnbeeppgdph|` +
		`fnjhmkhhmkbjkkabndcnnogagogbneec|fhbohimaelbohpjbbldcngcnapndodjp|ibnejdfjmmkpcnlpebklmnkoeoihofec|dmkamcknogkgcdfhhbddcghachkejeap|` +
		`acmacodkjbdgmoleebolmdjonilkdbch|mcohilncbfahbmgdjkbpemcciiolgcge|aholpfdialjgjfhomihkjbmgjidlcdno|bhhhlbepdkbapadjdnnojkbgioiodbic|` +
		`aflkmfhebedbjioipglgcbcmnbpgliof|ejbalbakoplchlghecdalmeeeajnimhm|ppbibelpcjmhbdihakflkdcoccbgbkpo`
	// where wallet programs keep the wallet itself
	winWalletDirs = `\\appdata\\roaming\\(exodus\\exodus\.wallet|electrum(-ltc)?\\wallets|atomic\\local storage\\leveldb|ethereum\\keystore|` +
		`bitcoin\\wallets|litecoin\\wallets|dogecoin\\wallets|dashcore\\wallets|zcash|armory|bytecoin|monero\\wallets|` +
		`com\.liberty\.jaxx\\indexeddb|guarda\\local storage\\leveldb|binance|walletwasabi\\client\\wallets|` +
		`ledger live|@trezor\\suite-desktop)(\\|$)|\\appdata\\local\\coinomi\\coinomi\\wallets(\\|$)|\\documents\\monero\\wallets(\\|$)`
)

var (
	reWinBrowserFile = re(`\\user data\\([^\\]+\\)?(login data( for account)?|web data|cookies|network\\cookies)$|\\user data\\local state$|` +
		`\\opera (gx )?stable\\([^\\]+\\)?(login data|cookies|network\\cookies|local state)$|` +
		`\\firefox\\profiles\\[^\\]+\\(logins\.json|key4\.db|cookies\.sqlite)$`)
	reWinWalletFile = re(winWalletDirs + `|\\wallet\.dat$|\\local extension settings\\(` + walletExtIDs + `)(\\|$)`)

	// The parts of Windows that open files all over the disk as their job
	// (search, antivirus, backup, the desktop itself).
	reWinReaderCore = re(`^[a-z]:\\windows\\(system32|syswow64)\\(svchost|searchindexer|searchprotocolhost|searchfilterhost|dllhost|` +
		`compattelrunner|sdclt|wbengine|vssvc|vds|lsass|services|csrss|smss|wininit|winlogon|taskhostw|backgroundtaskhost|runtimebroker|sihost|` +
		`mrt|dismhost|cleanmgr|defrag|chkdsk|msiexec|tiworker|trustedinstaller|robocopy|xcopy|consent|fsutil|sppsvc|wermgr|werfault|smartscreen|` +
		`securityhealthservice|mousocoreworker|usoclient|wuauclt|systemsettings|openwith|pickerhost|filecoauth)\.exe$|` +
		`^[a-z]:\\windows\\explorer\.exe$|^[a-z]:\\windows\\servicing\\|^[a-z]:\\windows\\winsxs\\|` +
		`^[a-z]:\\programdata\\microsoft\\windows defender\\|^system$`)
	reWinProgFiles = re(`^[a-z]:\\program files( \(x86\))?\\`)
	// browsers, where they are really installed (any of them may import from another)
	reWinBrowserApp = re(browserHome + `|` + operaHome + `|^[a-z]:\\program files( \(x86\))?\\(mozilla firefox|firefox[ \w]*|librewolf|waterfox|zen browser|tor browser)\\|` +
		`\\appdata\\local\\(mozilla firefox|zen browser|arc)\\`)
	// wallet programs, where they are really installed
	reWinWalletApp = re(`\\(exodus|electrum[ \w.-]*|atomic[ \w]*|ledger live|trezor suite|wasabi wallet|bitcoin|litecoin|dogecoin|dash|zcash|monero[ \w]*|` +
		`coinomi|guarda|binance|armory|jaxx[ \w]*)\\([^\\]+\\){0,3}[^\\]+\.exe$`)
)

// IsBrowserExe reports whether a program has the name of a web browser.
func IsBrowserExe(image string) bool { return reBrowserExe.MatchString(image) }

// InProgramFiles reports whether a program is installed under Program Files.
func InProgramFiles(image string) bool { return reWinProgFiles.MatchString(strings.TrimSpace(image)) }

// winAccessOK reports whether this reader has a good reason to open that
// kind of file. The collector tells in "signed" whether a program installed
// under Program Files carries a valid signature.
func winAccessOK(what string, e *Event) bool {
	img := strings.TrimSpace(e.F("image"))
	if img == "" || reWinReaderCore.MatchString(img) {
		return true // unknown reader: say nothing rather than guess
	}
	if reWinProgFiles.MatchString(img) && e.F("signed") != "no" {
		return true // an installed, signed program: a browser, a password manager, a backup or antivirus tool
	}
	switch what {
	case "browser":
		return reWinBrowserApp.MatchString(img)
	case "wallet":
		return reWinBrowserApp.MatchString(img) || reWinWalletApp.MatchString(img)
	}
	return false
}

const advWinPw = "If you don't know this program, say Yes so I stop it. Then change your important passwords (email, bank) from another device and sign out of all your sessions on those sites."

// ----------------------------------------------------- the usual suspects

const (
	// sites that only answer "what is my public address / where am I"
	ipCheckSites = `(^|\.)(ipify\.org|ip-api\.com|ipinfo\.io|ifconfig\.(me|co|io)|freeipapi\.com|myip\.com|checkip\.amazonaws\.com|checkip\.dyndns\.org|` +
		`icanhazip\.com|ipapi\.co|ipapi\.is|geojs\.io|ipleak\.net|wtfismyip\.com|myexternalip\.com|ident\.me|ipwho\.is|seeip\.org|ipgeolocation\.io|` +
		`db-ip\.com|ip\.sb|ipecho\.net|whatismyipaddress\.com|geoplugin\.net|extreme-ip-lookup\.com|iplogger\.org|2ip\.(ru|io)|ip2location\.io)$`
	// libraries of Windows that programs load without saying from where:
	// a copy with the same name placed next to a program gets loaded instead
	hijackDLLs = `version|clbcatq|winmm|msimg32|cryptbase|cryptsp|profapi|userenv|wtsapi32|dwmapi|uxtheme|propsys|winhttp|wininet|wldp|sspicli|netapi32|` +
		`iphlpapi|secur32|mpr|oleacc|textshaping|edputil|windowscodecs|apphelp|bcrypt|ncrypt|davclnt|duser|dui70|xmllite|wer|tapi32|dxgi|d3d11|` +
		`mscoree|msvcr\d+_clr\d+|winsta|wlanapi|netutils|samcli|srvcli|wkscli|dnsapi|fwpuclnt|rasapi32|rasman|credui|cscapi|linkinfo|ntshrui|` +
		`mfplat|msasn1|dsreg|kernel\.appcore|powrprof|umpdc|windows\.storage|wintypes|coremessaging|textinputframework|devobj|cfgmgr32|setupapi|` +
		`dbgcore|faultrep|atl|comctl32|oleaut32|shfolder|hid|libcef_hook|mswsock|napinsp|nlaapi|wshbth|rsaenh|dpapi|webio|schannel`
	// tools that build or register code and that stealers borrow to run theirs
	buildTools = `msbuild|regasm|regsvcs|installutil|aspnet_compiler|csc|vbc|jsc|ilasm|addinprocess(32)?|applaunch|cvtres|caspol|aspnet_regbrowsers`
	// folders where a project to build has no business being
	oddProject = `\\appdata\\(local|roaming|locallow)\\|\\(temp|tmp)\\|\\programdata\\|\\users\\public\\|\\downloads\\`
	devParent  = `\\(devenv|dotnet|msbuild|code|cursor|rider64|vbcscompiler|servicehub[.\w]*|nuget|vstest[.\w]*|testhost[.\w]*|blend|mstest|` +
		`node|git|bash|sh|make|cmake|ninja|jenkins|agent\.worker|runner\.worker|teamcity[-\w]*|gitlab-runner|wsl|unity|unityhub|unrealbuildtool)\.exe$`
)

// StealerRules are added to the Windows rule set.
var StealerRules = []Rule{
	// --- idea 1: who opens saved passwords, cookies and wallets
	{ID: "WIN-ACC-BROWSER", Score: 86, Mitre: "T1555.003", Kinds: []string{KindAccess},
		Title:   "A program just opened the passwords saved in your web browser",
		Explain: "A program that is not your web browser opened the file where the browser keeps saved passwords, login cookies, or the key that unlocks them. Password-stealing programs do exactly this.",
		Advice:  advWinPw, Fix: "kill-proc", Evidence: "{image} opened {path}",
		When:   "a program that is neither a browser, an installed signed program nor a part of Windows opens a browser's password, cookie or key file",
		Field:  map[string]*regexp.Regexp{"what": re(`^browser$`)},
		Custom: func(e *Event) bool { return !winAccessOK("browser", e) }},
	{ID: "WIN-ACC-WALLET", Score: 88, Mitre: "T1005", Kinds: []string{KindAccess},
		Title:   "A program just opened your crypto wallet",
		Explain: "A program that is not your wallet application opened the wallet's files. Copying those files is enough to empty the wallet.",
		Advice:  "If you didn't do this yourself, say Yes so I stop it, then move your funds to a new wallet from another device as fast as you can.",
		Fix:     "kill-proc", Evidence: "{image} opened {path}",
		When:   "a program that is neither the wallet's own, a browser, an installed signed program nor a part of Windows opens a wallet's files",
		Field:  map[string]*regexp.Regexp{"what": re(`^wallet$`)},
		Custom: func(e *Event) bool { return !winAccessOK("wallet", e) }},
	{ID: "WIN-ACC-DECOY", Score: 92, Mitre: "T1005", Kinds: []string{KindAccess},
		Title:   "A program opened a bait wallet that I had left for thieves",
		Explain: "I keep a few fake crypto-wallet files on this PC. They belong to no program, so nothing honest ever opens them: a program that does is going through the computer looking for wallets to steal.",
		Advice:  advWinPw, Fix: "kill-proc", Evidence: "{image} opened the bait file {path}",
		When:   "a program other than Windows' own search, backup and antivirus opens one of the bait wallet files",
		Field:  map[string]*regexp.Regexp{"what": re(`^decoy$`)},
		Custom: func(e *Event) bool { return !winAccessOK("decoy", e) }},

	// --- idea 2 (part): the first thing nearly every stealer does
	ev("SYS-DNS-IPCHECK", 42, "T1016", "sysmon", []int{22},
		"An unusual program asked the internet where this PC is",
		"A program running from a temporary or downloads folder contacted a service whose only purpose is to tell a computer its public address and country. Password stealers start with this, to label what they steal. Alone it means little: some honest small tools do it too.",
		advDev).
		field("image", `\\(temp|tmp|downloads)\\|\\users\\public\\|\\programdata\\[^\\]+\.exe$|\\appdata\\(roaming|local|locallow)\\|`+winOddExe).
		fieldUnless("image", dropOKImage).
		field("queryname", ipCheckSites).
		show("{image} looked up {queryname}").fix("kill-proc"),

	// --- idea 3: the desktop, script tools, and writing into a browser
	ev("SYS-THREAD-DESKTOP", 86, "T1055", "sysmon", []int{8},
		"A program pushed its own code into the Windows desktop",
		"A program from outside the usual program folders forced its code to run inside Explorer, the program that is your desktop and taskbar. Hidden in there, it looks like a part of Windows while it downloads and steals. Password stealers do exactly this.",
		advPw).
		field("targetimage", `^[a-z]:\\windows\\explorer\.exe$`).
		field("sourceimage", `.`).
		fieldUnless("sourceimage", `^[a-z]:\\(windows|program files( \(x86\))?)\\|^[a-z]:\\programdata\\microsoft\\windows defender\\`).
		show("{sourceimage} -> {targetimage}").fix("kill-source"),
	ev("SYS-THREAD-SCRIPT", 84, "T1055", "sysmon", []int{8},
		"A script tool pushed code into another program",
		"A tool that runs scripts or builds programs (PowerShell, a script host, MSBuild...) forced code to run inside another program. Those tools have no reason to do that; malware started through them does it to move into a program that looks innocent.",
		advPw).
		field("sourceimage", `\\(powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|cmd|`+buildTools+`)\.exe$`).
		fieldUnless("targetimage", `\\lsass\.exe$|\\(powershell|pwsh|conhost)\.exe$`).
		show("{sourceimage} -> {targetimage}").fix("kill-source"),
	ev("SYS-BROWSER-WRITE", 62, "T1055", "sysmon", []int{10},
		"A program opened your browser's memory with the right to change it",
		"A program that is not installed in the usual program folders opened your running browser with the right to write into its memory. That is the first step of taking saved passwords and cookies from inside the browser. Some screen, accessibility and game tools do it too.",
		advPw).
		field("targetimage", browserExe).
		field("sourceimage", `.`).
		fieldUnless("sourceimage", `^[a-z]:\\(windows|program files( \(x86\))?)\\|^[a-z]:\\programdata\\microsoft\\windows defender\\|`+browserHome+`|`+operaHome).
		fieldUnless("child", `^yes$`).                                  // it started that browser itself: the browser rules judge that
		custom(func(e *Event) bool { return accessBits(e)&0x20 != 0 }). // PROCESS_VM_WRITE
		dyn(func(e *Event) int {
			if reOddStarterWin.MatchString(e.F("sourceimage")) {
				return 88
			}
			return 62
		}).
		show("{sourceimage} -> {targetimage} (access {grantedaccess})").fix("kill-source"),

	{ID: "BROWSER-DEBUGGED", Score: 90, Mitre: "T1185", Kinds: []string{KindMemory},
		Title:   "A program started your browser and is steering it from the inside",
		Explain: "A program from a folder where programs do not normally live started your browser and attached itself to it as a debugger: it can stop the browser at any point and read what it holds, including the key that protects your saved passwords and cookies. Only developers' tools do this, and they are not started from a downloads or temporary folder.",
		Advice:  advWinPw, Fix: "kill-parent", Evidence: "{parent} is debugging {image}",
		When:  "a browser that was just started by a program from an unusual folder (or by a Windows program that never starts browsers) has a debugger attached",
		Field: map[string]*regexp.Regexp{"finding": re(`debugged`)}},

	// --- idea 4: Windows' build tools used as a launcher
	{ID: "LOL-MSBUILD", Score: 78, Mitre: "T1127.001", Kinds: []string{KindProc},
		Title:    "A Windows build tool was used to run hidden code",
		Explain:  "MSBuild (or a similar tool that comes with Windows) was started on a project that sits in a temporary or hidden folder, or on a file that is not a project at all. Those tools build programs for developers; malware feeds them a booby-trapped project so that its code runs under a trusted Windows name.",
		Advice:   advPw,
		Evidence: "{cmdline}",
		When:     "MSBuild or a similar .NET tool is started on a file in AppData, Temp, ProgramData, Public or Downloads, or on a .cmd/.bat/.txt file, by something that is not a development tool",
		Custom:   lolBuild},
	tx("LOL-FORFILES", 66, "T1202",
		"A program was launched in a roundabout way (forfiles)",
		"The Windows tool forfiles, made to tidy up old files, was used to start a script or a program instead. Going through it hides who really launched the command.",
		advPw, `\bforfiles(\.exe)?\s[^\n]{0,200}/c\s+["']?[^\n]{0,120}(\bcall\s|\bstart\s|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|msbuild|\bren\s+@file|\.(bat|cmd|vbs|js|hta|ps1)\b)`).
		only(KindProc, KindScript, KindRunMRU),

	// --- idea 5: fetch a program, start it, all in one script
	{ID: "PS-DL-RUN", Score: 56, Mitre: "T1105", Kinds: []string{KindProc, KindScript, KindRunMRU}, IsText: true,
		Title:   "A script downloaded a program and started it right away",
		Explain: "One and the same command fetched a program from the internet, saved it, and ran it. Installers from well-known publishers sometimes work like that; so do droppers, which is why the score rises when the address is a bare number, a free file-storage site, or when the program is started hidden or as administrator.",
		Advice:  "Only fine if you just started an installer you trust. If this came from a file you were sent, or from a page that asked you to paste something, say Yes.",
		Text:    re(`(invoke-webrequest|\biwr\b|\bwget\b|\bcurl(\.exe)?\b|invoke-restmethod|\birm\b|start-bitstransfer|\.downloadfile\(|bitsadmin[^\n]{0,40}/transfer|certutil[^\n]{0,40}-urlcache)`),
		And: []*regexp.Regexp{
			re(`(-outfile|-o\s|--output|\.downloadfile\(|-destination|/transfer|-urlcache)`),
			re(`(start-process|\bsaps\b|\bstart\s+["'$%\\\w]|invoke-item|\bii\s|&\s*["'$(]|\bcall\s|shellexecute|\[diagnostics\.process\]::start|\.run\(|msiexec[^\n]{0,20}/i)`),
			re(`\.(exe|msi|scr|com|pif|dll|bat|cmd)\b|\$env:temp|%temp%|\$out\b`),
			re(`https?://`), // the address is written in the command itself
		},
		Unless: re(`winget|chocolatey|scoop\.sh|get\.scoop|aka\.ms/|dot\.net/v1|rustup|nvm-setup|vs_(buildtools|community|enterprise)|dotnet-install|install-module|maven-wrapper|nuget|playwright|` +
			`(github\.com|githubusercontent\.com|microsoft\.com|windows\.net|visualstudio\.com|python\.org|nodejs\.org|golang\.org|go\.dev|mozilla\.org|google\.com|` +
			`jetbrains\.com|docker\.com|apache\.org|nuget\.org|oracle\.com|adobe\.com|nvidia\.com|amd\.com|intel\.com|steampowered\.com|apple\.com|videolan\.org|7-zip\.org|git-scm\.com)/`),
		DynScore: dlRunScore},

	// --- idea 6: a library dressed as a part of Windows
	ev("SYS-DLL-IMPOSTOR", 66, "T1574.001", "sysmon", []int{7},
		"A program loaded a library that poses as a part of Windows",
		"A program running from your own folders loaded a library that has the name of a Windows component but sits next to the program instead of in Windows' folder, and is not signed by Microsoft. This is how malware gets an honest, signed program to run its code. Some game modifications use the same trick.",
		advPw).
		field("imageloaded", `\\(`+hijackDLLs+`)\.dll$`).
		fieldUnless("imageloaded", `^[a-z]:\\(windows|program files( \(x86\))?)\\|\\(steamapps|epic games|riot games|gog galaxy|battle\.net|ubisoft|origin games|ea games)\\`).
		fieldUnless("signature", `^microsoft (windows|corporation)`).
		dyn(func(e *Event) int {
			if reOddStarterWin.MatchString(e.F("image")) || reTempDl.MatchString(e.F("imageloaded")) {
				return 80
			}
			return 66
		}).
		show("{image} loaded {imageloaded}").fix("kill-proc"),

	// --- idea 7: the password keeper touched at all, and hiding one's folder
	ev("SYS-LSASS-TOUCH", 58, "T1134.001", "sysmon", []int{10},
		"An unusual program reached into Windows' password keeper",
		"A program from a folder where programs do not normally live opened LSASS, the Windows component that holds your passwords and the system's own identity. It did not ask to read the passwords themselves, but borrowing that identity is how some stealers unlock what the browser protects. Some monitoring and game-protection tools open it too.",
		advPw).
		field("targetimage", `\\lsass\.exe$`).
		field("sourceimage", `.`).
		fieldUnless("sourceimage", `^[a-z]:\\(windows|programdata\\microsoft\\windows defender)\\`).
		custom(func(e *Event) bool {
			bits := accessBits(e)
			if bits&0x10 != 0 {
				return false // reading the memory: SYS-LSASS-READ says it, louder
			}
			// 0x1000 alone ("who are you?") is what any program listing the
			// running programs asks for: only more than that counts
			if bits&^0x101000 == 0 {
				return false
			}
			src := e.F("sourceimage")
			if reWinProgFiles.MatchString(src) {
				return e.F("signed") == "no" // installed but unsigned
			}
			return true
		}).
		show("{sourceimage} -> lsass.exe (access {grantedaccess})").fix("kill-source"),
	tx("HIDE-PROGRAM", 46, "T1564.001",
		"A program folder was made invisible",
		"A command marked a program, or the folder a program was just installed in, as a hidden system item, so that it no longer shows in the file explorer. Honest installers have no reason to hide where they put things.",
		advDev, `\battrib(\.exe)?\s[^\n]{0,40}\+h\b[^\n]{0,20}(\+s\b)?[^\n]{0,20}["']?[a-z]:\\(program files( \(x86\))?|programdata|users\\[^\\]+\\appdata)\\`).
		unless(`\\(desktop\.ini|thumbs\.db)\b`).only(KindProc, KindScript),
}

func accessBits(e *Event) uint64 {
	s := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(e.F("grantedaccess"))), "0x")
	v, _ := strconv.ParseUint(s, 16, 32)
	return v
}

var (
	reTempDl      = re(`\\(temp|tmp)\\|\\downloads\\`)
	reBuildTool   = re(`\\(` + buildTools + `)\.exe$`)
	reBuildOrig   = re(`^(` + buildTools + `)\.exe$`)
	reOddProject  = re(oddProject)
	reNotProject  = re(`\.(cmd|bat|txt|log|dat|tmp|png|jpg|ini|json|db)["']?(\s|$)`)
	reDevParent   = re(devParent)
	reDevFolder   = re(`\\(source|repos|projects?|src|dev|code|workspace|git|github|build|obj|bin|\.nuget|nuget|visualstudio|microsoft visual studio|jetbrains|unity)\\`)
	reBareIPURL   = re(`https?://\d{1,3}(\.\d{1,3}){3}([:/]|\b)`)
	reFreeStorage = re(`storjshare\.io|r2\.dev|pages\.dev|workers\.dev|discord(app)?\.com/attachments|cdn\.discordapp|catbox\.moe|gofile\.io|transfer\.sh|file\.io|0x0\.st|` +
		`anonfiles|pixeldrain|mediafire|mega\.nz|dropboxusercontent|bitbucket\.org/[^\s]+/downloads|temp\.sh|paste\.|\.(top|xyz|icu|tk|shop|cfd|sbs|click|lol)/`)
	reRunAsHidden = re(`-verb\s+runas|-windowstyle\s+h|-w\s+h(idden)?\b|\bhidden\b`)
)

// lolBuild recognises a build tool started on something that is not a
// developer's project.
func lolBuild(e *Event) bool {
	img, cmd := e.F("image"), e.F("cmdline")
	if !reBuildTool.MatchString(img) && !reBuildOrig.MatchString(strings.TrimSpace(e.F("origname"))) {
		return false
	}
	if reDevParent.MatchString(e.F("parent")) {
		return false
	}
	// the arguments, without the tool's own path
	args := cmd
	if i := strings.Index(strings.ToLower(cmd), ".exe"); i >= 0 {
		args = cmd[i+4:]
	}
	if reDevFolder.MatchString(args) {
		return false
	}
	return reOddProject.MatchString(args) || reNotProject.MatchString(args)
}

func dlRunScore(e *Event) int {
	t := e.Text
	if t == "" {
		t = e.F("cmdline")
	}
	s := 56
	if reBareIPURL.MatchString(t) || reFreeStorage.MatchString(t) {
		s += 16
	}
	if reRunAsHidden.MatchString(t) {
		s += 8
	}
	if reOddStarterWin.MatchString(e.F("parent")) {
		s += 6
	}
	return s
}

// ------------------------------------------------ signals that add up

// comboWindow is how long two warning signs from one program count together.
const comboWindow = 5 * time.Minute

// The least an alert must score to count as a warning sign of its own.
const comboFloor = 40

type comboSeen struct {
	at    time.Time
	title string
}

// combine remembers that a program raised this alert and, when the same
// program raised a different one a moment ago, makes the alert serious: two
// unrelated warning signs from one program are rarely a coincidence. It
// returns the titles of the earlier signs.
func (e *Engine) combine(a *Alert, now time.Time) []string {
	if e.Unix() || a.Fix == nil || a.Fix.Kind != FixKill || a.Score < comboFloor {
		return nil
	}
	who, name := a.Fix.Target, a.Fix.Arg
	if a.Fix.Up != "" {
		who, name = a.Fix.Up, a.Fix.UpArg
	}
	if !pidOK(who) || name == "" {
		return nil
	}
	key := who + "|" + strings.ToLower(name)
	if e.combo == nil {
		e.combo = map[string]map[string]comboSeen{}
	}
	if len(e.combo) > 4000 {
		e.combo = map[string]map[string]comboSeen{}
	}
	seen := e.combo[key]
	if seen == nil {
		seen = map[string]comboSeen{}
		e.combo[key] = seen
	}
	var before []string
	for id, s := range seen {
		if now.Sub(s.at) > comboWindow {
			delete(seen, id)
			continue
		}
		if id != a.RuleID {
			before = append(before, s.title)
		}
	}
	seen[a.RuleID] = comboSeen{now, a.Title}
	sort.Strings(before)
	return before
}
