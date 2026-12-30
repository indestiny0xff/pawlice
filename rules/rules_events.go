package rules

import (
	"strconv"
	"strings"
	"time"
)

var (
	reSvcBad     = re(`powershell|pwsh|cmd(\.exe)?["']?\s+/c|%comspec%|mshta|rundll32|regsvr32|certutil|\\\\127\.0\.0\.1\\|\\admin\$\\|\\users\\public\\|\\temp\\|\\appdata\\|\\perflogs\\|\\\$recycle|\\downloads\\|` + winOddCmd)
	reSvcDriver  = re(`\.sys["']?\s*$`)
	reSvcDrvOK   = re(`\\(system32|syswow64)\\drivers\\|\\driverstore\\|^\\?systemroot\\|^system32\\|\\program files`)
	reSvcTrusted = re(`^["']?(\\\?\?\\)?([a-z]:\\(windows|program files( \(x86\))?)\\|\\?systemroot\\|system32\\|%systemroot%|%programfiles)`)
	reBitsBad    = re(`https?://\d+\.\d+\.\d+\.\d+|pastebin|discord|githubusercontent|transfer\.sh|ngrok|duckdns|\.(ps1|hta|vbs|js|bat|cmd|scr)(\?|$)`)
	reBitsLocal  = re(`https?://(127\.|localhost|10\.|192\.168\.|\[::1\])`)
)

func serviceScore(e *Event) int {
	name := strings.ToLower(e.F("servicename"))
	if strings.Contains(name, "pawlice") || strings.HasPrefix(name, "sysmon") {
		return 0
	}
	p := e.F("imagepath")
	switch {
	case reSvcBad.MatchString(p):
		return 88
	case reSvcDriver.MatchString(p):
		if reSvcDrvOK.MatchString(p) {
			return 0
		}
		return 72
	case reSvcTrusted.MatchString(p):
		return 20
	}
	return 45
}

// EventRules look at specific Windows event log records.
var EventRules = []Rule{
	// ------------------------------------------------------------ Security log
	ev("LOG-1102", 85, "T1070.001", "security", []int{1102},
		"The Windows security log was just erased",
		"Someone wiped the journal where Windows writes down security events. Attackers do that to remove their traces.",
		advScan),

	ev("LOG-104", 78, "T1070.001", "system", []int{104},
		"A Windows activity log was erased",
		"One of the journals where Windows records what happens was wiped. Attackers do that to remove their traces.",
		advScan).show("Log erased: {channel}"),

	ev("ACCT-NEW", 65, "T1136.001", "security", []int{4720},
		"A new user account was created on this PC",
		"A new Windows account named '{targetusername}' was just created. Attackers create extra accounts so they can come back later.",
		"If you didn't create it: Settings > Accounts > Other users, and remove it.").
		fieldUnless("targetusername", `^(defaultuser\d*|wdagutilityaccount)$|\$$`).
		show("New account: {targetusername} (created by {subjectusername})").fix("user"),

	ev("ACCT-ADMIN", 80, "T1098", "security", []int{4732},
		"Someone was given administrator powers",
		"An account was just added to the Administrators group. Administrators can do anything on this PC.",
		"If you didn't do this: Settings > Accounts > Other users, and check who is an administrator.").
		field("targetsid", `^S-1-5-32-544$`).show("Member {membersid} added by {subjectusername}"),

	ev("ACCT-RDPGROUP", 70, "T1098", "security", []int{4732},
		"An account was allowed to connect remotely",
		"An account was added to the group of people allowed to control this PC from a distance (Remote Desktop).",
		"If you didn't do this, remove it in Settings > System > Remote Desktop > Remote Desktop users.").
		field("targetsid", `^S-1-5-32-555$`).show("Member {membersid} added by {subjectusername}"),

	ev("ACCT-PWRESET", 45, "T1098", "security", []int{4724},
		"An account password was reset by someone else",
		"The password of the account '{targetusername}' was reset by '{subjectusername}'.",
		"If that wasn't you, someone else has control of this PC: get help.").
		fieldUnless("subjectusername", `\$$`).show("{subjectusername} reset the password of {targetusername}"),

	ev("ACCT-BUILTIN-ON", 70, "T1078.001", "security", []int{4722},
		"A hidden built-in account was switched on",
		"The built-in Administrator or Guest account, normally disabled on home PCs, was just enabled.",
		"If you didn't do this, disable it again and run a full scan with Windows Security.").
		field("targetsid", `-50[01]$`).show("Account enabled: {targetusername}"),

	ev("LOGON-BRUTE", 70, "T1110", "security", []int{4625},
		"Someone is guessing passwords on this PC",
		"There were many failed sign-in attempts in a few minutes. Either someone forgot their password, or someone is trying to guess it.",
		"If that's not you: make sure your password is long, and turn off Remote Desktop if you don't use it.").
		atLeast(10, 5*time.Minute).cool(15 * time.Minute).show("Last try: account '{targetusername}' from {ipaddress}"),

	ev("LOGON-RDP", 60, "T1021.001", "security", []int{4624},
		"Someone signed in to this PC remotely",
		"The account '{targetusername}' just opened a Remote Desktop session from another computer.",
		"If that wasn't you: disconnect from the internet, change your password, and turn off Remote Desktop.").
		field("logontype", `^10$`).fieldUnless("ipaddress", `^(127\.|::1|-?$)`).
		show("{targetusername} from {ipaddress}"),

	ev("AUDIT-OFF", 70, "T1562.002", "security", []int{4719},
		"Windows' security recording was turned down",
		"Someone switched off part of what Windows writes in its security journal. That makes an intruder harder to see.",
		advScan).custom(func(e *Event) bool {
		c := e.F("auditpolicychanges")
		return strings.Contains(c, "%%8448") || strings.Contains(c, "%%8450")
	}),

	// --------------------------------------------------------------- System log
	ev("SVC-NEW", 45, "T1543.003", "system", []int{7045},
		"A new background service was installed",
		"A new service called '{servicename}' was installed. Services start with Windows and run in the background with a lot of power. Drivers, games and antivirus install them, and so does malware.",
		"If you just installed a program or a device, that's expected. If not, run a full scan with Windows Security.").
		dyn(serviceScore).show("{servicename}: {imagepath}").fix("svc"),

	// ------------------------------------------------------- Windows Defender
	ev("DEF-FOUND", 82, "T1204", "defender", []int{1006, 1015, 1116},
		"Windows Defender caught something nasty",
		"Your antivirus found a threat: {threat name}. Good news: it was spotted. Let Defender finish the job.",
		"Open Windows Security > Virus & threat protection > Protection history and choose 'Remove' or 'Quarantine'.").
		show("{threat name} in {path}"),

	ev("DEF-FAILED", 95, "T1204", "defender", []int{1118, 1119},
		"Windows Defender found a threat but could not remove it",
		"Your antivirus found {threat name} but failed to clean it. The threat may still be active.",
		"Open Windows Security and run an 'Offline scan' (Scan options > Microsoft Defender Offline scan).").
		show("{threat name} in {path}"),

	ev("DEF-RT-OFF", 85, "T1562.001", "defender", []int{5001, 5010, 5012},
		"Your antivirus protection was switched off",
		"Windows Defender's live protection was just disabled. While it is off, nothing checks the files you open.",
		"Open Windows Security > Virus & threat protection and turn 'Real-time protection' back on."),

	ev("DEF-EXCLUSION", 75, "T1562.001", "defender", []int{5007},
		"A blind spot was added to Windows Defender",
		"Your antivirus was told to stop looking at a folder, a file type or a program. Malware adds these 'exclusions' to hide there.",
		"Open Windows Security > Virus & threat protection > Manage settings > Exclusions and remove anything you don't recognise.").
		field("new value", `\\exclusions\\`).show("{new value}"),

	ev("DEF-TAMPER", 65, "T1562.001", "defender", []int{5013},
		"Something tried to change your antivirus settings and was blocked",
		"Windows Defender's tamper protection stopped a change to its settings. Something on this PC wanted your antivirus weaker.",
		advScan).show("{value}"),

	// ------------------------------------------------------------- Other logs
	ev("BITS-ODD", 65, "T1197", "bits", []int{59},
		"A background download from an unusual place started",
		"The Windows background downloader (normally used for updates) is fetching a file from an unusual address.",
		advScan).custom(func(e *Event) bool {
		u := e.F("url")
		return reBitsBad.MatchString(u) && !reBitsLocal.MatchString(u)
	}).show("{url}"),

	ev("WMI-SUB", 80, "T1546.003", "wmi", []int{5861},
		"A hidden trigger was planted in Windows (WMI)",
		"Something registered a permanent Windows trigger that can re-launch a program later. It is a sneaky way for malware to come back after a restart.",
		advScan).unless(`scm event log consumer|bvtfilter`),

	ev("ISO-MOUNT", 45, "T1553.005", "vhdmp", []int{1},
		"A disk image file was opened",
		"You opened a disk image (.iso, .img, .vhd). Attackers send these by email or download because files inside them skip some of Windows' safety checks.",
		"If it came from an email or a website you don't fully trust, don't run anything inside it.").
		and(`\.(iso|img|vhdx?)\b`, `\\users\\`).
		unless(`docker|wsl|\\packages\\|ext4\.vhdx|hyper-v|virtual hard disks|xbox`),

	// ------------------------------------------------------------------ Sysmon
	ev("SYS-LOLNET", 65, "T1218", "sysmon", []int{3},
		"A Windows tool that shouldn't use the internet just did",
		"A built-in Windows tool that normally works offline connected to an internet address. That is typical of malware borrowing trusted tools.",
		advScan).
		field("image", `\\(regsvr32|mshta|rundll32|certutil|wscript|cscript|installutil|regasm|cmstp|notepad|calc)\.exe$`).
		fieldUnless("destinationip", `^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|fe80|::1|f[cd]|0\.0\.0\.0)`).
		show("{image} -> {destinationip}:{destinationport} {destinationhostname}").fix("kill-proc"),

	ev("SYS-STOPPED", 70, "T1562.001", "sysmon", []int{4},
		"The Sysmon watchdog was stopped",
		"Sysmon, the extra recorder that helps me see what happens on this PC, was stopped.",
		"If you didn't stop it yourself, something may be trying to work unseen. Restart the PC and run a scan.").
		field("state", `stopped`),

	ev("SYS-DRIVER", 80, "T1068", "sysmon", []int{6},
		"An unsigned driver was loaded into Windows",
		"A driver (software that runs at the deepest level of Windows) was loaded without a valid signature from its maker. Attackers use bad drivers to switch off protections.",
		advScan).custom(func(e *Event) bool {
		st := strings.ToLower(e.F("signaturestatus"))
		return strings.EqualFold(e.F("signed"), "false") || (st != "" && st != "valid")
	}).show("{imageloaded}"),

	ev("SYS-THREAD-LSASS", 95, "T1055", "sysmon", []int{8},
		"A program injected code into Windows' password keeper",
		"A program forced its own code into LSASS, the Windows component that holds your passwords.",
		advPw).field("targetimage", `\\lsass\.exe$`).
		fieldUnless("sourceimage", `^[a-z]:\\windows\\system32\\(csrss|wininit|services|svchost|lsass)\.exe$`).
		show("{sourceimage} -> {targetimage}").fix("kill-source"),

	ev("SYS-THREAD", 72, "T1055", "sysmon", []int{8},
		"A program injected code into another program",
		"A program from an unusual folder forced its code to run inside another program. Malware does this to hide inside something trusted.",
		advScan).
		field("sourceimage", `.`).
		fieldUnless("sourceimage", `^[a-z]:\\(windows|program files( \(x86\))?)\\|^[a-z]:\\programdata\\microsoft\\windows defender\\|`+browserHome+`|`+operaHome).
		fieldUnless("targetimage", `\\lsass\.exe$`).
		show("{sourceimage} -> {targetimage}").fix("kill-source"),

	ev("SYS-LSASS-READ", 90, "T1003.001", "sysmon", []int{10},
		"A program is reading Windows' password memory",
		"A program opened the memory of LSASS, the Windows component that holds your passwords, with the right to read it. Password stealers do exactly that.",
		advPw).field("targetimage", `\\lsass\.exe$`).
		fieldUnless("sourceimage", `^[a-z]:\\(windows\\(system32|syswow64|winsxs)|program files( \(x86\))?|programdata\\microsoft\\windows defender)\\`).
		custom(func(e *Event) bool {
			s := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(e.F("grantedaccess"))), "0x")
			v, err := strconv.ParseUint(s, 16, 32)
			return err == nil && v&0x10 != 0
		}).show("{sourceimage} -> lsass.exe (access {grantedaccess})").fix("kill-source"),

	ev("SYS-DUMPFILE", 92, "T1003", "sysmon", []int{11},
		"A copy of Windows' password store was written to disk",
		"A file that looks like a dump of Windows' passwords was just created.",
		advPw).
		field("targetfilename", `lsass[^\\]*\.(dmp|mdmp)$|\\(sam|security|system)\.(save|sav|hiv|hive|bak)$|\\ntds\.dit$`).
		show("{targetfilename} (written by {image})").fix("kill-proc"),

	ev("SYS-RANSOMNOTE", 90, "T1486", "sysmon", []int{11},
		"A ransom note may have been dropped on your PC",
		"A file with a typical ransomware name ('how to decrypt your files') was just created. Ransomware locks your files and asks for money.",
		"Turn the PC off NOW (hold the power button) and ask for help before turning it back on.").
		field("targetfilename", `\\[^\\]*(how[_ -]?to[_ -]?(decrypt|restore|recover)|decrypt[_ -]?(instructions|files|my)|restore[_ -]?(my[_ -]?)?files|readme[_ -]?(for[_ -]?)?decrypt|recover[_ -]?your[_ -]?files|your[_ -]?files[_ -]?are[_ -]?encrypted|ransom[_ -]?note)[^\\]*$`).
		show("{targetfilename}"),

	ev("SYS-DOUBLEEXT", 65, "T1036.007", "sysmon", []int{11},
		"A program disguised as a document appeared",
		"A file with two extensions, like 'photo.jpg.exe', was created. It pretends to be a document but it is a program.",
		"Don't open it. Delete it, or scan it with Windows Security (right-click > Scan).").
		field("targetfilename", `\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|mp[34])\.(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|hta)$`).
		show("{targetfilename}"),

	ev("SYS-PIPE", 90, "T1570", "sysmon", []int{17, 18},
		"The fingerprint of a known attack tool was seen",
		"A program created a communication channel with a name used by well-known hacking toolkits.",
		advPw).
		field("pipename", `\\(msagent_|postex_|status_[0-9a-f]{2}|msse-\d+-server|meterpreter|psexesvc|paexec|remcom|csexec|isapi_http|sdlrpc|ahexec|winsession|lsadump|cachedump|wceservicepipe)`).
		show("{pipename} ({image})").fix("kill-proc"),

	ev("SYS-WMI", 85, "T1546.003", "sysmon", []int{20},
		"A hidden trigger was planted in Windows (WMI)",
		"Something registered a permanent Windows trigger that runs a command by itself later. It is a sneaky way for malware to survive a restart.",
		advScan).field("destination", `.`).unless(`scm event log consumer`).show("{name}: {destination}"),

	ev("SYS-DNS-LOL", 60, "T1071", "sysmon", []int{22},
		"A command-line tool contacted a site attackers like",
		"A Windows scripting tool looked up a site that is often used to host malware or receive stolen data (paste sites, chat webhooks, free dynamic domains).",
		advDev).
		field("image", `\\(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|conhost|forfiles|`+buildTools+`)\.exe$`).
		field("queryname", `pastebin\.com|paste\.ee|rentry\.co|raw\.githubusercontent\.com|gist\.githubusercontent\.com|discord(app)?\.com|api\.telegram\.org|transfer\.sh|ngrok|trycloudflare\.com|duckdns\.org|no-ip\.|ddns\.net|hopto\.org|portmap\.io|serveo\.net|webhook\.site|pages\.dev|workers\.dev|\.(top|xyz|icu|tk|shop|cfd|sbs)$|`+dropStrong).
		show("{image} looked up {queryname}").fix("kill-proc"),

	ev("SYS-DNS-DROP", 68, "T1102", "sysmon", []int{22},
		"An unusual program contacted an online service attackers hide behind",
		"A program running from a temporary or downloads folder contacted a well-known online service (a chat app, a notes or file-sharing site, a crypto network...) without being that service's own app. Password stealers and remote-control malware send what they took, and receive their orders, through services like these, because the traffic looks ordinary.",
		advPw).
		field("image", `\\(temp|tmp|downloads)\\|\\users\\public\\|\\programdata\\[^\\]+\.exe$|\\appdata\\(roaming|local|locallow)\\|`+winOddExe).
		fieldUnless("image", dropOKImage).
		field("queryname", dropStrong+`|`+dropWeak).
		dyn(func(e *Event) int {
			if reDropStrong.MatchString(e.F("queryname")) {
				return 68
			}
			return 52
		}).
		show("{image} looked up {queryname}").fix("kill-proc"),

	ev("SYS-DNS-MINER", 78, "T1496", "sysmon", []int{22},
		"Your PC contacted a crypto-mining service",
		"A program looked up a 'mining pool', the kind of server crypto-miners report to. Someone may be using your PC to mine coins.",
		advScan).
		field("queryname", `nanopool\.org|minexmr\.com|2miners\.com|f2pool\.com|ethermine\.org|supportxmr\.com|nicehash\.com|hashvault\.pro|herominers\.com|unmineable\.com|moneroocean\.stream|xmrpool\.|minergate\.com|c3pool\.`).
		show("{image} looked up {queryname}").fix("kill-proc"),

	ev("SYS-TAMPER", 78, "T1055.012", "sysmon", []int{25},
		"A program was swapped for another one while starting",
		"A program was replaced in memory by something else right as it started ('process hollowing'). Malware does this to wear the mask of a trusted program.",
		advPw).field("type", `replaced`).
		fieldUnless("image", `\\(chrome|msedge|firefox|brave|opera|vivaldi|msedgewebview2|teams|ms-teams|slack|discord|code)\.exe$`).
		show("{image}").fix("kill-proc"),

	// --------------------------------------------------------------- Downloads
	Rule{ID: "DL-DOUBLE", Score: 78, Mitre: "T1036.007", Kinds: []string{KindDownload},
		Title:   "You downloaded a program disguised as a document",
		Explain: "This file has two extensions, like 'invoice.pdf.exe'. It pretends to be a document but it is really a program.",
		Advice:  "Don't open it. Delete it, unless you are 100% sure where it comes from.",
		Text:    re(`\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp[34]|rtf)\.(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|hta|lnk|msi)$`)},

	Rule{ID: "DL-RISKY", Score: 40, Mitre: "T1204.002", Kinds: []string{KindDownload},
		Title:   "You downloaded a type of file attackers love",
		Explain: "This kind of file can run commands on your PC as soon as you open it. Normal documents, photos and videos don't use these formats.",
		Advice:  "Only open it if you were expecting it and you trust where it came from. When in doubt, right-click > Scan with Microsoft Defender.",
		Text:    re(`\.(hta|js|jse|vbs|vbe|wsf|wsh|scr|pif|lnk|ps1|bat|cmd|chm|xll|cpl|jar|iso|img|vhdx?|appinstaller|msix|one)$`)},

	downloadSourceRule("PC"),
}

// All is every rule, text rules first.
var All = append(append(append(append(append([]Rule{}, TextRules...), EventRules...), MemRules...), BrowserGuardRules...), StealerRules...)

// Online services that malware uses to receive orders or send out what it
// stole ("living off trusted sites"); the list follows the lolC2 project
// (https://lolc2.github.io). Only the site name is visible to us, so services
// that honest programs contact all day (GitHub, Microsoft Graph, Azure
// storage, Google's general API host, AI services) are left out on purpose.
const (
	// seldom contacted by anything but the service's own app
	dropStrong = `(^|\.)(gofile\.io|catbox\.moe|file\.io|0x0\.st|transfer\.sh|pixeldrain\.com|temp\.sh|anonfiles\.com|api\.telegram\.org|t\.me|telegra\.ph|discord(app)?\.com|webhook\.site|pastebin\.com|cfargotunnel\.com|trycloudflare\.com|infura\.io|alchemy\.com|publicnode\.com|rpc\.ankr\.com|binance\.org|polygon-rpc\.com|rpc-mainnet\.matic\.network|cloudflare-eth\.com|etherscan\.io|bscscan\.com|api\.blockcypher\.com|quiknode\.pro|llamarpc\.com|1rpc\.io|drpc\.org|blastapi\.io|chainstack\.com|p2pify\.com|tenderly\.co|getblock\.io|moralis\.io|moralis-nodes\.com|nodereal\.io|mainnet-beta\.solana\.com|helius-rpc\.com|trongrid\.io|tronscanapi\.com|toncenter\.com|tonapi\.io|blockchain\.info|mempool\.space|blockstream\.info|blockchair\.com|pythonanywhere\.com|translate\.goog)$`
	// used by honest small tools too: a lower score
	dropWeak = `(^|\.)(api\.notion\.com|slack\.com|api\.trello\.com|app\.asana\.com|dropboxapi\.com|api\.(x|twitter)\.com|upload\.twitter\.com|oauth\.reddit\.com|lichess\.org|api\.zoom\.us|zulipchat\.com|matrix\.org|strava\.com|api\.spotify\.com|api(-v2)?\.soundcloud\.com|virustotal\.com|(sheets|slides|gmail)\.googleapis\.com|firebaseio\.com|msappproxy\.net|workers\.dev|pages\.dev|api\.onedrive\.com|webexapis\.com|whatsapp\.net|atlassian\.net|graph\.instagram\.com|api\.instagram\.com)$|(^|\.)xray\.[a-z0-9-]+\.amazonaws\.com$`
	// the services' own apps, browsers, and where per-user apps and developer tools live
	dropOKImage = `\\appdata\\local\\(programs|microsoft\\windowsapps)\\|\\(discord\w*|telegram[ \w]*|betterdiscord|vencord|webcord|ferdium|franz|rambox|google|microsoft|bravesoftware|mozilla firefox|vivaldi|opera[ \w]*|slack|zoom|spotify|dropbox|notion|whatsapp|signal|element-desktop|exodus|atomic|ledger live|trezor suite|metamask|obsidian|zen browser|arc|steam|jetbrains|github desktop|githubdesktop|\.vscode|\.cursor|pip|npm|pnpm|yarn|node_modules|scoop|nvm)\\|\\(chrome|msedge|firefox|brave|opera|vivaldi|code|cursor|python\w*|node|bun|deno|update|squirrel)\.exe$`
)

var reDropStrong = re(dropStrong)
