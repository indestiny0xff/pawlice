package rules

import (
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Advice shared by several rules. Written for people who are not in infosec.
const (
	advScan = "If you didn't do this on purpose, open Windows Security and run a full scan, and think about what you opened or installed in the last few minutes."
	advPw   = "If you didn't do this on purpose: disconnect from the internet, run a full scan with Windows Security, then change your important passwords (email, bank) from another device."
	advDev  = "If you (or a tool you trust) did this on purpose, you can relax. If not, run a full scan with Windows Security."
	advScam = "If a website, an email or someone on the phone told you to do this, it is a scam. Stop, close the page, and don't follow their instructions."
)

// lolArgs is "a Windows built-in tool, called with arguments that fetch or hide things".
const (
	lolTool = `(powershell|pwsh|mshta|cmd(\.exe)?["']?\s+/[ck]|curl|msiexec|rundll32|regsvr32|wscript|cscript|bitsadmin|certutil|conhost|finger|ssh|forfiles)`
	lolArgs = `(https?://|-e(nc|ncodedcommand|c)?\s+["']?[a-z0-9+/]{20,}|-w(in(dowstyle)?)?\s+(h(id(den)?)?|1)\b|\biex\b|invoke-|\|\s*\w|javascript:|vbscript:|frombase64|downloadstring|\\\\[\w.-]+@(ssl|\d+)\\)`
	lure    = `(not\s+a\s+robot|re-?captcha|captcha|verif(y|ication|ied)|human|cloudflare|ray\s*id|antibot|ddos\s+protection|security\s+check|✅|☑|✔|access\s+granted|press\s+enter)`
	// What a ClickFix page shows the visitor: whole phrases, not single words.
	bait = `(not\s+a\s+robot|i\s*('|a)m\s+(a\s+)?human|re-?captcha|captcha|human\s+verif\w*|verif(y|ication|ied)\b[^\n]{0,40}(\bid\b|code|human|step|hash|#|\d{3,})|verification\s+(complete\w*|success\w*|passed|required)|verify\s+(you|that\s+you|to\s+continue)|cloudflare\s+(verif\w*|check|protect\w*|unique|id\b)|ray\s*id|antibot|ddos\s+protection|security\s+check|access\s+granted|press\s+enter|✅|☑|✔)`
	// ...and where it shows it: text meant for the person, not for the computer.
	// After a comment mark or an echo, after a long run of spaces that pushes the
	// real command out of sight, or as plain words at the very end.
	baitShown = `(^|[\s;&|)"'])(#|//|rem\s|::|echo\s)[^\n]{0,160}` + bait + `|\s{6,}[^\n/]{0,80}` + bait + `|[\s'"]` + bait + `[^\n/]{0,60}\s*$`
	// A browser told to obey another program, or to load an add-on from a folder.
	browserSwitch = `--(remote-debugging-(port|pipe)|load-extension|start-debugger-server)(=|\s|"|'|$)`
	browserName   = `(^|[\\/"'\s])(chrome|msedge|brave|vivaldi|opera|chromium|firefox|google[ -]chrome(-\w+)?|chromium-browser|brave[ -]browser(-\w+)?|microsoft[ -]edge(-\w+)?|vivaldi-\w+)(\.exe)?["']?(\s|$)`
	// Testing and developer tools start a browser this way all day, each with a
	// throwaway profile they name themselves; --type= is the browser's own helpers.
	browserTool = `--type=|puppeteer|playwright|scoped_dir|chromedriver|--test-type|selenium|cypress|lighthouse|karma-|js-debug|\.vscode|vscode-|workspacestorage|webdriver|wdio|testcafe|\bbuild[\\/](chrome|chromium)|chrome-for-testing|\.cache[\\/]ms-playwright`
	// Addresses from the lolC2 list (https://lolc2.github.io) that are precise
	// enough to recognise inside a command.
	// dropLinks: nearly always bad news when a command uses them.
	dropLinks = `cdn\.discordapp\.com/attachments/|discord(app)?\.com/api/v\d+/(channels|guilds)/|[\w-]+\.trycloudflare\.com|[\w-]+\.cfargotunnel\.com|\.translate\.goog|pastebin\.com/api/|t\.me/s/|\.(infura\.io|alchemy\.com)/v[23]/|rpc\.ankr\.com/|-rpc\.publicnode\.com|bsc-dataseed\d*\.binance\.org|\.quiknode\.pro|llamarpc\.com|1rpc\.io/|\.drpc\.org|blastapi\.io|getblock\.io|nodereal\.io|gateway\.tenderly\.co|moralis-nodes\.com|mainnet-beta\.solana\.com|helius-rpc\.com|api\.trongrid\.io|toncenter\.com/api|tonapi\.io/v\d|blockchain\.info/(rawaddr|address|q/)|mempool\.space/api/|blockstream\.info/api/|api\.blockchair\.com|api\.blockcypher\.com/v1/`
	// dropAPIs: services with honest scripted uses as well.
	dropAPIs = `slack\.com/api/(chat\.|files\.|conversations\.)|api\.notion\.com/v1/|api\.trello\.com/1/|app\.asana\.com/api/|(api|content)\.dropboxapi\.com/2/files/|api\.(x|twitter)\.com/[12]|oauth\.reddit\.com/api/|\.firebaseio\.com/[^\s"']{0,200}\.json|sheets\.googleapis\.com/v4/spreadsheets/|slides\.googleapis\.com/v1/presentations/|gmail\.googleapis\.com/gmail/v1/users/me/(messages|drafts)|www\.googleapis\.com/upload/drive/|graph\.microsoft\.com/(v1\.0|beta)/me/(drive|messages|mailfolders)|api\.onedrive\.com/v1\.0/shares/|api\.zoom\.us/v2/chat/|zulipchat\.com/api/v1/|matrix\.org/_matrix/client/|lichess\.org/api/(bot|challenge|stream)|virustotal\.com/api/v[23]/[^\s"']{0,200}comments|webexapis\.com/v1/messages|\.atlassian\.net/rest/api/2/(issue|attachment)|api\.spotify\.com/v1/|api(-v2)?\.soundcloud\.com/|strava\.com/api/v3/activities`
	// Programs that run code written in a scripting language. A stealer written
	// in Python or JavaScript shows up as one of these (or, once packed into a
	// single file, as a program in a downloads or temporary folder).
	langWin    = `(^|[\\/])(python[\d.]*w?|pyw?|node|nodejs|bun|deno|rubyw?|perl|wperl|php|php-cgi|lua[\d.]*|luajit|javaw?|rscript|tclsh[\d.]*|wish[\d.]*|autoit3(_x64)?|autohotkey\w*)\.exe(\s|$)`
	oddDirWin  = `(` + winOddExe + `)(\s|$)`
	langNix    = `(^|/)(python[\d.]*|node|nodejs|bun|deno|ruby[\d.]*|perl[\d.]*|php[\d.]*|lua[\d.]*|luajit|java|rscript|tclsh[\d.]*)(\s|$)`
	langRunner = `(python[\d.]*w?|pyw?|node|nodejs|bun|deno|rubyw?|perl|php|lua[\d.]*|luajit|rscript|tclsh[\d.]*)(\.exe)?["']?`
	// what build tools legitimately ask Windows
	langDevOK  = `visualstudio|visual studio|windows kits|vswhere|node-gyp|msbuild|\\microsoft\\(netframework|windows nt\\currentversion\\fonts)|chocolatey|\bwhere(\.exe)?\s`
	advLang    = "If you just ran a script or a program you trust, you're fine. If this follows a download, a 'coding test' or a file someone sent you: say Yes so I stop it, run a full scan, then change your important passwords from another device."
	advBrowser = "If you are not a developer testing a website, say Yes so I stop it, then change your important passwords from another device and log out of your accounts everywhere."
)

// TextRules look at command lines, PowerShell script blocks, the Run box and
// the clipboard.
var TextRules = []Rule{
	// ---------------------------------------------------------------- ClickFix
	tx("CF-LURE", 95, "T1204.004",
		"This is the fake \"I'm not a robot\" trick!",
		"This command pretends to be a CAPTCHA or a verification step, but it really downloads and runs a program on your PC. The trick is called ClickFix and it is used to steal passwords and crypto wallets.",
		advPw, lolTool).and(baitShown, lolArgs).only(KindRunMRU, KindClipboard, KindProc, KindScript),

	tx("LURE-WORD", 55, "T1204.004",
		"A command that fetches or hides things talks about a check or a verification",
		"A Windows tool was run with options that download or hide things, and the command mentions a verification, a CAPTCHA or a security check. That mix is common in scam commands, but ordinary scripts can look like this too.",
		advScam, lolTool).and(lure, lolArgs).only(KindRunMRU, KindProc),

	tx("CF-RUN", 72, "T1204.004",
		"A risky command was run from the Run box",
		"Someone pasted a command into the Run box (Win+R) or the File Explorer address bar that fetches or hides things. Real websites never ask you to do that: scam pages do (the trick is called ClickFix).",
		advPw, lolTool).and(lolArgs).only(KindRunMRU),

	tx("RUN-ODDTOOL", 45, "T1204.004",
		"An unusual Windows tool was started from the Run box",
		"The Run box (Win+R) was used to start a Windows tool that people almost never launch by hand. Scam pages ask visitors to do exactly that. If you typed it yourself to try something, no worries.",
		advScam, `^\s*["']?(mshta|regsvr32|certutil|bitsadmin|wscript|cscript|finger|conhost|msiexec|forfiles)(\.exe)?["']?\s+\S`).only(KindRunMRU),

	tx("CLIP-CMD", 64, "T1204.004",
		"Careful with what you just copied",
		"The text now in your clipboard is a command that can download or hide things on your PC.",
		"Don't paste it into the Run box (Win+R), PowerShell or a terminal unless you know exactly what it does. "+advScam,
		lolTool).and(lolArgs).only(KindClipboard),

	// -------------------------------------------------------------- PowerShell
	tx("PS-CRADLE", 80, "T1059.001",
		"A command downloaded code from the internet and ran it right away",
		"A PowerShell command fetched instructions from a website and executed them without saving anything you could look at. Some installers do this, but it is also the most common way malware gets in.",
		advDev,
		`(\biex\b|invoke-expression)[^\n]{0,200}(downloadstring|downloaddata|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|net\.webclient|\bcurl\b|\bwget\b|httpclient)|(downloadstring|downloaddata|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|\bcurl\b|\bwget\b)[^\n|]{0,300}\|\s*(iex\b|invoke-expression|&\s*\(|powershell|pwsh)`),

	tx("PS-ENC", 55, "T1027.010",
		"A scrambled PowerShell command just ran",
		"PowerShell was started with a command written in an encoded form that humans can't read. Some legitimate tools do it, but it is also a classic way to hide what a command really does.",
		advDev,
		`(powershell|pwsh)(\.exe)?["']?\s[^\n]{0,200}?-e(nc|ncodedcommand|c)?\s+["']?[a-z0-9+/]{40,}`).only(KindProc, KindRunMRU, KindClipboard),

	tx("PS-HIDDEN-WEB", 70, "T1564.003",
		"A hidden PowerShell window is talking to the internet",
		"PowerShell was started with its window hidden and a web address in the command. Hiding the window is how attackers make sure you don't notice.",
		advScan,
		`(powershell|pwsh)[^\n]{0,300}-w(in(dowstyle)?)?\s+(h(id(den)?)?|1)\b`).and(`https?://`).only(KindProc, KindRunMRU, KindClipboard),

	tx("PS-AMSI", 90, "T1562.001",
		"Something tried to blind your antivirus",
		"A script tried to switch off the part of Windows that lets your antivirus read scripts before they run. Normal programs never do that.",
		advPw,
		`amsiutils|amsiinitfailed|amsiscanbuffer|amsicontext|amsi\.dll.{0,80}(virtualprotect|getprocaddress)`),

	tx("AV-OFF", 88, "T1562.001",
		"Something tried to turn off Windows Defender",
		"A command tried to disable or stop your antivirus protection. Malware does this first so the rest of the attack goes unnoticed.",
		"Open Windows Security and check that 'Real-time protection' is ON. "+advScan,
		`set-mppreference[^\n]{0,200}-disable\w+\s+(\$true|1)|sc(\.exe)?\s+(stop|delete)\s+windefend|sc(\.exe)?\s+config\s+windefend[^\n]{0,40}disabled|net1?(\.exe)?\s+stop\s+["']?(windefend|wscsvc|mpssvc|securityhealthservice)|taskkill[^\n]{0,80}(msmpeng|mssense|securityhealth)|dism[^\n]{0,120}windows-defender[^\n]{0,60}(disable|remove)|disableantispyware[^\n]{0,60}(/d\s+1|-value\s+1)|disablerealtimemonitoring[^\n]{0,60}(/d\s+1|-value\s+1)`),

	tx("AV-EXCL", 75, "T1562.001",
		"A blind spot was added to Windows Defender",
		"A command told your antivirus to stop looking at a folder, a file type or a program. Malware does that to hide there.",
		"Open Windows Security > Virus & threat protection > Manage settings > Exclusions and remove anything you don't recognise.",
		`add-mppreference[^\n]{0,200}-(exclusion|attacksurfacereductiononlyexclusions)`),

	tx("PS-INJECT", 78, "T1055",
		"A script is trying to inject code into memory",
		"A script uses low-level Windows functions to write code straight into memory, often inside another program. This is how malware hides from antivirus.",
		advPw,
		`virtualalloc(ex)?\b|writeprocessmemory|createremotethread|ntcreatethreadex|queueuserapc|getdelegateforfunctionpointer`).and(`dllimport|add-type|getmethod|marshal|\[byte\[\]\]|0x[0-9a-f]{2}\s*,\s*0x`),

	tx("PS-REFLECT", 65, "T1620",
		"A program was loaded straight from memory",
		"A script loaded a hidden program directly in memory instead of from a normal file, so there is nothing on disk for the antivirus to check.",
		advScan,
		`reflection\.assembly\]::load\s*\(`).and(`frombase64string|downloaddata|webclient|\[byte\[\]\]`),

	tx("HACKTOOL", 95, "T1588.002",
		"A known hacking tool was used on this PC",
		"The command contains the name of a tool that attackers use to steal passwords or take control of computers.",
		advPw,
		`invoke-mimikatz|sekurlsa::|lsadump::|kerberos::(list|ptt|golden)|privilege::debug|invoke-kerberoast|\brubeus(\.exe)?\s|sharphound|invoke-bloodhound|invoke-shellcode|invoke-reflectivepeinjection|invoke-powershelltcp|invoke-dllinjection|invoke-tokenmanipulation|get-gpppassword|invoke-credentialinjection|out-minidump|invoke-ninjacopy|invoke-psexec|invoke-smbexec|invoke-wmiexec|invoke-thehash|\blazagne|mimikatz|meterpreter|cobaltstrike|invoke-obfuscation|\bpowercat\b|nanodump|safetykatz|\bseatbelt(\.exe)?\s|winpeas|juicypotato|printspoofer|godpotato|sweetpotato|secretsdump`),

	tx("KEYLOG", 82, "T1056.001",
		"Something may be recording your keyboard",
		"A script uses the Windows functions that read every key you press. That is how keyloggers steal passwords.",
		advPw,
		`getasynckeystate|setwindowshookex|get-keystrokes|getkeyboardstate|wh_keyboard_ll`),

	tx("SCREENSHOT", 55, "T1113",
		"A script took a picture of your screen",
		"A script captured what is on your screen. Screenshot tools do that, and so does spyware.",
		advDev, `copyfromscreen|get-timedscreenshot`),

	tx("MIC-CAM", 60, "T1123",
		"A script is trying to use your microphone or camera",
		"A script used the Windows functions that record audio or video.",
		advScan, `mcisendstring.{0,60}record|get-microphoneaudio|avicap32|capcreatecapturewindow`),

	tx("BROWSER-CREDS", 82, "T1555.003",
		"Something is reading the passwords saved in your browser",
		"A command opened the files where Chrome, Edge or Firefox keep your saved passwords and cookies. 'Stealer' malware does exactly this.",
		advPw,
		`(google\\chrome|microsoft\\edge|bravesoftware|opera software|vivaldi)[^\n]{0,120}(login data|\\cookies|web data|local state)|firefox\\profiles[^\n]{0,120}(logins\.json|key4\.db|cookies\.sqlite)|cryptunprotectdata|security\.cryptography\.protecteddata\]::unprotect`),

	tx("BROWSER-DEBUG", 62, "T1185",
		"Your browser was started with a remote control switched on",
		"A program started your browser with a special option that lets another program drive it, or with an add-on loaded from a folder instead of the store. Password stealers use this to copy the logins your browser keeps open. Web developers and testing tools use it too.",
		advBrowser, browserSwitch).and(browserName).unless(browserTool).only(KindProc, KindScript, KindRunMRU).dyn(byStarter(62, 76, reOddStarterWin)),

	tx("BROWSER-HIDDEN", 78, "T1185",
		"Your browser was started invisibly, under remote control",
		"A program started your browser without any window, with the option that lets another program drive it. You cannot see it, but it can use the accounts you are logged in to.",
		advBrowser, `--headless\b|--window-position=-\d{4,}`).and(browserName, browserSwitch).unless(browserTool).only(KindProc, KindScript, KindRunMRU).dyn(byStarter(78, 86, reOddStarterWin)),

	// ------------------------------------------- scripts doing unusual things
	Rule{ID: "LANG-RECON", Score: 68, Mitre: "T1082", Kinds: []string{KindProc}, Threshold: 3, Window: 2 * time.Minute,
		Title:   "A script is taking stock of your PC",
		Explain: "A program written in a scripting language (Python, Node.js, Ruby, Java...) or started from a downloads or temporary folder ran several Windows commands in a row that list who you are, what your PC is made of and what is running. Password stealers do this first, to decide what to take and to check that nobody is studying them.",
		Advice:  advLang, Evidence: "{cmdline}   started through: {ancestors}",
		Text:   re(`\b(whoami|systeminfo|nltest|cmdkey|vaultcmd|quser|qwinsta|getmac|tasklist)(\.exe)?\b|\bnet1?(\.exe)?\s+(user|localgroup|group|accounts|view|share|session)\b|\bwmic(\.exe)?\s[^\n]{0,80}(csproduct|bios|baseboard|computersystem|videocontroller|diskdrive|\bos\s+get|securitycenter2|process\s+get)|\breg(\.exe)?\s+query\s[^\n]{0,160}(machineguid|\\uninstall|productid|\\cryptography)|\bnetsh(\.exe)?\s+wlan\s+show|get-clipboard|get-(wmiobject|ciminstance)\s[^\n]{0,60}win32_(videocontroller|computersystem|bios|baseboard|product\b)|\bipconfig(\.exe)?\s+/all|\barp(\.exe)?\s+-a|\bnetstat(\.exe)?\s+-`),
		Field:  map[string]*regexp.Regexp{"ancestors": re(langWin + `|` + oddDirWin)},
		Unless: re(langDevOK)},

	Rule{ID: "LANG-KILL", Score: 60, Mitre: "T1489", Kinds: []string{KindProc},
		Title:   "A script force-closed your browser or a chat or wallet app",
		Explain: "A program written in a scripting language, or started from a downloads or temporary folder, forced your browser, a chat app or a crypto wallet to close. Stealers do that to unlock the files where those apps keep your logins, so that they can copy them.",
		Advice:  advLang, Evidence: "{cmdline}   started through: {ancestors}",
		Text:  re(`\b(taskkill(\.exe)?\s[^\n]{0,80}|stop-process\s[^\n]{0,60})(chrome|msedge|firefox|brave|opera|vivaldi|telegram|discord|exodus|atomic|electrum|metamask|steam|whatsapp|signal)`),
		Field: map[string]*regexp.Regexp{"ancestors": re(langWin + `|` + oddDirWin)}},

	Rule{ID: "LANG-TOOLS", Score: 58, Mitre: "T1059", Kinds: []string{KindProc},
		Title:   "A script started a Windows tool that scripts rarely need",
		Explain: "A program written in a scripting language (Python, Node.js, Ruby, Java...) started a Windows tool used to change how the PC starts, hide files, erase traces or run code in disguise. Ordinary scripts almost never do that.",
		Advice:  advLang, Evidence: "{cmdline}   started through: {ancestors}",
		Text:   re(`^\s*["']?([a-z]:\\[^"'\n]{0,120}\\)?(mshta|rundll32|regsvr32|bitsadmin|certutil|vssadmin|wevtutil|bcdedit|cmstp|installutil|wscript|cscript)(\.exe)?["']?\s+\S|\bschtasks(\.exe)?\s[^\n]{0,40}/create|\breg(\.exe)?\s+(add|save|import)\s|\battrib(\.exe)?\s[^\n]{0,20}\+[hs]\b|\bsc(\.exe)?\s+(create|config)\s|powershell[^\n]{0,80}\s-(e|enc|encodedcommand|w\s+h\w*|windowstyle\s+h\w*)\s`),
		Field:  map[string]*regexp.Regexp{"ancestors": re(langWin)},
		Unless: re(langDevOK)},

	Rule{ID: "LANG-TEMPFILE", Score: 60, Mitre: "T1059", Kinds: []string{KindProc},
		Title:   "A script was run from a disguised file in the temporary folder",
		Explain: "A scripting language (Python, Node.js, Ruby...) was told to run a file from the temporary folder whose name does not look like a script (.tmp, .dat, .log...). Programs that hide what they are doing drop their real code there under such a name.",
		Advice:  advLang,
		Text:    re(`(^|[\\/"'\s])` + langRunner + `\s+(-[\w-]+\s+){0,4}["']?[^"'\s]{0,200}\\(temp|tmp)\\[^"'\s]{0,200}\.(tmp|dat|log|bin|txt|db|cache|bak|ini|cfg)\b`)},

	tx("WIFI-PW", 62, "T1552.001",
		"Your saved Wi-Fi passwords were displayed",
		"A command asked Windows to show your saved Wi-Fi passwords in clear text.",
		advDev, `netsh(\.exe)?\s+wlan\s+(show|export)\s+profiles?[^\n]{0,120}key\s*=\s*clear`),

	tx("CRED-VAULT", 68, "T1555.004",
		"Something looked into the Windows password vault",
		"A command listed the passwords that Windows keeps for you (network shares, apps, websites).",
		advScan, `vaultcmd(\.exe)?\s+/list|passwordvault|cmdkey(\.exe)?\s+/list|get-storedcredential|credenumerate`),

	tx("PW-SEARCH", 45, "T1552.001",
		"Something searched your files for passwords",
		"A command went through files looking for the word 'password'. Attackers do that to find passwords you saved in documents.",
		advDev,
		`findstr[^\n]{0,60}/[si][^\n]{0,60}(password|passwd|pwd=|cpassword)|select-string[^\n]{0,80}-pattern[^\n]{0,30}passw|dir\s[^\n]{0,60}/s[^\n]{0,60}\*pass\*`),

	tx("REVSHELL", 88, "T1059.001",
		"This looks like a remote-control backdoor",
		"A command opened a direct connection to another computer and lets it type commands on your PC.",
		advPw,
		`net\.sockets\.tcpclient.{0,900}(getstream|streamreader|\biex\b|invoke-expression)|\bnc(at)?(\.exe)?\s[^\n]{0,80}-e\s+(cmd|powershell)`),

	tx("PS-OBFUSC", 55, "T1027",
		"A deliberately unreadable script just ran",
		"The script is written in a scrambled way so that people and antivirus can't easily understand it. Honest scripts are rarely written like that.",
		advScan,
		`(\[char\]\s*\(?\s*(0x)?[0-9a-f]{2,3}\s*\)?\s*\+\s*){4,}|(\$env:comspec|\$pshome|\$shellid)\s*\[\s*\d+\s*(,\s*\d+\s*){1,3}\]\s*-join|\{1\}\{0\}["']\s*-f\s*["']`),

	tx("EXFIL-SITE", 70, "T1567",
		"A command talks to a site often used to sneak data out",
		"The command uses a chat webhook or a paste site. Attackers love those to send your data out or to download their tools.",
		advScan,
		`discord(app)?\.com/api/webhooks/|api\.telegram\.org/bot\d|hooks\.slack\.com/services/|webhook\.site/|pastebin\.com/raw/|transfer\.sh/|anonfiles\.com|file\.io/|gofile\.io|0x0\.st|paste\.ee/r/|`+dropLinks),

	tx("EXFIL-API", 52, "T1102",
		"A command talks to an online service the way remote-control malware does",
		"The command uses the programming door of a well-known online service (notes, chat, file sharing, a spreadsheet...). Malware uses those doors to receive its orders and send out what it took, because the traffic looks ordinary. People who write scripts and bots use them too.",
		advDev, dropAPIs).only(KindProc, KindScript, KindRunMRU),

	tx("DL-FAKE-BROWSER", 40, "T1036",
		"A download tool pretended to be a web browser",
		"A command fetched something from the internet while telling the site \"I am Chrome\" (or another browser). Some malicious sites only hand over their real file to what looks like a browser, so attackers add this disguise. Honest scripts do it too, to get past sites that refuse download tools.",
		advDev, fakeAgent).and(fetchTool).only(KindProc, KindScript, KindRunMRU).dyn(fakeAgentScore),

	tx("WMI-PERSIST", 78, "T1546.003",
		"A hidden trigger was planted in Windows (WMI)",
		"A command created a hidden Windows trigger that can re-launch a program later. It is a sneaky way for malware to come back after a restart.",
		advScan,
		`__eventfilter|commandlineeventconsumer|activescripteventconsumer|__filtertoconsumerbinding|register-wmievent[^\n]{0,200}-action`),

	// ------------------------------------------------------------- Ransomware
	tx("RANSOM-BACKUP", 96, "T1490",
		"Your backups are being deleted!",
		"A command is deleting Windows' restore points and backups. Ransomware does this right before locking your files so you can't get them back.",
		"Turn the PC off NOW (hold the power button) if you did not do this yourself, and ask someone you trust for help before turning it back on.",
		`vssadmin(\.exe)?["']?\s+(delete\s+shadows|resize\s+shadowstorage)|wmic(\.exe)?\s+shadowcopy\s+delete|win32_shadowcopy[^\n]{0,120}(delete|remove)|wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup|backup)|bcdedit[^\n]{0,60}recoveryenabled\s+no|bcdedit[^\n]{0,60}bootstatuspolicy\s+ignoreallfailures`),

	tx("LOG-CLEAR", 85, "T1070.001",
		"Someone is erasing Windows' activity logs",
		"A command wiped the journals where Windows records what happens. Burglars wipe their fingerprints; attackers wipe logs.",
		advScan,
		`wevtutil(\.exe)?["']?\s+(cl|clear-log)\b|clear-eventlog|remove-eventlog|globalsession\.clearlog|fsutil(\.exe)?\s+usn\s+deletejournal`),

	// ------------------------------------------------------- Credential theft
	tx("CRED-SAM", 95, "T1003.002",
		"Someone is copying the Windows password database!",
		"A command copied the protected files where Windows stores account passwords (SAM). There is almost no innocent reason to do that.",
		advPw,
		`reg(\.exe)?["']?\s+(save|export)\s+["']?hk(lm|ey_local_machine)\\(sam|security|system)\b|(copy|xcopy|robocopy|copy-item|\bcp|type|esentutl|certutil)[^\n]{0,160}\\system32\\config\\(sam|security|system)\b|harddiskvolumeshadowcopy\d*\\windows\\(system32\\config|ntds)|ntdsutil[^\n]{0,60}\bifm\b`),

	tx("CRED-LSASS", 95, "T1003.001",
		"Someone is stealing passwords from Windows' memory!",
		"A command tried to copy the memory of the Windows program that holds your logged-in passwords (LSASS). This is a classic password-theft technique.",
		advPw,
		`comsvcs(\.dll)?[\s,#]+[^\n]{0,20}(minidump|#\+?24)|procdump(64)?(\.exe)?[^\n]{0,80}\blsass|lsass[^\n]{0,60}\.dmp|minidumpwritedump|rdrleakdiag[^\n]{0,60}/fullmemdmp|(get-process|tasklist)[^\n]{0,60}lsass[^\n]{0,200}(dump|comsvcs)`),

	// ------------------------------------------- Built-in tools being misused
	tx("LOL-MSHTA", 85, "T1218.005",
		"A Windows tool ran code from the internet (mshta)",
		"mshta is an old Windows tool. Here it was told to run a script from a web address, which is a favourite trick to slip past antivirus.",
		advPw, `mshta(\.exe)?["']?\s+["']?(https?://|javascript:|vbscript:|about:|\\\\)`),

	tx("LOL-REGSVR32", 85, "T1218.010",
		"A Windows tool ran code from the internet (regsvr32)",
		"regsvr32 normally registers Windows components. Here it was told to fetch and run a script from the internet.",
		advPw, `regsvr32(\.exe)?[^\n]{0,120}(/i:\s*["']?(https?|ftp)://|scrobj\.dll)`),

	tx("LOL-RUNDLL32", 72, "T1218.011",
		"A Windows tool was used in an unusual way (rundll32)",
		"rundll32 was asked to run code from a strange place or in a strange way. Attackers use it because it is a trusted Windows program.",
		advScan,
		`rundll32(\.exe)?[^\n]{0,200}(javascript:|vbscript:|mshtml,\s*runhtmlapplication|\\appdata\\|\\temp\\|\\users\\public\\|\\downloads\\|`+winOddCmd+`|shell32(\.dll)?,\s*shellexec_rundll|pcwutl(\.dll)?,\s*launchapplication|advpack(\.dll)?,\s*(launchinfsection|registerocx)|zipfldr(\.dll)?,\s*routethecall)`),

	tx("LOL-CERTUTIL", 78, "T1105",
		"A Windows tool was used to download or unpack a hidden file (certutil)",
		"certutil is meant for certificates, but attackers use it to download files or decode hidden ones.",
		advScan,
		`certutil(\.exe)?[^\n]{0,120}[-/](urlcache|verifyctl)[^\n]{0,120}(https?|ftp)://|certutil(\.exe)?[^\n]{0,80}[-/](decode|decodehex|encode)\b`),

	tx("LOL-BITS", 65, "T1197",
		"A background download was started by hand (BITS)",
		"The Windows background downloader (the one used for updates) was told to fetch a file. Attackers use it because it looks like normal update traffic.",
		advScan, `bitsadmin(\.exe)?[^\n]{0,120}/(transfer|addfile|setnotifycmdline)`),

	tx("LOL-MSIEXEC", 78, "T1218.007",
		"A program was installed straight from the internet",
		"The Windows installer was told to install something directly from a web address, quietly.",
		advScan, `msiexec(\.exe)?[^\n]{0,80}[-/](i|package|y|z)\s*["']?(https?://|\\\\)`),

	tx("LOL-WMIC", 62, "T1047",
		"A program was launched in a roundabout way (WMI)",
		"Something started a program through WMI, a Windows management feature. It works, but it is unusual and often used to hide who started what.",
		advDev,
		`wmic(\.exe)?[^\n]{0,160}(process\s+call\s+create|/format:\s*["']?(https?://|\S+\.xsl)|/node:)|invoke-wmimethod[^\n]{0,120}win32_process[^\n]{0,60}create|invoke-cimmethod[^\n]{0,120}win32_process`),

	tx("SCRIPT-TEMP", 62, "T1059.005",
		"A script file was run from a suspicious folder",
		"A .js or .vbs script was run from Downloads or a temporary folder. Scripts like that usually come from email attachments or shady downloads.",
		advPw,
		`(wscript|cscript)(\.exe)?[^\n]{0,200}(\\appdata\\|\\temp\\|\\downloads\\|\\users\\public\\|\\programdata\\|`+winOddCmd+`)[^\n]{0,200}\.(js|jse|vbs|vbe|wsf|wsh)\b|(wscript|cscript)(\.exe)?[^\n]{0,60}//e:(jscript|vbscript)`),

	tx("CURL-PIPE", 75, "T1105",
		"Something was downloaded and run in one go",
		"A command downloaded something and fed it straight to another program to run it.",
		advDev,
		`(curl|wget)(\.exe)?\s[^\n|]{0,300}\|\s*(cmd|powershell|pwsh|iex)\b|finger(\.exe)?\s+[^\n|]{1,120}\|\s*(cmd|powershell)|curl(\.exe)?\s[^\n]{0,200}-o\s+[^\n&]{0,120}&&?\s*(start|cmd|powershell|rundll32|regsvr32|msiexec|\S+\.(exe|bat|cmd|vbs|js)\b)`),

	tx("LOL-DEVTOOLS", 58, "T1218",
		"A developer tool was used to run something unusual",
		"A Windows/.NET developer tool was used to run code from a temporary folder or the internet. It is a known way to sneak past protections.",
		advDev,
		`(installutil|regasm|regsvcs|cmstp|odbcconf|ieexec|mavinject|microsoft\.workflow\.compiler|msxsl|presentationhost)(\.exe)?[^\n]{0,200}(\\appdata\\|\\temp\\|\\users\\public\\|\\downloads\\|`+winOddCmd+`|https?://|/injectrunning)`),

	tx("SSH-PROXY", 75, "T1218",
		"A hidden command was smuggled through a trusted tool",
		"A trusted tool (ssh or the console host) was used as a disguise to run another command without a visible window.",
		advPw,
		`ssh(\.exe)?[^\n]{0,120}-o\s*["']?(proxycommand|localcommand)\s*=|conhost(\.exe)?["']?\s+--headless\s+[^\n]{0,60}(powershell|cmd|mshta|curl)`),

	// ------------------------------------------------------------ Persistence
	tx("TASK-SUS", 72, "T1053.005",
		"A suspicious scheduled task was created",
		"A command created a task that Windows will run again later by itself, and what it runs looks suspicious. Malware uses this to come back after a restart.",
		"Open 'Task Scheduler' and look for a task you don't recognise. "+advScan,
		`schtasks(\.exe)?[^\n]{0,60}/create[^\n]{0,400}(powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|cmd(\.exe)?\s+/c|\\appdata\\|\\temp\\|\\users\\public\\|\\programdata\\|https?://)|register-scheduledtask[^\n]{0,400}(-enc|hidden|\\appdata\\|\\temp\\|https?://)`),

	tx("RUNKEY-CMD", 50, "T1547.001",
		"A command added a program to Windows start-up",
		"A command registered a program to start every time Windows starts.",
		"If you just installed something, that's normal. If not, check Task Manager > Startup apps.",
		`reg(\.exe)?["']?\s+add[^\n]{0,120}\\currentversion\\(run|runonce|policies\\explorer\\run)\b|(set|new)-itemproperty[^\n]{0,200}\\currentversion\\run(once)?\b|winlogon["']?[^\n]{0,80}(/v|-name)\s+["']?(shell|userinit)`),

	tx("STARTUP-DROP", 55, "T1547.001",
		"A script put something in your Startup folder",
		"A command placed a file in the folder that Windows runs at every login.",
		"Press Win+R, type shell:startup and delete what you don't recognise.",
		`createshortcut\([^\n]{0,200}(\\startup\\|shell:startup)|(copy|copy-item|move|move-item|out-file|set-content)[^\n]{0,300}\\start menu\\programs\\startup\\`),

	tx("NEW-ADMIN", 72, "T1136.001",
		"A new user account or administrator was created by command",
		"A command created a Windows account or gave one administrator powers. Attackers create hidden accounts so they can come back.",
		"Open Settings > Accounts > Other users and remove accounts you don't know.",
		`net1?(\.exe)?["']?\s+user\s+[^\n]{1,80}\s/add\b|net1?(\.exe)?["']?\s+localgroup\s+["']?(administrators|administrateurs|administradores|administratoren|remote desktop users)["']?\s+[^\n]{1,80}/add|new-localuser\b|add-localgroupmember[^\n]{0,80}(administrators|administrateurs)`),

	// -------------------------------------------------------- Defense evasion
	tx("FW-OFF", 80, "T1562.004",
		"The Windows firewall was switched off",
		"A command disabled the firewall, the wall that blocks unwanted connections from the network.",
		"Open Windows Security > Firewall & network protection and turn it back on.",
		`netsh(\.exe)?\s+(advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+(mode\s*=\s*)?disable)|set-netfirewallprofile[^\n]{0,120}-enabled\s+(false|0|\$false)`),

	tx("PORTPROXY", 62, "T1090",
		"Your PC was set up to relay network traffic",
		"A command told Windows to forward network connections somewhere else. Attackers use that to pass through your computer.",
		advScan, `netsh(\.exe)?\s+interface\s+portproxy\s+add`),

	tx("BOOT-TAMPER", 80, "T1562.009",
		"Windows' start-up safety settings were changed",
		"A command changed how Windows boots (safe mode, driver checks). Malware does this to start before your antivirus or to load unsafe drivers.",
		advScan, `bcdedit[^\n]{0,60}/set[^\n]{0,60}(safeboot|testsigning\s+on|nointegritychecks\s+on|disableelamdrivers\s+yes)`),

	tx("STICKY-SWAP", 92, "T1546.008",
		"A backdoor was planted on the login screen",
		"A command replaced one of the accessibility tools of the Windows login screen (like Sticky Keys) with a command prompt. That lets anyone get in without a password.",
		advPw,
		`(copy|move|xcopy|copy-item)[^\n]{0,120}(cmd|powershell)\.exe[^\n]{0,120}\\(sethc|utilman|osk|magnify|narrator|displayswitch|atbroker)\.exe|image file execution options\\(sethc|utilman|osk|magnify|narrator|displayswitch|atbroker)\.exe`),

	tx("REMOTE-ON", 65, "T1021",
		"Remote access to this PC was switched on by command",
		"A command enabled Remote Desktop or remote management, which lets someone control this PC from elsewhere.",
		"If you didn't want that: Settings > System > Remote Desktop > Off.",
		`fdenytsconnections[^\n]{0,60}(/d\s+0|-value\s+0)|enable-psremoting|winrm(\.cmd)?\s+(quickconfig|qc)\b`),

	tx("UAC-BYPASS", 85, "T1548.002",
		"Something is trying to get administrator rights without asking you",
		"A command prepared a known trick to skip the 'Do you want to allow this app to make changes?' prompt.",
		advPw,
		`\\(ms-settings|mscfile|exefile)\\shell\\open\\command|delegateexecute|enablelua[^\n]{0,60}(/d\s+0|-value\s+0)`),

	tx("PS-DOWNGRADE", 60, "T1562.010",
		"An old, unmonitored version of PowerShell was requested",
		"PowerShell was started in its old version 2, which has none of the modern safety logging. Attackers do that to avoid being seen.",
		advScan, `(powershell|pwsh)(\.exe)?["']?\s[^\n]{0,80}-v(ersion)?\s+2(\.0)?\b`).only(KindProc, KindRunMRU, KindClipboard),

	tx("ROOT-CERT", 70, "T1553.004",
		"A new 'trusted authority' certificate was installed by command",
		"A command added a root certificate. Whoever owns it can make fake websites look genuine and read your secure traffic.",
		"If you didn't install a company or antivirus certificate on purpose, remove it (run certmgr.msc > Trusted Root Certification Authorities).",
		`certutil(\.exe)?[^\n]{0,60}[-/]addstore[^\n]{0,40}\broot\b|import-certificate[^\n]{0,200}\\root\b`),

	tx("HIST-CLEAR", 55, "T1070.003",
		"The command history was erased",
		"A command deleted the list of commands typed in PowerShell. People cleaning up after themselves do that.",
		advDev,
		`remove-item[^\n]{0,80}(historysavepath|consolehost_history)|set-psreadlineoption[^\n]{0,60}-historysavestyle\s+savenothing`),

	tx("PIPE-GETSYSTEM", 90, "T1134.001",
		"Something is trying to become the all-powerful SYSTEM user",
		"This exact command is used by attack tools to grab the highest level of control over Windows.",
		advPw, `cmd(\.exe)?\s+/c\s+echo\s+\w+\s*>\s*\\\\\.\\pipe\\`),

	// ----------------------------------------------------------- Abuse / misc
	tx("MINER", 85, "T1496",
		"Your PC may be mining cryptocurrency for someone else",
		"A program with the typical settings of a crypto-miner was started. It uses your electricity and slows your PC to earn money for a stranger.",
		advScan,
		`stratum\+(tcp|ssl)://|\bxmrig|--donate-level|\bminerd\b|cryptonight|--coin[= ]monero|nicehash`),

	tx("TUNNEL", 60, "T1572",
		"A tunnel to the internet was opened from your PC",
		"A tool created a tunnel that can make this PC reachable from the internet. Developers use these tools, and so do attackers.",
		advDev,
		`\bngrok(\.exe)?["']?\s+(http|tcp|tls|start)|\bchisel(\.exe)?\s+(client|server)|\bplink(\.exe)?[^\n]{0,120}\s-R\s|\bfrpc(\.exe)?\s|cloudflared(\.exe)?["']?\s+tunnel|\bssh(\.exe)?\s[^\n]{0,120}-R\s+\d+:`),

	tx("EXFIL-TOOL", 65, "T1567.002",
		"A tool is copying lots of files to the cloud",
		"A bulk file-copy tool was started to send files to an online storage. Great for backups, and also what data thieves use.",
		advDev, `\brclone(\.exe)?["']?\s[^\n]{0,200}(copy|sync|move)\s|megacmd|mega-put`),

	// ------------------------------------------------ Process-specific checks
	tx("DOUBLE-EXT", 80, "T1036.007",
		"A program disguised as a document was started",
		"The file that just ran has two extensions, like 'invoice.pdf.exe'. It pretends to be a document but it is a program. That is a very common trick.",
		advPw,
		`\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp[34]|rtf)\.(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|hta)\b`).only(KindProc),

	tx("ZIP-RUN", 45, "T1204.002",
		"A program was run straight from inside a zip file",
		"You opened a program directly from an archive without extracting it. That is fine for things you trust, but it is how most infected email attachments get started.",
		"If the zip came from an email or a site you don't fully trust, run a scan with Windows Security.",
		`\\appdata\\local\\temp\\(rar\$[^\\]+|7z[^\\]+|temp\d+_[^\\]+|[^\\]+\.zip)\\[^\n]{0,200}\.(exe|scr|js|jse|vbs|vbe|wsf|hta|lnk|bat|cmd|msi)\b`).only(KindProc),

	Rule{ID: "MASQ-SYS", Score: 85, Mitre: "T1036.005", Kinds: []string{KindProc},
		Title:   "An impostor is using the name of a Windows system program",
		Explain: "A program with the same name as a core Windows component started from a folder where the real one never lives. Malware picks those names to blend in.",
		Advice:  advPw, Evidence: "{image}",
	}.field("image", `\\(svchost|lsass|csrss|smss|winlogon|services|spoolsv|taskhostw|dllhost|runtimebroker|wininit|lsm|explorer|conhost|dwm|sihost|fontdrvhost|`+
		`wuauclt|ctfmon|wermgr|searchindexer|userinit|audiodg|wudfhost|sppsvc|securityhealthservice|msdtc|taskmgr)\.exe$`).
		// the real ones live in these few places only; the rest of C:\Windows
		// (Temp, SystemTemp, Tasks, Fonts...) is as wrong as any other folder
		fieldUnless("image", `^([a-z]:|\\device\\harddiskvolume\d+)\\windows\\(system32|syswow64|sysnative|winsxs|servicing|systemapps|immersivecontrolpanel|softwaredistribution)\\|`+
			`^([a-z]:|\\device\\harddiskvolume\d+)\\windows\\explorer\.exe$|\\\$windows\.~bt\\|^[a-z]:\\program files( \(x86\))?\\windows defender\\`),

	Rule{ID: "OFFICE-CHILD", Score: 90, Mitre: "T1566.001", Kinds: []string{KindProc},
		Title:   "A document just launched a command",
		Explain: "Word, Excel, a PDF reader or your mail program started a command-line tool. Documents should never do that: it usually means the document was booby-trapped.",
		Advice:  "Close the document without clicking anything in it. " + advPw, Evidence: "{parent} started: {cmdline}",
	}.field("parent", `\\(winword|excel|powerpnt|outlook|onenote|msaccess|mspub|visio|acrord32|acrobat|foxitreader|foxitpdfreader|wordpad|eqnedt32)\.exe$`).
		field("image", `\\(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|schtasks|wmic|curl|installutil)\.exe$`).
		fieldUnless("cmdline", `printui|ndfapi|control_rundll|\.cpl\b`),

	Rule{ID: "RMM", Score: 50, Mitre: "T1219", Kinds: []string{KindProc},
		Title:    "A remote-control program just started",
		Explain:  "This program lets someone else see your screen and control your mouse and keyboard. Helpdesks use it, and so do phone scammers pretending to be 'Microsoft support' or your bank.",
		Advice:   "If someone who called or messaged you asked you to install or open this: hang up, it is a scam. If you use it on purpose, all good.",
		Evidence: "{image}", Cooldown: 24 * time.Hour,
	}.field("image", `\\(anydesk|teamviewer(_service|_desktop)?|tv_w32|tv_x64|screenconnect[^\\]*|connectwise[^\\]*|rustdesk|ultraviewer[^\\]*|supremo[^\\]*|ateraagent|splashtop[^\\]*|sragent|logmein[^\\]*|lmi_rescue[^\\]*|client32|rutserv|rfusclient|aa_v3|ammyy[^\\]*|zohoassist|za_connect|tvnserver|winvnc|uvnc_service|dwagent|dwagsvc|quickassist|getscreen[^\\]*|hoptodesk|meshagent|remotepc[^\\]*)\.exe$`),

	Rule{ID: "RENAMED-TOOL", Score: 82, Mitre: "T1036.003", Kinds: []string{KindProc},
		Title:   "A Windows tool is running under a fake name",
		Explain: "A built-in Windows tool was copied and renamed before being run. People do that to fool security software that watches for the real name.",
		Advice:  advPw, Evidence: "{image} is really {origname}",
	}.custom(renamedTool),
}

var renamable = map[string]string{
	"powershell.exe": "powershell.exe", "cmd.exe": "cmd.exe", "mshta.exe": "mshta.exe",
	"rundll32.exe": "rundll32.exe", "regsvr32.exe": "regsvr32.exe", "certutil.exe": "certutil.exe",
	"wscript.exe": "wscript.exe", "cscript.exe": "cscript.exe", "bitsadmin.exe": "bitsadmin.exe",
	"msiexec.exe": "msiexec.exe", "wmic.exe": "wmic.exe", "schtasks.exe": "schtasks.exe", "reg.exe": "reg.exe",
	"msbuild.exe": "msbuild.exe", "regasm.exe": "regasm.exe", "regsvcs.exe": "regsvcs.exe", "installutil.exe": "installutil.exe",
	"forfiles.exe": "forfiles.exe", "conhost.exe": "conhost.exe", "curl.exe": "curl.exe",
}

func renamedTool(e *Event) bool {
	orig := strings.ToLower(strings.TrimSpace(e.F("origname")))
	want, ok := renamable[orig]
	if !ok {
		return false
	}
	img := strings.ToLower(e.F("image"))
	if img == "" {
		return false
	}
	base := img[strings.LastIndexAny(img, `\/`)+1:]
	return base != want && filepath.Ext(base) != ""
}

// reconRe spots "looking around" commands. One is nothing; many in a row means
// someone (or something) is exploring the machine.
var reconRe = re(`(^|[\\\s"'])(whoami|systeminfo|ipconfig|net1?|nltest|tasklist|quser|qwinsta|arp|route|netstat|nslookup|hostname|wmic|cmdkey|driverquery|query)(\.exe)?["']?(\s|$)`)

var reconRule = Rule{ID: "RECON", Score: 50, Mitre: "T1082",
	Title:   "Something is exploring your computer",
	Explain: "Several commands that ask 'who am I, what is this PC, what's on the network?' ran one after another. That is what an intruder does first after getting in.",
	Advice:  advDev, Cooldown: 10 * time.Minute, Fix: "none"}

// amplifiers add a few points when a command also tries to stay unseen.
type amp struct {
	re   string
	what string
}

var amplifiers = []amp{
	{`-w(in(dowstyle)?)?\s+(h(id(den)?)?|1)\b`, "hidden window"},
	{`-nop(rofile)?\b`, "no profile"},
	{`-e(xecution)?p(olicy)?\s+(bypass|unrestricted)`, "safety policy bypassed"},
	{`-noni(nteractive)?\b`, "non-interactive"},
}

// A browser put under remote control is more worrying when the program that
// started it is a script runner or sits in a folder where downloads and
// temporary files land.
var (
	reOddStarterWin = re(`\\(wscript|cscript|mshta|rundll32|regsvr32)\.exe|\\(temp|tmp|downloads)\\|\\users\\public\\|` + winOddExe)
	reOddStarterNix = re(`^["']?(` + nixWritableDirs + `|` + macUserTmp + `|` + nixMounted + `|` + nixPersonal + `|/(home|users)/[^/]+/\.[^/]+/|/?memfd:)|\b(curl|wget)\b`)
)

// A download tool told to introduce itself as a browser.
const (
	fakeAgent = `(\s-A\s*|--user-agent[=\s]\s*|\s-U\s+|(\s-H|--header)[=\s]\s*["']?user-agent:\s*|-useragent\s+|user-agent["']\s*,\s*)["']?mozilla/\d|psuseragent\]::(chrome|firefox|internetexplorer|safari|opera)`
	fetchTool = `\b(curl|wget|aria2c|invoke-webrequest|iwr|invoke-restmethod|irm|webclient|httpclient|start-bitstransfer|bitsadmin)\b`
)

// What was fetched is also run at once: the disguise matters more.
var reFetchedRun = re(`\|\s*(sudo\s+)?(ba|z|da|k)?sh\b|\|\s*(iex|invoke-expression|python\d?|perl|node|osascript)\b|\biex\b|invoke-expression|\bstart-process\b|(&&|;)\s*(chmod\s|\./|start\s|bash\s|sh\s)`)

func fakeAgentScore(e *Event) int {
	if e != nil && reFetchedRun.MatchString(e.Text) {
		return 58
	}
	return 40
}

func byStarter(normal, odd int, starter *regexp.Regexp) func(*Event) int {
	return func(e *Event) int {
		if e != nil && starter.MatchString(e.F("parent")) {
			return odd
		}
		return normal
	}
}
