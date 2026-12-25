package rules

import (
	"path/filepath"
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
)

// TextRules look at command lines, PowerShell script blocks, the Run box and
// the clipboard.
var TextRules = []Rule{
	// ---------------------------------------------------------------- ClickFix
	tx("CF-LURE", 95, "T1204.004",
		"This is the fake \"I'm not a robot\" trick!",
		"This command pretends to be a CAPTCHA or a verification step, but it really downloads and runs a program on your PC. The trick is called ClickFix and it is used to steal passwords and crypto wallets.",
		advPw, lolTool).and(lure, lolArgs).only(KindRunMRU, KindClipboard, KindProc),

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
		`discord(app)?\.com/api/webhooks/|api\.telegram\.org/bot\d|hooks\.slack\.com/services/|webhook\.site/|pastebin\.com/raw/|transfer\.sh/|anonfiles\.com|file\.io/|gofile\.io|0x0\.st|paste\.ee/r/`),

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
		`rundll32(\.exe)?[^\n]{0,200}(javascript:|vbscript:|mshtml,\s*runhtmlapplication|\\appdata\\|\\temp\\|\\users\\public\\|\\downloads\\|shell32(\.dll)?,\s*shellexec_rundll|pcwutl(\.dll)?,\s*launchapplication|advpack(\.dll)?,\s*(launchinfsection|registerocx)|zipfldr(\.dll)?,\s*routethecall)`),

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
		`(wscript|cscript)(\.exe)?[^\n]{0,200}(\\appdata\\|\\temp\\|\\downloads\\|\\users\\public\\|\\programdata\\)[^\n]{0,200}\.(js|jse|vbs|vbe|wsf|wsh)\b|(wscript|cscript)(\.exe)?[^\n]{0,60}//e:(jscript|vbscript)`),

	tx("CURL-PIPE", 75, "T1105",
		"Something was downloaded and run in one go",
		"A command downloaded something and fed it straight to another program to run it.",
		advDev,
		`(curl|wget)(\.exe)?\s[^\n|]{0,300}\|\s*(cmd|powershell|pwsh|iex)\b|finger(\.exe)?\s+[^\n|]{1,120}\|\s*(cmd|powershell)|curl(\.exe)?\s[^\n]{0,200}-o\s+[^\n&]{0,120}&&?\s*(start|cmd|powershell|rundll32|regsvr32|msiexec|\S+\.(exe|bat|cmd|vbs|js)\b)`),

	tx("LOL-DEVTOOLS", 58, "T1218",
		"A developer tool was used to run something unusual",
		"A Windows/.NET developer tool was used to run code from a temporary folder or the internet. It is a known way to sneak past protections.",
		advDev,
		`(installutil|regasm|regsvcs|cmstp|odbcconf|ieexec|mavinject|microsoft\.workflow\.compiler|msxsl|presentationhost)(\.exe)?[^\n]{0,200}(\\appdata\\|\\temp\\|\\users\\public\\|\\downloads\\|https?://|/injectrunning)`),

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
	}.field("image", `\\(svchost|lsass|csrss|smss|winlogon|services|spoolsv|taskhostw|dllhost|runtimebroker|wininit|lsm|explorer|conhost|dwm|sihost|fontdrvhost)\.exe$`).
		fieldUnless("image", `^[a-z]:\\windows\\|\\\$windows\.~bt\\|^\\device\\harddiskvolume\d+\\windows\\`),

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
