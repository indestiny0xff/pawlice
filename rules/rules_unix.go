package rules

import (
	"regexp"
	"strings"
	"time"
)

// Rules for Linux and Mac personal computers. They follow the same MITRE
// ATT&CK ideas as the Windows rules, translated to what those systems really
// do: commands pasted in a terminal, shell start-up files, launch agents,
// browser and wallet files, and the tools ransomware uses.
//
// On these systems the "text" of a process event is its command line. When a
// program reads from a pipe, the collector glues the pipeline back together
// ("curl ... | bash") so that the rules can see it.

const (
	advNixStop  = "If you didn't start this yourself, say Yes so I stop it. Then change your important passwords (email, bank) from another device."
	advNixPw    = "Change your important passwords (email, bank) from another device, and sign out of all your sessions on those sites."
	advNixSelf  = "If you did this yourself on purpose, no worries. If a website or a stranger told you to, stop and don't type your password."
	advNixUndo  = "If you didn't do this yourself, say Yes so I undo it."
	advNixPaste = "Never paste a command from a website into a terminal unless you fully trust the site. Close the page that asked you to."
	advNixOff   = "Turn the computer off NOW (hold the power button) and ask for help before turning it back on. Your backups are your best friend here."
)

var unixKinds = []string{KindProc, KindClipboard}

// ux builds a Linux/Mac command rule.
func ux(id string, score int, mitre, title, explain, advice, pattern string) Rule {
	return Rule{ID: id, Score: score, Mitre: mitre, Title: title, Explain: explain, Advice: advice,
		Text: re(pattern), Kinds: unixKinds, IsText: true}
}

// Well-known installers that really are meant to be piped into a shell.
const trustedInstall = `sh\.rustup\.rs|get\.docker\.com|raw\.githubusercontent\.com/(homebrew|nvm-sh|ohmyzsh|pyenv|junegunn|rbenv|zplug)/|install\.python-poetry\.org|deb\.nodesource\.com|get\.sdkman\.io|bun\.sh/install|deno\.land/|astral\.sh/|tailscale\.com/install|ollama\.com/install|get\.pnpm\.io|starship\.rs/install|get\.helm\.sh|sh\.brew\.sh|nixos\.org/nix/install|get\.volta\.sh|install\.determinate\.systems`

const nixShell = `(sudo\s+)?(/\S*/)?(ba|z|da|k|fi|a)?sh\b`
const nixBrowserPath = `\.mozilla/firefox|\.librewolf|\.zen/|\.config/(google-chrome|chromium|bravesoftware|microsoft-edge|vivaldi|opera)|library/application support/(google/chrome|firefox|bravesoftware|microsoft edge|vivaldi|arc/|com\.operasoftware)|snap/(firefox|chromium)/common|\.var/app/(org\.mozilla|com\.google|com\.brave|org\.chromium)|library/(safari|cookies)/`
const nixBrowserFile = `login data|logins\.json|key[34]\.db|cookies(\.sqlite|\.binarycookies)?\b|web data|local state|formhistory\.sqlite`
const nixCopyTool = `\b(cp|cat|tar|zip|7z|7za|gzip|base64|curl|wget|scp|sftp|rsync|nc|ncat|sqlite3|strings|xxd|dd|ditto|python3?|perl|ruby|node|php|openssl|find|grep|mv|rclone)\b`
const nixWalletPath = `\.electrum/wallets|\.bitcoin/wallet|wallet\.dat\b|exodus/exodus\.wallet|\.config/exodus|atomic/local storage|\.ethereum/keystore|\.monero|monero/wallets|ledger live|\.config/(coinomi|wasabi|sparrow|guarda|jaxx)|\.walletwasabi|\.sparrow|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|hnfanknocfeofbddgcijnmhnfnkdnaad|library/application support/(exodus|electrum|atomic|coinomi|binance)`
const nixTmp = `(` + nixWritableDirs + `|` + macUserTmp + `|` + nixTrash + `)` // see oddpaths.go

// UnixShared apply to both Linux and Mac.
var UnixShared = []Rule{
	// -------------------------------------------------- pasted-command traps
	Rule{ID: "NIX-CF-LURE", Score: 95, Mitre: "T1204.004", Kinds: unixKinds, IsText: true,
		Title:   "This is the fake \"I'm not a robot\" trick!",
		Explain: "This command pretends to be a CAPTCHA, a verification step or a fix, but it really downloads and runs a program on your computer. Scam pages ask visitors to paste it into a terminal. It is used to steal passwords and crypto wallets.",
		Advice:  advNixPaste,
		Text:    re(`(curl|wget|base64|osascript|\bbash\b|\bsh\b|\bzsh\b|python3?\b)`),
		And: []*regexp.Regexp{re(`(^|[\s;&|)"'])(#|//|echo\s)[^\n]{0,160}` + bait + `|\s{6,}[^\n/]{0,80}` + bait + `|[\s'"]` + bait + `[^\n/]{0,60}\s*$`),
			re(`https?://|base64|\|\s*\S*sh\b`)}},

	Rule{ID: "NIX-LURE-WORD", Score: 55, Mitre: "T1204.004", Kinds: []string{KindProc}, IsText: true,
		Title:   "A command that fetches things talks about a check or a verification",
		Explain: "A command that downloads or decodes something mentions a verification, a CAPTCHA or a security check. That mix is common in scam commands, but ordinary scripts can look like this too.",
		Advice:  advNixPaste,
		Text:    re(`(curl|wget|base64|osascript|\bbash\b|\bsh\b|\bzsh\b|python3?\b)`),
		And: []*regexp.Regexp{re(`not a robot|i am human|i'm human|captcha|cloudflare|verif(y|ication|ied)\b[^\n]{0,40}(id|code|human|step|#)|human verification|ray id`),
			re(`https?://|base64|\|\s*\S*sh\b`)}},

	ux("NIX-PIPE-IP", 82, "T1059.004",
		"A command downloaded a program from a bare number address and ran it",
		"The command fetches code from an address made only of numbers (no real website name), or skips the safety check of the connection, and runs it straight away. Real installers don't do that.",
		advNixStop,
		`(curl|wget)\b[^|\n]{0,300}https?://\d{1,3}(\.\d{1,3}){3}[^|\n]{0,200}\|\s*`+nixShell+`|(curl|wget)\b[^|\n]{0,300}(\s-k\b|--insecure|--no-check-certificate)[^|\n]{0,300}\|\s*`+nixShell+`|sh\s+-c\s+["']?\$\(\s*(curl|wget)\b[^)\n]{0,200}https?://\d{1,3}(\.\d{1,3}){3}`),

	ux("NIX-B64-SH", 80, "T1027",
		"A hidden command was decoded and run",
		"The command is scrambled (base64) so that you can't read it, then it is unscrambled and run. Honest instructions don't hide what they do.",
		advNixStop,
		`base64\s+(-d|-D|--decode)\b[^|\n]{0,80}\|\s*`+nixShell+`|base64\s+(-d|-D|--decode)\b[^|\n]{0,80}\|\s*(python3?|perl|osascript|ruby|node)\b|\b(eval|exec)\s+["']?\$\(\s*(echo|printf)[^)\n]{0,900}\|\s*base64\s+(-d|-D|--decode)|xxd\s+-r\s+-p[^|\n]{0,80}\|\s*`+nixShell),

	ux("NIX-PIPE-SH", 55, "T1059.004",
		"A command downloaded a script and ran it right away",
		"The command fetches a script from the internet and runs it without saving it, so nobody can check what it does first. Some real installers work like this, but so do most scam pages.",
		"Only fine if you trust the website it comes from and you meant to install something. If a pop-up, a video or a stranger told you to paste it, say Yes so I stop it.",
		`(curl|wget)\b[^|\n]{0,400}\|\s*(tee\s+\S+\s*\|\s*)?`+nixShell+`|(curl|wget)\b[^|\n]{0,400}\|\s*(sudo\s+)?(python3?|perl|ruby|osascript|node)\b(\s+-\s*)?($|[|;&])|\b(ba|z)?sh\s+-c\s+["']?\$\(\s*(curl|wget)\b|\b(ba|z)?sh\s+<\(\s*(curl|wget)\b|\bsource\s+<\(\s*(curl|wget)\b`).
		unless(trustedInstall),

	ux("NIX-DL-CHAIN", 78, "T1105",
		"A program was downloaded, made runnable and started in one go",
		"One single command downloads a file, marks it as a program and starts it. That is how malware installs itself; normal software comes from your app store or a package.",
		advNixStop,
		`(curl|wget)\b[^\n]{0,400}(&&|;)[^\n]{0,200}chmod\s+(\+x|a\+x|u\+x|[0-7]{3,4})[^\n]{0,200}(&&|;)\s*(sudo\s+)?(nohup\s+)?(\./|`+nixWritableDirs+`|~/|\$home/|open\s)`).
		unless(trustedInstall),

	// -------------------------------------------------------- remote control
	ux("NIX-REVSHELL", 92, "T1059.004",
		"Someone may be taking remote control of this computer",
		"This command connects your computer to a distant machine and hands it a command line (a 'reverse shell'). Whoever is at the other end can then type commands here.",
		"Say Yes so I stop it, unplug the network or switch off Wi-Fi, then change your passwords from another device.",
		`/dev/(tcp|udp)/[\w.\-$]+/[\w$]+|\bnc(at)?(\.\w+)?\s[^\n]{0,120}\s-[a-z]*[ec]\s+\S*(sh|bash|zsh)\b|mkfifo\s+\S+[^\n]{0,160}\b(nc|ncat|telnet|openssl)\b|\bsocat\b[^\n]{0,200}(exec:|system:)[^\n]{0,40}sh|python3?\s+-c\s+["'][^\n]{0,400}socket[^\n]{0,500}(subprocess|pty\.spawn|os\.dup2)|perl\s+-e\s+["'][^\n]{0,300}socket[^\n]{0,400}(exec|open\()|ruby\s+-rsocket\s+-e|php\s+-r\s+["'][^\n]{0,100}fsockopen|\b(ba)?sh\s+-i\s+>&?\s*/dev/|openssl\s+s_client[^\n]{0,200}\|\s*\S*sh\b`),

	ux("NIX-TUNNEL", 60, "T1572",
		"A tunnel to the internet was opened from this computer",
		"A tool that makes this computer reachable from the internet was started. Developers use these on purpose; attackers use them to get back in.",
		advNixSelf,
		`\bngrok\s+(http|tcp|tls|start)|\bcloudflared\s+(tunnel|access)|\bchisel\s+(client|server)\b|\bfrpc\s+-|\bbore\s+local\b|\blocaltunnel\b|\bpinggy\b|serveo\.net|localhost\.run|\bssh\b[^\n]{0,120}\s-R\s+\S*:\d+:[^\n]{0,80}@(?:[^\n]{0,60})(serveo|localhost\.run|pinggy)`),

	// ---------------------------------------------------------- info-stealers
	ux("NIX-BROWSER-CREDS", 84, "T1555.003",
		"A command is touching the passwords saved in your web browser",
		"A command is reading or copying the file where your browser keeps saved passwords or login cookies. Password-stealing programs do exactly this.",
		advNixPw,
		nixBrowserFile).and(nixBrowserPath, nixCopyTool),

	ux("NIX-WALLET", 88, "T1005",
		"A command is touching a crypto wallet",
		"A command is reading or copying the files of a crypto-currency wallet. Stealing those files is enough to empty the wallet.",
		"If you didn't do this yourself, say Yes so I stop it, then move your funds to a new wallet from another device as fast as you can.",
		nixWalletPath).and(nixCopyTool).unless(`^\s*\S*(electrum|exodus|bitcoin-qt|bitcoind|monero-wallet-\w+|sparrow|wasabi)\S*(\s|$)`),

	ux("NIX-SSH-KEYS", 72, "T1552.004",
		"A command is copying your private SSH keys",
		"A command is reading or sending the secret keys that let you log into other computers and code hosting sites without a password.",
		"If you didn't do this yourself, say Yes so I stop it, then replace those keys.",
		`\.ssh/(id_[a-z0-9_]+|[\w.-]*_(rsa|dsa|ecdsa|ed25519))\b`).and(`\b(tar|zip|7z|base64|curl|wget|scp|rsync|nc|ncat|xxd|openssl|python3?|perl)\b`).
		unless(`\.pub\b[^\n]{0,20}$|\bssh-(add|keygen|copy-id)\b`),

	ux("NIX-CLOUD-CREDS", 70, "T1552.001",
		"A command is copying access keys stored on this computer",
		"A command is packing or sending files that hold access keys (cloud accounts, code hosting, package registries). With them, someone else can act as you.",
		"If you didn't do this yourself, say Yes so I stop it, then renew those keys.",
		`\.aws/credentials|\.config/gcloud/(credentials\.db|access_tokens\.db|application_default_credentials)|\.azure/(accesstokens|msal_token)|\.kube/config|\.docker/config\.json|\.git-credentials|\.netrc\b|\.npmrc\b|\.pypirc\b|\.config/gh/hosts\.yml|\.gnupg/(private-keys|secring)`).
		and(`\b(tar|zip|7z|base64|curl|wget|scp|rsync|nc|ncat|xxd|openssl)\b`),

	ux("NIX-EXFIL-SITE", 70, "T1567",
		"A command talks to a site often used to sneak data out",
		"The command uses a chat webhook or a paste site. Attackers love those to send your data out or to download their tools.",
		advNixStop,
		`discord(app)?\.com/api/webhooks/|api\.telegram\.org/bot\d|hooks\.slack\.com/services/|webhook\.site/|pastebin\.com/raw/|transfer\.sh/|anonfiles\.com|file\.io/|gofile\.io|0x0\.st|paste\.ee/r/|bashupload\.com|oshi\.at|`+dropLinks),

	ux("NIX-EXFIL-API", 52, "T1102",
		"A command talks to an online service the way remote-control malware does",
		"The command uses the programming door of a well-known online service (notes, chat, file sharing, a spreadsheet...). Malware uses those doors to receive its orders and send out what it took, because the traffic looks ordinary. People who write scripts and bots use them too.",
		"Fine if this is your own script or bot. If you don't know where this command came from, say Yes so I stop it.", dropAPIs).only(KindProc),

	ux("NIX-DL-FAKE-BROWSER", 40, "T1036",
		"A download tool pretended to be a web browser",
		"A command fetched something from the internet while telling the site \"I am Chrome\" (or another browser). Some malicious sites only hand over their real file to what looks like a browser, so attackers add this disguise. Honest scripts do it too, to get past sites that refuse download tools.",
		"Fine if this is your own script. If you don't know where this command came from, say Yes so I stop it.", fakeAgent).and(fetchTool).only(KindProc).dyn(fakeAgentScore),

	ux("NIX-EXFIL-UPLOAD", 74, "T1048",
		"A command is uploading your private files to the internet",
		"A command is sending an archive or a file that holds secrets (keys, passwords, wallet) to a web address.",
		advNixStop,
		`\bcurl\b[^\n]{0,300}(\s-F\s|--form\s|--data-binary\s|\s-T\s|--upload-file\s|\s-d\s+@)[^\n]{0,200}(\.ssh|\.aws|\.gnupg|login data|logins\.json|wallet|keychain|/etc/(passwd|shadow)|`+nixTmp+`[^\s"']{1,80}\.(zip|tar|tgz|gz|7z))`),

	ux("NIX-CRED-TOOL", 90, "T1003",
		"A password-stealing tool was started",
		"A well-known tool made to pull passwords out of a computer was just started.",
		advNixPw,
		`\b(mimipenguin|lazagne|chainbreaker|keychaindump|keychain_dumper|swiftbelt|trufflehog|linikatz|tickey)\b|\bgcore\b[^\n]{0,60}\b(gnome-keyring|sshd|kwalletd|securityd|loginwindow)\b|\bunshadow\s`),

	ux("NIX-SHADOW", 86, "T1003.008",
		"A command is copying this computer's password file",
		"A command is reading or copying the protected file where the system keeps everybody's (scrambled) passwords.",
		advNixPw,
		`\b(cat|cp|tar|zip|base64|scp|curl|nc|ncat|xxd|dd|less|more|head|tail|strings|python3?)\b[^\n|]{0,160}(/etc/shadow\b|/etc/master\.passwd|/etc/gshadow\b|/var/db/dslocal/nodes/default/users/\S+\.plist|/etc/security/opasswd)`),

	ux("NIX-KEYLOG", 80, "T1056.001",
		"Something may be recording what you type",
		"A command that can listen to every key you press was started. Keyloggers record passwords and messages as you type them.",
		advNixPw,
		`\bxinput\s+test(-xi2)?\b|\bxev\b[^\n]{0,40}-root|\blogkeys\b|\b(cat|dd|python3?|hexdump|xxd)\b[^\n]{0,120}/dev/input/(event\d+|by-(id|path)/\S*kbd)|\bshowkey\s+-|\bevtest\b[^\n]{0,60}/dev/input|cgeventtapcreate|nsevent\.addglobalmonitor`),

	// ------------------------------------------------------------- ransomware
	ux("NIX-RANSOM-CMD", 94, "T1486",
		"Something is locking your files with a secret code",
		"A command is going through your files and encrypting or destroying them one after the other. That is what ransomware does before asking for money.",
		advNixOff,
		`\bfind\b[^\n]{0,300}(-exec|\|\s*xargs|\|\s*while)[^\n]{0,300}(openssl\s+(enc|aes|smime)|gpg\b[^\n]{0,80}(\s-c\b|--symmetric|--encrypt)|\bshred\b|\b7za?\s+a\s[^\n]{0,60}-p|\bzip\b[^\n]{0,40}\s-[a-z]*[eP])|\bfor\s+\w+\s+in\b[^\n]{0,200}\bdo\b[^\n]{0,200}(openssl\s+enc|gpg\b[^\n]{0,60}(\s-c\b|--symmetric))[^\n]{0,300}\b(rm|shred)\b|\bshred\b[^\n]{0,60}\s-[a-z]*u[a-z]*\s[^\n]{0,200}(/home/|\$home|~/|/users/)\S*\*|\bopenssl\s+enc\b[^\n]{0,300}(&&|;)\s*(rm|shred)\s`),

	ux("NIX-WIPE", 96, "T1485",
		"Something is erasing this computer's disk",
		"A command is deleting everything or overwriting the disk. If it finishes, your files are gone for good.",
		advNixOff,
		`\brm\s+-[a-z]*r[a-z]*f?[a-z]*\s+(--no-preserve-root\s+)?(/|/\*|~|~/\*?|\$home/?\*?|/home/?\*?|/users/?\*?)(\s|$)|\brm\s+-[a-z]*f[a-z]*r[a-z]*\s+(--no-preserve-root\s+)?(/|/\*|~|~/\*?|\$home/?\*?|/home/?\*?|/users/?\*?)(\s|$)|\bdd\b[^\n]{0,80}if=/dev/(zero|u?random)[^\n]{0,80}of=/dev/(sd[a-z]|nvme\d|hd[a-z]|vd[a-z]|mmcblk\d|r?disk\d)\b|\bmkfs\.\w+\s+[^\n]{0,40}/dev/(sd[a-z]|nvme\d+n\d+)(p?\d+)?\s*$|\bwipefs\s+-a|\bdiskutil\s+(erasedisk|erasevolume|secureerase|zerodisk)|:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}`),

	ux("NIX-BACKUP-DEL", 88, "T1490",
		"Your backups and restore points are being deleted",
		"A command is removing the saved copies that let you go back in time. Ransomware does this first so that you cannot restore your files.",
		advNixOff,
		`\btimeshift\s+--delete(-all)?\b|\bsnapper\b[^\n]{0,60}\bdelete\b|\bbtrfs\s+subvolume\s+delete\b|\bzfs\s+destroy\b|\blvremove\b|\brm\s+-[a-z]*r[a-z]*\s+[^\n]{0,80}(/timeshift|/\.snapshots|\.local/share/deja-dup|/backups?\b)|\btmutil\s+(disable|deletelocalsnapshots|delete|removedestination)\b|\bdiskutil\s+apfs\s+deletesnapshot|\bborg\s+delete\b|\brestic\s+forget\b[^\n]{0,80}--prune`),

	// --------------------------------------------------------------- staying
	ux("NIX-SSH-BACKDOOR", 84, "T1098.004",
		"A command is giving someone a key to log into this computer",
		"A command adds a key to the list of people allowed to connect to this computer from far away, without any password.",
		advNixUndo,
		`(>>?|\btee\b(\s+-a)?)\s*\S*\.ssh/authorized_keys2?\b`),

	ux("NIX-CRON-NET", 80, "T1053.003",
		"A command is planting a task that downloads and runs things by itself",
		"A command is scheduling a job that runs again and again in the background and fetches code from the internet or from a temporary folder.",
		advNixUndo,
		`(\bcrontab\b|/etc/cron\w*|/var/spool/cron|/usr/lib/cron|\bat\s+now\b|systemd-run\b)`).and(`\b(curl|wget|nc|ncat|base64)\b|` + nixTmp + `|/dev/tcp/|\bpython3?\s+-c\b`),

	ux("NIX-SHELLRC-CMD", 72, "T1546.004",
		"A command is hooking itself into every terminal you open",
		"A command writes a download or a hidden program into the file that runs each time you open a terminal or log in. That makes it come back forever.",
		advNixUndo,
		`(>>|\btee\b\s+-a)\s*\S*(\.bashrc|\.bash_profile|\.profile|\.zshrc|\.zprofile|\.zshenv|\.zlogin|config\.fish|/etc/profile(\.d/\S+)?|/etc/bash\.bashrc|/etc/zshrc|/etc/zshenv)\b`).
		and(`\b(curl|wget|nc|ncat|base64|nohup|python3?\s+-c|eval)\b|` + nixTmp + `|/dev/tcp/|/\.[a-z0-9_]{2,}/\S`),

	ux("NIX-PRELOAD", 86, "T1574.006",
		"Something is slipping its code into every program on this computer",
		"A command sets up a library that gets loaded into every program that starts. It is a classic way to hide malware and spy on passwords.",
		advNixUndo,
		`(>>?|\btee\b(\s+-a)?)\s*/etc/ld\.so\.preload\b|\bld_preload=`+nixTmp+`\S+|\bld_preload=\S*/\.[a-z0-9_]+/\S+|\bdyld_insert_libraries=\S+`),

	ux("NIX-SUDOERS-CMD", 86, "T1548.003",
		"Someone is giving themselves full power without a password",
		"A command changes the rules about who can act as administrator, so that no password is asked any more.",
		advNixUndo,
		`nopasswd\s*:\s*all[^\n]{0,80}(>>?|\btee\b)\s*\S*sudoers|(>>?|\btee\b(\s+-a)?)\s*/(private/)?etc/sudoers(\.d/\S+)?\b|\bchmod\s+[^\n]{0,20}/etc/sudoers`),

	ux("NIX-SUID", 85, "T1548.001",
		"A command is creating a permanent shortcut to full power",
		"A command marks a program so that it always runs with administrator power, whoever starts it. Attackers leave these behind to take over later.",
		advNixUndo,
		`\bchmod\s+(-[a-z]+\s+)?([ug]+\+s|[0-7]?[4-7][0-7]{3})\s+\S*(`+nixTmp+`|/home/|/users/|\.\S*/)\S*|\bchmod\s+(-[a-z]+\s+)?(\+s|[ug]+\+s|[4-7][0-7]{3})\s+/(usr/)?bin/(ba|da|z|k)?sh\b|\bcp\s+(-\w+\s+)?/(usr/)?bin/(ba|da|z)?sh\s+`+nixTmp+`|\bsetcap\s+\S*cap_(setuid|sys_admin|dac_override)\S*\s+\S*(`+nixTmp+`|/home/|/users/)`),

	// ------------------------------------------------------- hiding the trail
	ux("NIX-LOG-CLEAR", 85, "T1070.002",
		"Someone is erasing this computer's activity journals",
		"The journals where the system writes down what happens are being wiped. Attackers do this to cover their tracks.",
		"If you didn't do this yourself, something is hiding. Unplug the network and ask for help.",
		`\bjournalctl\b[^\n]{0,80}--vacuum-(time|size)=\s*(1s|1ms|0|1[kb]?)\b|\brm\s+-[a-z]*f?[a-z]*\s+[^\n]{0,40}/var/log/(\*|auth|syslog|secure|messages|wtmp|btmp|journal|lastlog|audit)|(\btruncate\s+-s\s*0|\bshred\b[^\n]{0,30}|(^|[\s;&|])>|\bcat\s+/dev/null\s*>)\s*/var/log/(auth|syslog|secure|messages|wtmp|btmp|lastlog|audit)|\blog\s+erase\s+--all|\bauditctl\s+-D\b|\brm\s+-[a-z]*r[a-z]*\s+[^\n]{0,40}/(private/)?var/(db/diagnostics|audit)`),

	ux("NIX-HISTORY", 55, "T1070.003",
		"The list of typed commands was erased",
		"The history of commands typed in the terminal was wiped or switched off. People rarely do that; it hides what was typed.",
		advNixSelf,
		`\bhistory\s+-c\b|\bunset\s+histfile\b|\bhistfile=/dev/null|\bhistsize=0\b|\bset\s+\+o\s+history\b|\b(rm|shred)\s+[^\n]{0,60}\.(bash|zsh|sh|python)_history\b|\bln\s+-s[a-z]*\s+/dev/null\s+\S*_history\b|(^|[\s;&|])>\s*~?/?\S*\.(bash|zsh)_history\b`).
		only(KindProc),

	ux("NIX-DISABLE-SEC", 82, "T1562.001",
		"A protection of this computer is being switched off",
		"A command is switching off a built-in protection (firewall, app checks, security rules). Malware does this first so that nothing stands in its way.",
		advNixUndo,
		`\bsetenforce\s+0\b|\bsystemctl\s+(stop|disable|mask)\s+[^\n]{0,60}\b(apparmor|ufw|firewalld|auditd|clamav\S*|fail2ban|nftables|falcon-sensor|pawlice)\b|\bufw\s+disable\b|\biptables\s+(-F|--flush)\b|\bnft\s+flush\s+ruleset\b|\baa-teardown\b|\bapparmor_parser\s+-R\b|socketfilterfw\s+--setglobalstate\s+off|\bspctl\s+--(master|global)-disable\b|\bcsrutil\s+(disable|authenticated-root\s+disable)\b|lsquarantine\s+-bool\s+(false|no)\b|\blaunchctl\s+(unload|bootout|disable|remove)\b[^\n]{0,160}(com\.apple\.(alf|xprotect|mrt|endpointsecurity)|pawlice)|defaults\s+write\s+\S*com\.apple\.alf\s+globalstate\s+-int\s+0`),

	ux("NIX-ROOT-CERT", 70, "T1553.004",
		"A new 'trust everything from me' certificate is being installed",
		"A command installs a root certificate. Whoever owns it could then read your encrypted web traffic (banking, mail) without any warning.",
		advNixUndo,
		`\bsecurity\s+add-trusted-cert\b[^\n]{0,120}(-d\b|trustroot)|\bupdate-ca-(certificates|trust)\b|\btrust\s+anchor\b|\bcertutil\b[^\n]{0,120}\s-A\s[^\n]{0,120}-t\s+["']?[ct]`).only(KindProc),

	// ------------------------------------------------------------------ other
	ux("NIX-MINER", 85, "T1496",
		"A crypto-mining program is running",
		"A program that makes money for someone else with your processor and your electricity was started. It slows the computer down and wears it out.",
		advNixStop,
		`stratum\+(tcp|ssl)://|\bxmrig\b|--donate-level|\bminerd\b|\bcpuminer\b|cryptonight|--coin[= ]monero|nicehash|\bxmr-stak\b|nanopool\.org|moneroocean|supportxmr`),

	ux("NIX-PY-OBF", 72, "T1027",
		"A scrambled program was run through Python or Perl",
		"A one-line program that unscrambles hidden code and runs it was started. Honest software doesn't need to hide like that.",
		advNixStop,
		`\bpython3?\s+-c\s+["'][^\n]{0,400}\b(exec|eval)\s*\([^\n]{0,80}(b64decode|decompress|marshal\.loads|codecs\.decode|fromhex|__import__\(["']base64)|\bperl\s+-e\s+["'][^\n]{0,300}eval[^\n]{0,80}(decode_base64|unpack)|\bruby\s+-e\s+["'][^\n]{0,300}eval[^\n]{0,80}(decode64|unpack)|\bnode\s+-e\s+["'][^\n]{0,300}eval\([^\n]{0,60}(atob|from\([^)]{0,200}base64)`),

	Rule{ID: "NIX-TMP-EXEC", Score: 55, Mitre: "T1204.002", Kinds: []string{KindProc},
		Title:   "A program was started from a temporary folder",
		Explain: "A program is running from a folder meant for throw-away files. Malware loves those folders because anyone can write there.",
		Advice:  advNixStop,
		Custom: func(e *Event) bool {
			img := strings.ToLower(e.F("image"))
			return reTmpImage.MatchString(img) && !reTmpOK.MatchString(img)
		},
		DynScore: func(e *Event) int {
			img := strings.ToLower(e.F("image"))
			if strings.HasPrefix(img, "/dev/shm/") || strings.HasPrefix(img, "/run/shm/") || strings.HasPrefix(img, "/dev/mqueue/") || strings.Contains(img, "/.") {
				return 75 // memory-only folder or hidden file: much more suspicious
			}
			return 55
		}},

	Rule{ID: "NIX-MEMFD-EXEC", Score: 82, Mitre: "T1620", Kinds: []string{KindProc},
		Title:   "A program is running straight from memory, without any file",
		Explain: "A program was started from a piece of memory instead of a file on the disk. Malware does this so that there is nothing to find or scan afterwards. Apart from a few container tools, honest programs are started from files.",
		Advice:  advNixStop, When: "the program's own path is a piece of memory (memfd) or an open file handle, not a file",
		Custom: func(e *Event) bool {
			img := strings.ToLower(e.F("image"))
			return reMemfd.MatchString(img) && !reMemfdOK.MatchString(img)
		}},

	Rule{ID: "NIX-MASQ", Score: 82, Mitre: "T1036.005", Kinds: []string{KindProc},
		Title:   "A program is pretending to be part of the system",
		Explain: "A program with the name of a system component is running from a folder where system components never live. Malware uses trusted names to go unnoticed.",
		Advice:  advNixStop,
		Custom: func(e *Event) bool {
			return reMasq.MatchString(strings.ToLower(e.F("image")))
		}},

	// -------------------------------------------------- what the cat sees live
	Rule{ID: "ACC-BROWSER", Score: 86, Mitre: "T1555.003", Kinds: []string{KindAccess},
		Title:   "A program just opened the passwords saved in your web browser",
		Explain: "A program that is not your web browser opened the file where the browser keeps saved passwords or login cookies. Password-stealing programs do exactly this.",
		Advice:  advNixPw, Fix: "kill-proc", Evidence: "{image} opened {path}",
		Field:  map[string]*regexp.Regexp{"what": re(`^browser$`)},
		Custom: func(e *Event) bool { return !accessOK("browser", e) }},

	Rule{ID: "ACC-WALLET", Score: 88, Mitre: "T1005", Kinds: []string{KindAccess},
		Title:   "A program just opened your crypto wallet",
		Explain: "A program that is not your wallet application opened the wallet's files. Copying those files is enough to empty the wallet.",
		Advice:  "If you didn't do this yourself, say Yes so I stop it, then move your funds to a new wallet from another device as fast as you can.",
		Fix:     "kill-proc", Evidence: "{image} opened {path}",
		Field:  map[string]*regexp.Regexp{"what": re(`^wallet$`)},
		Custom: func(e *Event) bool { return !accessOK("wallet", e) }},

	Rule{ID: "ACC-KEYRING", Score: 78, Mitre: "T1555", Kinds: []string{KindAccess},
		Title:   "A program just opened your password keyring",
		Explain: "A program that is not the system's password keeper opened the file where your saved passwords (Wi-Fi, mail, apps) are stored.",
		Advice:  advNixPw, Fix: "kill-proc", Evidence: "{image} opened {path}",
		Field:  map[string]*regexp.Regexp{"what": re(`^keyring$`)},
		Custom: func(e *Event) bool { return !accessOK("keyring", e) }},

	Rule{ID: "ACC-SSHKEY", Score: 45, Mitre: "T1552.004", Kinds: []string{KindAccess}, Cooldown: 10 * time.Minute,
		Title:   "An unusual program read your private SSH keys",
		Explain: "A program other than the usual connection tools read the secret keys that let you log into other computers without a password.",
		Advice:  "Fine if you just ran a tool that connects to a server. If not, say Yes so I stop it, then replace those keys.",
		Fix:     "kill-proc", Evidence: "{image} opened {path}",
		Field:  map[string]*regexp.Regexp{"what": re(`^ssh$`)},
		Custom: func(e *Event) bool { return !accessOK("ssh", e) }},

	Rule{ID: "RANSOM-CANARY", Score: 97, Mitre: "T1486", Kinds: []string{KindFiles}, Cooldown: 2 * time.Minute,
		Title:   "Something is destroying your files right now!",
		Explain: "I keep a few hidden bait files among your documents. One of them was just changed or destroyed, and nothing honest ever touches them. This is how ransomware starts: it rewrites every file it finds.",
		Advice:  advNixOff, Fix: "kill-proc", Evidence: "{path}",
		Field: map[string]*regexp.Regexp{"what": re(`^canary$`)}},

	Rule{ID: "RANSOM-BURST", Score: 95, Mitre: "T1486", Kinds: []string{KindFiles}, Cooldown: 2 * time.Minute,
		Title:   "Many of your files are being renamed at once!",
		Explain: "In a few seconds, {count} of your files in {path} were replaced by files with the strange ending '{ext}'. Ransomware does this while it locks your files.",
		Advice:  advNixOff, Fix: "kill-proc", Evidence: "{count} files became *{ext} in {path}",
		Field: map[string]*regexp.Regexp{"what": re(`^burst$`)}},

	Rule{ID: "RANSOM-NOTE", Score: 90, Mitre: "T1486", Kinds: []string{KindFiles}, Cooldown: 2 * time.Minute,
		Title:   "A ransom note may have been dropped on your computer",
		Explain: "A file with a typical ransomware name ('how to decrypt your files') just appeared among your documents. Ransomware locks your files and asks for money.",
		Advice:  advNixOff, Fix: "none", Evidence: "{path}",
		Field: map[string]*regexp.Regexp{"what": re(`^note$`)}},

	Rule{ID: "NIX-LANG-TEMPFILE", Score: 60, Mitre: "T1059", Kinds: []string{KindProc},
		Title:   "A script was run from a disguised file in the temporary folder",
		Explain: "A scripting language (Python, Node.js, Ruby...) was told to run a file from the temporary folder that is hidden or whose name does not look like a script (.tmp, .dat, .log...). Programs that hide what they are doing drop their real code there under such a name.",
		Advice:  "If you just ran a script or a program you trust, you're fine. If this follows a download, a 'coding test' or a file someone sent you: say Yes so I stop it, then change your important passwords from another device.",
		Text:    re(`(^|[/"'\s])` + langRunner + `\s+(-[\w-]+\s+){0,4}["']?(` + nixWritableDirs + `|` + macUserTmp + `)([^"'\s]{0,200}\.(tmp|dat|log|bin|txt|db|cache|bak)\b|([^"'\s]{0,200}/)?\.[^/"'\s]+(["'\s]|$))`),
		Unless:  re(`/tmp/(pip-|npm-|yarn-|pytest-|tox-|ansible)`)},

	Rule{ID: "NIX-LANG-TOOLS", Score: 60, Mitre: "T1059", Kinds: []string{KindProc},
		Title:    "A script used a tool that looks at your screen, clipboard or saved passwords",
		Explain:  "A program written in a scripting language (Python, Node.js, Ruby, Java...) started a tool that takes a picture of your screen, reads what you copied, or opens the place where your passwords are kept. Stealers written in those languages work like that; ordinary scripts rarely need it.",
		Advice:   "If you just ran a script or a program you trust, you're fine. If this follows a download, a 'coding test' or a file someone sent you: say Yes so I stop it, then change your important passwords from another device.",
		Evidence: "{cmdline}   started through: {ancestors}",
		Text:     re(`^\s*(/\S*/)?(screencapture|scrot|gnome-screenshot|grim|spectacle|flameshot|pbpaste|wl-paste|csrutil|nscurl|dmidecode)\b|^\s*(/\S*/)?(sh|bash|zsh|dash)\s+-c\s+["']?(/\S*/)?(screencapture|scrot|gnome-screenshot|grim|pbpaste|wl-paste|csrutil|nscurl|security|dscl|secret-tool)\b|\bimport\s+-window\s+root|\bxclip\s[^\n]{0,40}-o\b|\bxsel\s[^\n]{0,20}(-o|--output)\b|\bsecret-tool\s+(search|lookup)|\bnmcli\s[^\n]{0,80}show-secrets|^\s*(/\S*/)?security\s+(find-|dump-|export|unlock-)|^\s*(/\S*/)?dscl\s|\bsqlite3\s[^\n]{0,200}(cookies|login data|logins|keychain|tcc\.db|places\.sqlite|history)`),
		Field:    map[string]*regexp.Regexp{"ancestors": re(langNix)}},

	ux("BROWSER-DEBUG", 62, "T1185",
		"Your browser was started with a remote control switched on",
		"A program started your browser with a special option that lets another program drive it, or with an add-on loaded from a folder instead of the store. Password stealers use this to copy the logins your browser keeps open. Web developers and testing tools use it too.",
		advBrowser, browserSwitch).and(browserName).unless(browserTool).only(KindProc).dyn(byStarter(62, 76, reOddStarterNix)),

	ux("BROWSER-HIDDEN", 78, "T1185",
		"Your browser was started invisibly, under remote control",
		"A program started your browser without any window, with the option that lets another program drive it. You cannot see it, but it can use the accounts you are logged in to.",
		advBrowser, `--headless\b|--window-position=-\d{4,}`).and(browserName, browserSwitch).unless(browserTool).only(KindProc).dyn(byStarter(78, 86, reOddStarterNix)),

	// --------------------------------------------------------------- downloads
	Rule{ID: "DL-NIX-DOUBLE", Score: 80, Mitre: "T1036.007", Kinds: []string{KindDownload},
		Title:   "You downloaded a program disguised as a document",
		Explain: "This file has two endings, like 'invoice.pdf.sh'. It pretends to be a document but it is really a program.",
		Advice:  "Don't open it. Delete it, unless you are 100% sure where it comes from.",
		Text:    re(`\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp[34]|rtf|odt)\.(sh|bash|desktop|command|app|dmg|pkg|run|appimage|py|pl|scpt|scptd|terminal|jar|elf|bin|exe|js)(\.zip)?$`)},

	Rule{ID: "DL-NIX-RISKY", Score: 42, Mitre: "T1204.002", Kinds: []string{KindDownload},
		Title:   "You downloaded a type of file attackers love",
		Explain: "This kind of file can run commands on your computer as soon as you open it. Normal documents, photos and videos don't use these formats.",
		Advice:  "Only open it if you were expecting it and you trust where it came from.",
		Text:    re(`\.(desktop|command|scpt|scptd|terminal|workflow|action|sh|run|elf|jar)$`)},

	downloadSourceRule("computer"),
}

var (
	reTmpImage = regexp.MustCompile(`^(` + nixWritableDirs + `|` + nixTrash + `)`)
	// a program with no file at all: started from a piece of memory
	reMemfd   = regexp.MustCompile(`^/?memfd:|^/proc/(self|\d+)/fd/\d+`)
	reMemfdOK = regexp.MustCompile(`memfd:(runc|crun|youki|podman|docker|containerd|buildkit|flatpak|bwrap|systemd|libffi|wayland|pulseaudio|pipewire|gdk|xshmfence|jit)`)
	// build tools, app images and installers legitimately run things from /tmp
	reTmpOK = regexp.MustCompile(`^(/private)?/(var/)?tmp/(\.mount_|go-build|go\.|cargo-|rust|pip-|npm-|yarn-|pnpm|_mei|nix-|bazel|vscode|code-|snap|appimage|ansible|tmp[a-z0-9_.]{4,}/|\.x11-unix|\.xim|systemd-private|dpkg|apt|rpm|pkg|brew|homebrew|com\.apple|puppeteer|playwright|electron|[a-z0-9._-]+/(node_modules|target|build|dist|bin/python|venv|\.venv)/)`)
	reMasq  = regexp.MustCompile(`^(` + nixWritableDirs + `|` + macUserTmp + `|` + nixMounted + `|/(home|users)/[^/]+/\.[^/]+/|` + nixPersonal + `)([^/]+/)*(\[?k(worker|softirqd|threadd|swapd)\S*|systemd(-\w+)?|sshd|crond?|dbus-daemon|udevd|xorg|gnome-shell|launchd|mdworker(_shared)?|trustd|cfprefsd|loginwindow|windowserver|kernel_task|securityd|syslogd|polkitd|networkmanager|init)$`)

	reTrustedDir = regexp.MustCompile(`^/(usr|opt|snap|app|nix|bin|sbin|lib|lib64|var/lib/(flatpak|snapd)|applications|system|library/apple)/|^/(home|users)/[^/]+/(applications/|\.local/share/flatpak/|\.var/app/)`)
	okBrowser    = regexp.MustCompile(`^(firefox\S*|chrom(e|ium)\S*|brave\S*|msedge\S*|microsoft edge\S*|vivaldi\S*|opera\S*|librewolf\S*|zen\S*|thunderbird\S*|arc\S*|safari\S*|google chrome\S*|web content|webextensions|isolated web co|plugin-container|crashhelper|crashreporter|com\.apple\.webkit\S*|nacl_helper)$`)
	okBackup     = regexp.MustCompile(`^(deja-dup\S*|duplicity|borg|restic|kopia|timeshift|backintime|pika-backup|vorta|rsnapshot|clamscan|clamd|freshclam|tracker-\S+|localsearch\S*|baloo\S*|nautilus|dolphin|thunar|nemo|caja|pcmanfm\S*|finder|mds|mdworker\S*|backupd|pawlice|snapd?|snap-\S+|bwrap|flatpak\S*|xdg-\S+|systemd\S*|updatedb\S*|plocate|locate|fwupd\S*|packagekitd|apt\S*|dpkg|rpm|dnf\S*|pacman|sshd)$`)
	okSSH        = regexp.MustCompile(`^(ssh|ssh-\S+|scp|sftp|git\S*|rsync|gnome-keyring-d\S*|gpg-agent|seahorse|ksshaskpass|kwalletd\S*|ansible\S*|mosh\S*|autossh|sshfs|code\S*|cursor|idea\S*|pycharm\S*|goland\S*|filezilla|remmina|termius\S*|lazygit|gh|glab|vim?|nvim|nano|emacs\S*|less|bat|keychain|chezmoi|1password\S*|op)$`)
	okKeyring    = regexp.MustCompile(`^(gnome-keyring-d\S*|seahorse|kwalletd\S*|kwalletmanager\S*|secret-tool|libsecret\S*|keepassxc\S*|pam\S*|gdm\S*|sddm\S*|lightdm\S*|login)$`)
	okWallet     = regexp.MustCompile(`electrum|exodus|atomic|bitcoin|monero|sparrow|wasabi|ledger|coinomi|guarda|trezor|jaxx|feather`)
)

// accessOK says whether it is normal for this program to open that kind of
// secret file. A trusted name only counts when the program also lives in a
// system or application folder: a file called "firefox" in /tmp gets no pass.
func accessOK(what string, e *Event) bool {
	img := strings.ToLower(e.F("image"))
	if img == "" {
		return true // the program was already gone: nothing certain to say
	}
	base := img[strings.LastIndex(img, "/")+1:]
	base = strings.TrimSuffix(base, " (deleted)")
	if !reTrustedDir.MatchString(img) {
		return false
	}
	if okBackup.MatchString(base) {
		return true
	}
	switch what {
	case "browser":
		return okBrowser.MatchString(base)
	case "ssh":
		return okSSH.MatchString(base) || okBrowser.MatchString(base)
	case "keyring":
		return okKeyring.MatchString(base)
	case "wallet":
		return okWallet.MatchString(base) || okWallet.MatchString(strings.ToLower(e.F("cmdline")))
	}
	return false
}

// LinuxOnly rules.
var LinuxOnly = []Rule{
	ux("LNX-NEWUSER", 70, "T1136.001",
		"A new user account is being created on this computer",
		"A command creates a new account or gives an account administrator power. Attackers add accounts to come back later.",
		advNixUndo,
		`(^|[\s;&|/])(useradd|adduser)\s+[^\n]{0,120}[a-z_]|\busermod\b[^\n]{0,80}-a?G\s*\S*\b(sudo|wheel|admin|root)\b|\bgpasswd\s+-a\s+\S+\s+(sudo|wheel|admin|root)\b|\busermod\b[^\n]{0,40}-u\s+0\b|\buseradd\b[^\n]{0,80}-o\s+-u\s+0\b`).
		only(KindProc),

	ux("LNX-KEYRING-CMD", 70, "T1555",
		"A command is reading your saved passwords",
		"A command is asking the system's password keeper for your saved passwords, or copying its files.",
		advNixPw,
		`\bsecret-tool\s+(search|lookup)\b[^\n]{0,80}(--all|--unlock)|\.local/share/keyrings/\S*[^\n]{0,200}\b(tar|zip|base64|curl|scp|nc|cp)\b|\b(tar|zip|base64|curl|scp|nc|cp)\b[^\n]{0,200}\.local/share/(keyrings|kwalletd)/|\bkwallet-query\b[^\n]{0,80}\s-r\b`),

	ux("LNX-PW-PROMPT", 58, "T1056.002",
		"A script is asking for your password in a pop-up",
		"A script opened a little window asking for a password. Some honest scripts do it, but fake 'system update' windows are a classic way to steal your password.",
		"Don't type your password unless you know exactly which program is asking and why.",
		`\b(zenity|yad)\b[^\n]{0,200}--(password|entry[^\n]{0,80}--hide-text)|\bkdialog\b[^\n]{0,120}--password\b|\bssh-askpass\b[^\n]{0,80}(sudo|password)`).only(KindProc),

	ux("LNX-KMOD", 78, "T1547.006",
		"A piece of code is being loaded into the heart of the system",
		"A command loads a module into the Linux kernel from an unusual place. Code running there can hide anything from you (a 'rootkit').",
		advNixUndo,
		`\binsmod\s+(`+nixTmp+`|/home/|\./|\S*/\.[a-z0-9_]+/)\S+|\bmodprobe\s+-[a-z]*f[a-z]*\s`).only(KindProc),

	ux("LNX-SYSTEMD-CMD", 70, "T1543.002",
		"A command is installing something that starts by itself",
		"A command creates a background service that will start again at every boot, and it points to a temporary or hidden place.",
		advNixUndo,
		`(>>?|\btee\b)\s*\S*(/etc/systemd/system/|\.config/systemd/user/)\S+\.(service|timer)\b|\bsystemd-run\b[^\n]{0,200}(`+nixTmp+`|\bcurl\b|\bwget\b|/dev/tcp/)|\bsystemctl\s+(--user\s+)?(enable|link)\s+[^\n]{0,60}(`+nixTmp+`|/\.[a-z0-9_]+/)\S+`),

	ux("LNX-AUTOSTART-CMD", 68, "T1547.013",
		"A command is making a program start at every login",
		"A command adds an entry to the list of programs that open when you log in, and it points to a download or a hidden place.",
		advNixUndo,
		`(>>?|\btee\b|\bcp\b[^\n]{0,200}|\bmv\b[^\n]{0,200})\s*\S*\.config/autostart/\S+\.desktop\b`).and(`\b(curl|wget|nc|base64|bash\s+-c|sh\s+-c)\b|` + nixTmp + `|/\.[a-z0-9_]{2,}/\S`),

	ux("LNX-CLIP-GRAB", 60, "T1115",
		"A script is watching what you copy",
		"A script is reading your clipboard in a loop. Thieves do that to catch passwords and to swap crypto addresses you copy.",
		advNixStop,
		`\bwhile\b[^\n]{0,120}\b(xclip\s+-o|xsel\s+-o|wl-paste)\b[^\n]{0,200}\b(sleep|done)\b`),
}

// MacOnly rules.
var MacOnly = []Rule{
	ux("MAC-PW-PROMPT", 90, "T1056.002",
		"A fake window is asking for your Mac password!",
		"A script opened a home-made window asking for your password, made to look like a system message. This is the signature move of Mac password stealers: the real system never asks this way.",
		"Do NOT type your password. Click Cancel in that window, say Yes here so I stop it, and change your passwords from another device if you already typed it.",
		`\bosascript\b[^\n]{0,900}display\s+dialog[^\n]{0,900}(hidden\s+answer|password|passwort|mot de passe|contrase)`),

	ux("MAC-DSCL-AUTH", 82, "T1110",
		"A script is checking whether a stolen password works",
		"A script is silently testing a password against your account. Password stealers do this right after their fake password window, to make sure they caught the right one.",
		advNixPw,
		`\bdscl\s+(\.|/local/default)\s+-?authonly\b`),

	ux("MAC-KEYCHAIN", 90, "T1555.001",
		"Something is emptying your Mac's password keychain",
		"A command is dumping or copying the keychain, where your Mac keeps every saved password (Wi-Fi, mail, websites, apps).",
		advNixPw,
		`\bsecurity\s+(dump-keychain|export\b[^\n]{0,80}-k)|\bsecurity\s+find-(generic|internet)-password\b[^\n]{0,200}\s-[a-z]*[gw][a-z]*\b|\bsecurity\s+unlock-keychain\s+-p\b|`+nixCopyTool+`[^\n]{0,200}(login\.keychain(-db)?|library/keychains/)`).
		unless(`\bsecurity\s+find-generic-password\b[^\n]{0,200}-s\s+["']?(docker|git|gh:|github|aws-vault|op-|com\.docker)`),

	ux("MAC-QUARANTINE", 68, "T1553.001",
		"The 'downloaded from the internet' safety tag was removed from a file",
		"macOS tags downloaded files so that it can check them before they run. A command removed that tag, which lets a downloaded program start without any check.",
		"Fine if you did it yourself for a program you trust. If a website told you to paste this, say Yes so I stop it.",
		`\bxattr\s+(-[a-z]*d[a-z]*\s+com\.apple\.quarantine|-[a-z]*c[a-z]*\s)[^\n]{0,300}`),

	ux("MAC-TCC", 86, "T1548.006",
		"Something is tampering with your privacy permissions",
		"A command is resetting or rewriting the list of which apps may use your camera, microphone, files and screen.",
		advNixUndo,
		`\btccutil\s+reset\s+(all|systempolicyallfiles|accessibility|screencapture)\b|\b(sqlite3|cp|mv)\b[^\n]{0,200}com\.apple\.tcc/tcc\.db`),

	ux("MAC-LAUNCH-CMD", 72, "T1543.001",
		"A command is installing something that starts by itself",
		"A command registers a background program that macOS will start again by itself, and it points to a temporary or hidden place.",
		advNixUndo,
		`\blaunchctl\s+(load|bootstrap|submit|enable|kickstart)\b[^\n]{0,300}(`+nixTmp+`|/\.[a-z0-9_]{2,}/|\bcurl\b|\bosascript\b)|(>>?|\btee\b|\bcp\b[^\n]{0,200}|\bmv\b[^\n]{0,200})\s*\S*library/launch(agents|daemons)/\S+\.plist\b|defaults\s+write\s+\S*com\.apple\.loginwindow\s+(loginhook|logouthook)\b|\bosascript\b[^\n]{0,300}make\s+(new\s+)?login\s+item`),

	ux("MAC-STAGING", 66, "T1560.001",
		"Your files are being packed up in a hidden corner",
		"A command is zipping personal folders into a temporary place. Stealers pack everything first, then send the archive away.",
		advNixStop,
		`\bditto\s+-c\s+-k\b[^\n]{0,300}`+nixTmp+`|\bzip\s+-[a-z]*r[a-z]*\s+`+nixTmp+`\S+\s+[^\n]{0,200}(documents|desktop|library|downloads|\.ssh|keychains)|\btar\s+-?[a-z]*c[a-z]*f?\s+`+nixTmp+`\S+\s+[^\n]{0,200}(library/(application support|keychains|cookies)|\.ssh)`),

	ux("MAC-REMOTE", 76, "T1021",
		"Remote access to this Mac is being switched on",
		"A command turns on remote login or screen sharing, which lets someone connect to this Mac from far away.",
		advNixUndo,
		`\bsystemsetup\s+-setremotelogin\s+on\b|\bkickstart\b[^\n]{0,200}-activate\b|\blaunchctl\s+(load|enable|bootstrap)\b[^\n]{0,120}(com\.openssh\.sshd|com\.apple\.screensharing)|\bdefaults\s+write\b[^\n]{0,80}com\.apple\.remotemanagement`).only(KindProc),

	ux("MAC-NEWADMIN", 78, "T1136.001",
		"A new account is being created on this Mac",
		"A command creates a new user account or makes an account administrator. Attackers add accounts to come back later.",
		advNixUndo,
		`\bdscl\s+(\.|/local/default)\s+-?create\s+/users/\w|\bsysadminctl\b[^\n]{0,40}-adduser\b|\bdseditgroup\b[^\n]{0,60}-a\s+\S+\s+[^\n]{0,40}\badmin\b|\bdscl\s+(\.|/local/default)\s+-?append\s+/groups/admin\b|\bdscl\b[^\n]{0,80}ishidden\s+1`).only(KindProc),

	ux("MAC-SCREEN", 55, "T1113",
		"A script silently took a picture of your screen",
		"A command captured the screen without the usual sound or flash. Spying programs do that to see what you are looking at.",
		advNixStop,
		`\bscreencapture\s+-[a-z]*x[a-z]*\s[^\n]{0,200}`).only(KindProc),

	ux("MAC-OSA-NET", 78, "T1059.002",
		"An invisible script downloaded and ran something",
		"An AppleScript run from the command line downloads code from the internet and runs it. Mac malware installers work like this.",
		advNixStop,
		`\bosascript\b[^\n]{0,900}do\s+shell\s+script[^\n]{0,600}(\bcurl\b|\bwget\b|base64|/dev/tcp/)`),
}

var unixAmplifiers = []amp{
	{`\b(nohup|setsid|disown)\b`, "kept running in the background"},
	{`>\s*/dev/null\s+2>&1|&>\s*/dev/null|2>\s*/dev/null\s*&\s*$`, "all its messages hidden"},
	{`(^|\s)(-k|--insecure|--no-check-certificate)\b`, "connection safety check skipped"},
	{`(` + nixWritableDirs + `)\.[a-z0-9_-]+`, "hidden file in a temporary folder"},
}

func cloneRules(groups ...[]Rule) []Rule {
	var out []Rule
	for _, g := range groups {
		out = append(out, g...)
	}
	return out
}

// RulesFor returns every rule for "linux" or "darwin" (Windows uses All).
func RulesFor(os string) []Rule {
	switch os {
	case "linux":
		return cloneRules(UnixShared, LinuxOnly)
	case "darwin":
		var out []Rule
		for _, r := range cloneRules(UnixShared, MacOnly) {
			// macOS cannot tell us which program opens a file: those rules are Linux only
			if len(r.Kinds) == 1 && r.Kinds[0] == KindAccess {
				continue
			}
			out = append(out, r)
		}
		return out
	}
	return All
}

// UnixTextFor returns the rules used to judge free text (a line added to a
// start-up file, the command of a launch agent...).
func UnixTextFor(os string) []Rule {
	var out []Rule
	for _, r := range RulesFor(os) {
		if r.IsText {
			out = append(out, r)
		}
	}
	return out
}

var (
	reUTool    = re(`\b(curl|wget|nc|ncat|socat|base64|osascript|python3?\s+-c|perl\s+-e|ruby\s+-e|(ba|z)?sh\s+-c|eval|nohup|openssl\s+s_client)\b|/dev/tcp/`)
	reUTemp    = re(`(^|[\s"'=:])` + nixTmp)
	reUHidden  = re(`/(home|users)/[^/\s]+/\.[a-z0-9_-]+/\S|~/\.[a-z0-9_-]+/\S|\$home/\.[a-z0-9_-]+/\S|/(downloads|desktop)/\S`)
	reUHidOK   = re(`/\.(local|config|cargo|nvm|npm|rbenv|pyenv|sdkman|bun|deno|volta|nix-profile|rustup|oh-my-zsh|zsh|bash_it|fzf|asdf|linuxbrew|dotnet|go|krew|kube|docker|var|vscode\S*|jetbrains|gem|rvm|conda|miniconda\d?|anaconda\d?|poetry|pipx|yarn|pnpm|profile|bashrc|bash_aliases|zshrc|fzf\.\w+|orbstack|iterm2\S*|ghcup|cabal|opam|foundry|atuin|zinit|zplug|antigen|p10k\.zsh|dircolors)(/|\s|$|"|')`)
	reUScript  = re(`\.(sh|py|pl|rb|js|php|command|scpt)\b`)
	reUTrusted = re(`^\s*["']?(/usr/|/bin/|/sbin/|/opt/|/snap/|/applications/|/system/|/library/apple/)`)
)

// judgeUnix is the Linux/Mac version of judge.
func (e *Engine) judgeUnix(base int, text, full string) (int, []string) {
	s := base
	var why []string
	tool := reUTool.MatchString(full)
	if tool {
		s += 25
		why = append(why, "It runs through a command-line tool instead of being a normal program")
	}
	if reUTemp.MatchString(full) {
		s += 25
		why = append(why, "It lives in a temporary folder")
	} else if reUHidden.MatchString(full) && !reUHidOK.MatchString(full) {
		s += 20
		why = append(why, "It lives in a hidden or downloads folder")
	}
	if reCURL.MatchString(full) {
		s += 20
		why = append(why, "It contains a web address")
	}
	if reUScript.MatchString(full) {
		s += 10
		why = append(why, "It is a script, not a regular program")
	}
	if !tool && reUTrusted.MatchString(text) {
		s -= 15
	}
	best := 0
	for i := range e.text {
		r := &e.text[i]
		if r.matchesText(full) && r.Score > best {
			best = r.Score
			why = append([]string{r.Title}, why...)
		}
	}
	if best > 0 {
		if best+5 > s {
			s = best + 5
		} else {
			s += 5
		}
	}
	if s > 100 {
		s = 100
	}
	if s < 0 {
		s = 0
	}
	if len(why) > 3 {
		why = why[:3]
	}
	return s, why
}
