# Pawlice on Windows

Status: **tested** on Windows 11.

## Install and remove

Double-click `pawlice.exe`: *Quick install* turns everything on, *Customize* lets you choose. Windows asks for
administrator permission once. Remove it from *Settings > Apps* or from the cat icon next to the clock; the
Windows settings changed by setup are put back.

| What | Where |
|---|---|
| Program | `C:\Program Files\Pawlice\pawlice.exe` |
| Notebook, settings, log, your rules | `C:\ProgramData\Pawlice\` (`alerts.jsonl`, `config.json`, `pawlice.log`, `rules.json`) |
| Files locked away on your request | `C:\ProgramData\Pawlice\quarantine\` (kept when you uninstall) |
| Background patrol | a Windows service running as SYSTEM, started with Windows |
| The cat | the same exe started at login with the `agent` argument, in your session |

## What it reads

Windows records a lot by itself, so on Windows Pawlice mostly *reads logs*. Nothing is injected into other
programs and there is no driver.

### Event logs (live subscriptions)

| Log | Event IDs | Used for |
|---|---|---|
| Security | 4688 | every program start with its command line (setup switches this recording on) |
| Security | 1102, 4719 | the security log was wiped, the recording policy was changed |
| Security | 4720, 4722, 4724, 4732 | account created, enabled, password reset, added to a group such as Administrators |
| Security | 4663 | which program opened a saved-password, cookie or crypto-wallet file (see "Who opens your saved passwords") |
| Security | 4625, 4624 (remote desktop type) | wrong passwords in a row, someone logged in from another computer |
| System | 104, 7045 | a log was wiped, a new service was installed |
| Microsoft-Windows-PowerShell/Operational | 4104 | the text of every PowerShell script that runs, already decoded by Windows (setup switches this on) |
| Windows PowerShell | 400 | an old PowerShell version was started to avoid the recording above |
| Microsoft-Windows-Windows Defender/Operational | 1006, 1015, 1116-1119, 5001, 5007, 5010, 5012, 5013 | Defender found something, or its protection was switched off or changed |
| Microsoft-Windows-Bits-Client/Operational | 59 | a background download was started |
| Microsoft-Windows-WMI-Activity/Operational | 5861 | a permanent WMI subscription (a way to run a program on a trigger) |
| Microsoft-Windows-VHDMP-Operational | 1 | a disk image was opened |
| Microsoft-Windows-Sysmon/Operational | 1, 3, 4, 6, 7, 8, 10, 11, 17, 18, 20, 22, 25 | optional, see below |

Reading the Security and Sysmon logs needs administrator rights: this is why the patrol is a service.

### Sysmon (optional)

[Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) is a free Microsoft tool that records more
than Windows does. With it Pawlice also sees: which program reads the memory of the Windows password keeper
(event 10), code injected into another program (8, 25), network connections and name look-ups by program
(3, 22), drivers loaded (6), files created (11) and named pipes (17, 18). Setup can download it from Microsoft
and install it with the configuration in `setup/sysmon.xml`. If Sysmon is already installed, setup gives it
that same configuration ("Give Sysmon my settings", ticked by default), so that every Sysmon rule has the
records it needs. Sysmon keeps running and nothing is reinstalled, but **the configuration it had is replaced
and Pawlice cannot put it back**: untick the box if you maintain your own, and Pawlice will read whatever your
configuration records. Removing Pawlice leaves a Sysmon it did not install in place.

Three rules use the name look-ups (event 22):

- `SYS-DNS-IPCHECK`: a program running from Temp, Downloads, Public or AppData asks one of the sites whose only
  job is to tell a computer its public address and country (ipify, ip-api, ipinfo...). Nearly every password
  stealer starts with that. Alone it is a calm note (42); it counts when [something else follows](how-it-works.md#signals-that-add-up).
- `SYS-DNS-LOL`: a Windows scripting tool (PowerShell and the like) looks up a site attackers like.
- `SYS-DNS-DROP`: a program running from Temp, Downloads, Public or AppData looks up an online service that
  malware hides behind (Telegram, Discord, paste sites, quick tunnels, crypto-network gateways, and with a
  lower score Notion, Slack, Trello, Dropbox, Google Sheets and others), without being that service's own app,
  a browser or a common developer tool. The list follows the [lolC2 project](https://lolc2.github.io); services
  that honest programs contact all day (GitHub, Microsoft Graph, Azure storage, AI services) are left out.

Other Sysmon rules aimed at password stealers:

- `SYS-THREAD-DESKTOP` (86, pauses): a program from outside Windows and Program Files pushes its code into
  Explorer, your desktop.
- `SYS-THREAD-SCRIPT` (84, pauses): PowerShell, a script host, MSBuild or a similar tool pushes code into
  another program.
- `SYS-BROWSER-WRITE` (62, or 88 and paused from an unusual folder): a program opens a browser that was already
  running with the right to write into its memory. A program opening the browser it just started (a link
  clicked in an application) is not counted.
- `SYS-DLL-IMPOSTOR` (66, or 80 and paused from Downloads or Temp; event 7): a program in your own folders loads
  a library that has the name of a Windows component (`version.dll`, `winhttp.dll`...) but sits next to the
  program and is not signed by Microsoft. Game folders are left out: game modifications use the same trick.
- `SYS-LSASS-TOUCH` (58): a program from outside Windows, or an unsigned one in Program Files, opens the Windows
  password keeper with more than the right to look at its name, without reading its memory (that is
  `SYS-LSASS-READ`, 90).

### Who opens your saved passwords

Most password stealers do nothing clever: they open the files where the browser keeps saved passwords and
cookies, and the files of crypto wallets, and copy them. Windows can write down which program opens a file,
but only for files it was asked to watch. With "Note who opens saved passwords" ticked (it is by default):

- setup switches on the Windows audit setting "File System" (successes only);
- the service puts an audit mark on the few folders that matter, for every user of the PC: each browser
  profile (Chrome, Edge, Brave, Vivaldi, Opera, Firefox), the folder holding the browser's key, known wallet
  programs and wallet add-ons. Only the files directly in those folders are watched, not the browser's cache;
- Windows then records event 4663 each time a program reads one of them, and three rules judge the reader:
  `WIN-ACC-BROWSER` (86), `WIN-ACC-WALLET` (88) and `WIN-ACC-DECOY` (92). All three pause the program.

Readers that are fine: the browsers themselves, the wallet's own program, a signed program installed under
Program Files (a password manager, a backup tool, an antivirus), and the parts of Windows that open files
everywhere (search, Defender, backup, Explorer). Not the whole of `C:\Windows`: a Windows tool that malware
took over is still caught.

**Bait wallets.** The service also leaves two or three fake wallet files for programs that no longer exist
or that almost nobody uses (Armory, Bytecoin, Jaxx), only where no such folder existed. They contain random
bytes. No honest program has a reason to open them, so one that does is going through the PC looking for
wallets. If you install one of those programs for real, the bait is taken away.

Removing Pawlice removes the marks and the bait files and puts the audit setting back. A folder that already
carried audit marks of its own (a company PC) is left untouched. Limits: the watch needs the Security log
option; a program is noticed when it opens a file, so the first file is already read when the pause comes
(the upload has usually not happened yet); a stealer that takes the data out of the browser's memory instead
of its files is the business of the browser rules.

### Programs, scripts and browsers

- **Scripting languages** (`LANG-RECON`, `LANG-KILL`, `LANG-TOOLS`, `LANG-TEMPFILE`): Python, Node.js, Ruby,
  Perl, PHP, Java and similar doing what ordinary scripts rarely do: several look-around commands in a row,
  force-closing a browser or wallet, starting Windows tools that change how the PC starts or hide files, or
  running a disguised file from the temporary folder. For these, "Yes" stops the script itself (the tool it
  started has usually finished already), and "Always allow" remembers the command together with the script. The first two also apply to a program started from
  Downloads, Temp or Public, because stealers written in Python are usually packed into one `.exe`.
- **A browser under remote control** (`BROWSER-DEBUG`, `BROWSER-HIDDEN`): Chrome, Edge, Brave, Firefox...
  started with a remote-debugging option or an add-on loaded from a folder, more serious when the window is
  hidden or when a script tool or a program from a temporary folder started it. Developer and testing tools
  (Puppeteer, Playwright, Selenium, VS Code debugging) are recognised and left alone.
- **Getting around the lock on saved logins.** Recent browsers only unlock saved passwords and cookies for
  the browser itself, so stealers go through the browser. Four things are watched:
  - `BROWSER-COPY`: the browser started under remote control on a profile folder that sits in Temp, AppData,
    Public or Downloads instead of the real one (stealers copy the profile because the browser refuses remote
    control on the real one). 64 from a terminal, 88 when a script tool or a program from an unusual folder
    started it.
  - A browser **force-closed and then restarted under remote control** within two minutes: whichever of
    `BROWSER-DEBUG`, `BROWSER-HIDDEN` or `BROWSER-COPY` fires is raised to 92.
  - `BROWSER-STRANGER`: a program without a valid signature started from the browser's own install folder.
    Everything the browser puts there is signed by its maker, whatever its name.
  - `BROWSER-GHOST`: the browser started without a window, or far off the screen, with no remote-control
    switch at all, by a program from an unusual folder or by a Windows program that never starts browsers
    (stealers take over `MSBuild`, `RegAsm`, `grpconv`... and work from inside them). A terminal, a scheduled
    task, an installed program or a page printed to PDF stay silent.
  - `SYS-THREAD-BROWSER` (needs Sysmon): a program pushed code into the browser. Installed programs, the
    antivirus and the few parts of Windows that do this as part of their job are left alone; any other Windows
    program doing it is treated as taken over.

  When the program that started the browser that way runs from an unusual folder, **that program** is the one
  put on pause and stopped, together with the browser it started. A browser started by such a program also
  gets a look inside its memory (see [how it works](how-it-works.md)).
- **The lock on saved logins** (`BROWSER-LOCK-OFF`): the policy that switches off the browser's protection of
  saved passwords and cookies.
- **A download tool dressed as a browser** (`DL-FAKE-BROWSER`): `curl`, `wget` or PowerShell told to introduce
  itself to the site as Chrome or another browser. A low score alone (honest scripts do it too), higher when
  what was fetched is run at once.
- **Online services in a command** (`EXFIL-SITE`, `EXFIL-API`): a command that uses a chat webhook, a paste
  site, a quick tunnel, a crypto-network gateway, or the programming address of a service such as Slack,
  Notion or Google Sheets.

- **Windows' build tools as a launcher** (`LOL-MSBUILD` 78, pauses): MSBuild, RegAsm, InstallUtil and their
  like started on a file in AppData, Temp, ProgramData, Public or Downloads, or on a file that is not a project
  (`.cmd`, `.txt`...), unless a development tool started it. A renamed copy is recognised by the name written
  inside the file (`RENAMED-TOOL`). `LOL-FORFILES` (66) is the same idea for the `forfiles` tool.
- **Downloaded, then run** (`PS-DL-RUN` 56 to 86): one command fetches a program and starts it. Calm when
  nothing else is odd; higher when the address is a bare number or a free storage site, or when the program is
  started hidden or as administrator. Well-known publishers' addresses are left out.
- **A browser steered as a debugger** (`BROWSER-DEBUGGED` 90, pauses the starter): the service checks, during
  the first seconds, whether a browser that was started from an unusual folder has a debugger attached.
- **A hidden program folder** (`HIDE-PROGRAM` 46): `attrib +h` on a program folder.
- **Impostors inside `C:\Windows`** (`MASQ-SYS` 85): a program with the name of a Windows component is only
  genuine in System32 and a few other folders. `C:\Windows\Temp` or `SystemTemp` are as wrong as Downloads.

### Registry, folders and tasks (state watches)

Every few seconds the service compares a list of places with what it remembered: the Run and RunOnce keys,
the Startup folders, scheduled tasks, Winlogon, debugger hijacks, services, Defender and firewall settings,
User Account Control, Remote Desktop, the Run-box history, forced browser extensions, and more. The list is in
the table below (kind "watch"); `pawlice docs <ID>` prints the exact keys.

A key that does not exist is different from a key that cannot be read; a place seen for the first time is
learned silently.

### Inside the memory of new programs

A few seconds after a program starts from an [unusual folder](how-it-works.md#unusual-folders) (Downloads, Temp,
AppData, Documents, Pictures, Desktop, Public, the Recycle Bin, another computer...), or without a valid signature, the
service looks inside its memory for a second, hidden program or for code running from memory that is not a
file (`MEM-PROGRAM`, `MEM-THREAD`). It only reads, and it does not wait for another rule to fire. On by default;
details and limits in [how-it-works.md](how-it-works.md#looking-inside-a-programs-memory-windows).

### In your session (the agent)

- The clipboard: a command placed there by a web page (the "fake CAPTCHA" trick) is caught before you paste it.
  The "fake CAPTCHA" name is kept for commands that show bait to the person: a phrase such as "I am not a
  robot" or "Verification ID 4821" after a comment mark, in an `echo`, after a long run of spaces, or at the very
  end. A command that merely contains a word like "verify" is reported under a plainer name (`LURE-WORD`).
- Copied, then run: when a command that just ran is the text you copied from a browser a moment earlier, the
  alert says so and is shown more seriously (see [how-it-works.md](how-it-works.md)).
- The Downloads folder: programs disguised as documents, risky file types, and programs or archives that came
  from a site attackers like (free hosting such as `pages.dev`, a bare number, a throwaway ending). The site is
  read from the note the browser leaves next to the file (`Zone.Identifier`); a private window leaves none.

**Reading and copying an alert.** The bubble shows the first lines of each text. Rest the mouse on it and it
grows to show everything (the whole command, every extra line); move away and it shrinks back. The small
**Copy** button puts the complete alert in the clipboard as plain text, and the cat stays. In the notebook, an
opened entry shows the full text and has its own "Copy this" button. An alert keeps up to 1,500 characters
of the command or script it saw.

## What setup changes in Windows

All of it optional (Customize) and undone at uninstall:

- recording of program starts with their command line (audit policy "Process Creation" and
  `ProcessCreationIncludeCmdLine_Enabled`);
- PowerShell script block logging (`EnableScriptBlockLogging`);
- recording of who opens saved passwords and wallets (audit policy "File System", successes), plus the audit
  marks and bait files the service adds afterwards;
- Sysmon, if you ask for it. A Sysmon that was already there is not removed, and keeps the configuration
  setup gave it.

## Remedies on Windows

Stop a program and everything it started; remove a new registry value or put the old one back; move a file to
quarantine; switch off a scheduled task or a service; lock an account; empty the clipboard.

**Pause until you answer** (on by default): for the most serious alerts the program is frozen until
you say Yes or No, with no time limit. See [how-it-works.md](how-it-works.md#pause-until-you-answer).

- Windows freezes every thread of the program (the system call `NtSuspendProcess`), then of each program it started, parents first so that they cannot start anything new.
  Windows counts pauses, so a program held by two alerts needs both answered.
- Before freezing or continuing, the program's name is checked against its process number, because the system
  reuses numbers.
- `pawlice paused` shows what is frozen.
- `pawlice mode` shows the level (beginner, intermediate, expert); `pawlice mode expert` changes it.

## Limits specific to Windows

- The exe is not code-signed yet: SmartScreen warns on first run and Windows Defender may remove it. See
  "If Windows Defender removes it" in the main README.
- Without Sysmon, reading of the Windows password keeper's memory by a *program* is not seen; only commands
  that do it are. Reading of browser password files is seen through Windows' own file auditing (no Sysmon
  needed), when that option is on.
- The file watch, the Sysmon rules on libraries and on opened browsers, and the debugger check are new in this
  version and were tested with made-up events only, not against live malware.
- A command typed twice in a row in the Run box is reported once (Windows only reorders its history).
- A script (Python, Node.js...) that starts no other program and only reads files or talks to the internet
  leaves nothing for the script rules to see.
- Programs written in compiled languages (Go, Rust, C#...) cannot be recognised as "a script"; they are only
  covered by those rules when they run from Downloads, Temp or Public.

## Commands

```
pawlice.exe                 setup window
pawlice.exe demo 4          one sample alert (1-4 = his moods, 5 = a program put on pause)
pawlice.exe paused          programs frozen until you answer (optional feature)
pawlice.exe paused stop 1       stop a frozen program for good
pawlice.exe paused continue 1   let it continue where it was
pawlice.exe allow list      what he stays quiet about (add, edit, remove: see allow-list.md)
pawlice.exe debug 60        run the detections in this window for 60 s and print alerts
pawlice.exe notebook        what he has seen
pawlice.exe docs list       every detection          (output is printed in the terminal you started it from;
pawlice.exe docs CF-RUN     one detection in depth    add "| more" if the prompt comes back before the text)
pawlice.exe try "mshta https://example.invalid/x"
pawlice.exe rules new       start your own rules (administrator terminal)
```

## Every detection on Windows

Generated with `pawlice docs list windows md`. Details of one: `pawlice docs <ID>`.

| ID | Kind | Score | ATT&CK | What the cat says |
|---|---|---|---|---|
| `ACCT-ADMIN` | rule | 80 | T1098 | Someone was given administrator powers |
| `ACCT-BUILTIN-ON` | rule | 70 | T1078.001 | A hidden built-in account was switched on |
| `ACCT-NEW` | rule | 65 | T1136.001 | A new user account was created on this PC |
| `ACCT-PWRESET` | rule | 45 | T1098 | An account password was reset by someone else |
| `ACCT-RDPGROUP` | rule | 70 | T1098 | An account was allowed to connect remotely |
| `ACTIVE-SETUP` | watch | 15 | T1547.014 | A program was set to run once for every user |
| `APPCERT` | watch | 85 | T1546.009 | A component was set to load into every program |
| `APPINIT` | watch | 80 | T1546.010 | A component was set to load into every program |
| `AUDIT-OFF` | rule | 70 | T1562.002 | Windows' security recording was turned down |
| `AV-EXCL` | rule | 75 | T1562.001 | A blind spot was added to Windows Defender |
| `AV-OFF` | rule | 88 | T1562.001 | Something tried to turn off Windows Defender |
| `BITS-ODD` | rule | 65 | T1197 | A background download from an unusual place started |
| `BOOT-EXEC` | watch | 80 | T1547 | A program was set to run before Windows even starts |
| `BOOT-TAMPER` | rule | 80 | T1562.009 | Windows' start-up safety settings were changed |
| `BROWSER-COPY` | rule | 64 | T1185 | Your browser was started on a copy of your profile, under remote control |
| `BROWSER-CREDS` | rule | 82 | T1555.003 | Something is reading the passwords saved in your browser |
| `BROWSER-DEBUG` | rule | 62 | T1185 | Your browser was started with a remote control switched on |
| `BROWSER-DEBUGGED` | rule | 90 | T1185 | A program started your browser and is steering it from the inside |
| `BROWSER-GHOST` | rule | 80 | T1185 | A program started your browser where you cannot see it |
| `BROWSER-HIDDEN` | rule | 78 | T1185 | Your browser was started invisibly, under remote control |
| `BROWSER-LOCK-OFF` | watch | 85 | T1562.001 | The lock on your browser's saved logins was switched off |
| `BROWSER-STRANGER` | rule | 84 | T1036.005 | An unsigned program is running from inside your browser's own folder |
| `CF-LURE` | rule | 95 | T1204.004 | This is the fake "I'm not a robot" trick! |
| `CF-RUN` | rule | 72 | T1204.004 | A risky command was run from the Run box |
| `CLIP-CMD` | rule | 64 | T1204.004 | Careful with what you just copied |
| `CMD-AUTORUN` | watch | 70 | T1546 | A command was attached to every Command Prompt |
| `CRED-LSASS` | rule | 95 | T1003.001 | Someone is stealing passwords from Windows' memory! |
| `CRED-SAM` | rule | 95 | T1003.002 | Someone is copying the Windows password database! |
| `CRED-VAULT` | rule | 68 | T1555.004 | Something looked into the Windows password vault |
| `CURL-PIPE` | rule | 75 | T1105 | Something was downloaded and run in one go |
| `DEF-EXCLUSION` | rule | 75 | T1562.001 | A blind spot was added to Windows Defender |
| `DEF-FAILED` | rule | 95 | T1204 | Windows Defender found a threat but could not remove it |
| `DEF-FOUND` | rule | 82 | T1204 | Windows Defender caught something nasty |
| `DEF-POLICY` | watch | 90 | T1562.001 | Your antivirus was switched off in Windows' settings |
| `DEF-RT-OFF` | rule | 85 | T1562.001 | Your antivirus protection was switched off |
| `DEF-TAMPER` | rule | 65 | T1562.001 | Something tried to change your antivirus settings and was blocked |
| `DL-DOUBLE` | rule | 78 | T1036.007 | You downloaded a program disguised as a document |
| `DL-FAKE-BROWSER` | rule | 40 | T1036 | A download tool pretended to be a web browser |
| `DL-RISKY` | rule | 40 | T1204.002 | You downloaded a type of file attackers love |
| `DL-SOURCE` | rule | 65 | T1204.002 | You downloaded a file from a site attackers like |
| `DOUBLE-EXT` | rule | 80 | T1036.007 | A program disguised as a document was started |
| `EXFIL-API` | rule | 52 | T1102 | A command talks to an online service the way remote-control malware does |
| `EXFIL-SITE` | rule | 70 | T1567 | A command talks to a site often used to sneak data out |
| `EXFIL-TOOL` | rule | 65 | T1567.002 | A tool is copying lots of files to the cloud |
| `EXT-FORCE` | watch | 65 | T1176 | A browser extension was force-installed |
| `FW-OFF` | rule | 80 | T1562.004 | The Windows firewall was switched off |
| `FW-REG` | watch | 80 | T1562.004 | The Windows firewall was switched off |
| `HACKTOOL` | rule | 95 | T1588.002 | A known hacking tool was used on this PC |
| `HIDE-PROGRAM` | rule | 46 | T1564.001 | A program folder was made invisible |
| `HIST-CLEAR` | rule | 55 | T1070.003 | The command history was erased |
| `HOSTS` | watch | 55 | T1565.001 | Your PC's address book for websites was edited |
| `IFEO` | watch | 80 | T1546.012 | A program was rigged to launch something else |
| `ISO-MOUNT` | rule | 45 | T1553.005 | A disk image file was opened |
| `KEYLOG` | rule | 82 | T1056.001 | Something may be recording your keyboard |
| `LANG-KILL` | rule | 60 | T1489 | A script force-closed your browser or a chat or wallet app |
| `LANG-RECON` | rule | 68 | T1082 | A script is taking stock of your PC |
| `LANG-TEMPFILE` | rule | 60 | T1059 | A script was run from a disguised file in the temporary folder |
| `LANG-TOOLS` | rule | 58 | T1059 | A script started a Windows tool that scripts rarely need |
| `LOCKOUT` | watch | 80 | T1112 | A Windows repair tool was disabled |
| `LOG-104` | rule | 78 | T1070.001 | A Windows activity log was erased |
| `LOG-1102` | rule | 85 | T1070.001 | The Windows security log was just erased |
| `LOG-CLEAR` | rule | 85 | T1070.001 | Someone is erasing Windows' activity logs |
| `LOGON-BRUTE` | rule | 70 | T1110 | Someone is guessing passwords on this PC |
| `LOGON-RDP` | rule | 60 | T1021.001 | Someone signed in to this PC remotely |
| `LOGON-SCRIPT` | watch | 80 | T1037.001 | A script was set to run at every login |
| `LOL-BITS` | rule | 65 | T1197 | A background download was started by hand (BITS) |
| `LOL-CERTUTIL` | rule | 78 | T1105 | A Windows tool was used to download or unpack a hidden file (certutil) |
| `LOL-DEVTOOLS` | rule | 58 | T1218 | A developer tool was used to run something unusual |
| `LOL-FORFILES` | rule | 66 | T1202 | A program was launched in a roundabout way (forfiles) |
| `LOL-MSBUILD` | rule | 78 | T1127.001 | A Windows build tool was used to run hidden code |
| `LOL-MSHTA` | rule | 85 | T1218.005 | A Windows tool ran code from the internet (mshta) |
| `LOL-MSIEXEC` | rule | 78 | T1218.007 | A program was installed straight from the internet |
| `LOL-REGSVR32` | rule | 85 | T1218.010 | A Windows tool ran code from the internet (regsvr32) |
| `LOL-RUNDLL32` | rule | 72 | T1218.011 | A Windows tool was used in an unusual way (rundll32) |
| `LOL-WMIC` | rule | 62 | T1047 | A program was launched in a roundabout way (WMI) |
| `LSA-PKG` | watch | 85 | T1547.005 | A component was added to Windows' password handling |
| `LSA-PROT` | watch | 75 | T1562.001 | The lock on Windows' password keeper was removed |
| `LURE-WORD` | rule | 55 | T1204.004 | A command that fetches or hides things talks about a check or a verification |
| `MASQ-SYS` | rule | 85 | T1036.005 | An impostor is using the name of a Windows system program |
| `MEM-PROGRAM` | rule | 62 | T1620 | A program is carrying a second, hidden program in its memory |
| `MEM-THREAD` | rule | 70 | T1055 | A program is running code that was never a file on disk |
| `MIC-CAM` | rule | 60 | T1123 | A script is trying to use your microphone or camera |
| `MINER` | rule | 85 | T1496 | Your PC may be mining cryptocurrency for someone else |
| `NETSH-HELPER` | watch | 75 | T1546.007 | A component was plugged into a Windows network tool |
| `NEW-ADMIN` | rule | 72 | T1136.001 | A new user account or administrator was created by command |
| `OFFICE-CHILD` | rule | 90 | T1566.001 | A document just launched a command |
| `OFFICE-TEST` | watch | 85 | T1137.002 | A hidden add-on was attached to Microsoft Office |
| `PIPE-GETSYSTEM` | rule | 90 | T1134.001 | Something is trying to become the all-powerful SYSTEM user |
| `PORTPROXY` | rule | 62 | T1090 | Your PC was set up to relay network traffic |
| `PROXY` | watch | 50 | T1090 | Your internet traffic was redirected through a proxy |
| `PS-AMSI` | rule | 90 | T1562.001 | Something tried to blind your antivirus |
| `PS-CRADLE` | rule | 80 | T1059.001 | A command downloaded code from the internet and ran it right away |
| `PS-DL-RUN` | rule | 56 | T1105 | A script downloaded a program and started it right away |
| `PS-DOWNGRADE` | rule | 60 | T1562.010 | An old, unmonitored version of PowerShell was requested |
| `PS-ENC` | rule | 55 | T1027.010 | A scrambled PowerShell command just ran |
| `PS-HIDDEN-WEB` | rule | 70 | T1564.003 | A hidden PowerShell window is talking to the internet |
| `PS-INJECT` | rule | 78 | T1055 | A script is trying to inject code into memory |
| `PS-OBFUSC` | rule | 55 | T1027 | A deliberately unreadable script just ran |
| `PS-REFLECT` | rule | 65 | T1620 | A program was loaded straight from memory |
| `PSLOG-OFF` | watch | 65 | T1562.002 | PowerShell recording was switched off |
| `PW-SEARCH` | rule | 45 | T1552.001 | Something searched your files for passwords |
| `RANSOM-BACKUP` | rule | 96 | T1490 | Your backups are being deleted! |
| `RDP-ON` | watch | 65 | T1021.001 | Remote Desktop was turned on |
| `RECON` | rule | 50 | T1082 | Something is exploring your computer |
| `REMOTE-ADMIN` | watch | 65 | T1112 | Remote administration of this PC was unlocked |
| `REMOTE-ON` | rule | 65 | T1021 | Remote access to this PC was switched on by command |
| `RENAMED-TOOL` | rule | 82 | T1036.003 | A Windows tool is running under a fake name |
| `REVSHELL` | rule | 88 | T1059.001 | This looks like a remote-control backdoor |
| `RMM` | rule | 50 | T1219 | A remote-control program just started |
| `ROOT-CERT` | rule | 70 | T1553.004 | A new 'trusted authority' certificate was installed by command |
| `ROOT-CERT-REG` | watch | 65 | T1553.004 | A new 'trusted authority' certificate was installed |
| `RUN-KEY` | watch | 35 | T1547.001 | A program signed up to start with Windows |
| `RUN-ODDTOOL` | rule | 45 | T1204.004 | An unusual Windows tool was started from the Run box |
| `RUNKEY-CMD` | rule | 50 | T1547.001 | A command added a program to Windows start-up |
| `RUNMRU` | watch | varies |  |  |
| `SCREENSAVER` | watch | 60 | T1546.002 | Your screensaver was replaced by an unknown program |
| `SCREENSHOT` | rule | 55 | T1113 | A script took a picture of your screen |
| `SCRIPT-TEMP` | rule | 62 | T1059.005 | A script file was run from a suspicious folder |
| `SMARTSCREEN` | watch | 70 | T1562.001 | The download safety check was switched off |
| `SSH-PROXY` | rule | 75 | T1218 | A hidden command was smuggled through a trusted tool |
| `STARTUP-DIR` | watch | 40 | T1547.001 | Something was dropped in your Startup folder |
| `STARTUP-DROP` | rule | 55 | T1547.001 | A script put something in your Startup folder |
| `STICKY-SWAP` | rule | 92 | T1546.008 | A backdoor was planted on the login screen |
| `SVC-NEW` | rule | 45 | T1543.003 | A new background service was installed |
| `SVC-OFF` | watch | 85 | T1562.001 | A Windows protection service was disabled |
| `SYS-BROWSER-WRITE` | rule | 62 | T1055 | A program opened your browser's memory with the right to change it |
| `SYS-DLL-IMPOSTOR` | rule | 66 | T1574.001 | A program loaded a library that poses as a part of Windows |
| `SYS-DNS-DROP` | rule | 68 | T1102 | An unusual program contacted an online service attackers hide behind |
| `SYS-DNS-IPCHECK` | rule | 42 | T1016 | An unusual program asked the internet where this PC is |
| `SYS-DNS-LOL` | rule | 60 | T1071 | A command-line tool contacted a site attackers like |
| `SYS-DNS-MINER` | rule | 78 | T1496 | Your PC contacted a crypto-mining service |
| `SYS-DOUBLEEXT` | rule | 65 | T1036.007 | A program disguised as a document appeared |
| `SYS-DRIVER` | rule | 80 | T1068 | An unsigned driver was loaded into Windows |
| `SYS-DUMPFILE` | rule | 92 | T1003 | A copy of Windows' password store was written to disk |
| `SYS-LOLNET` | rule | 65 | T1218 | A Windows tool that shouldn't use the internet just did |
| `SYS-LSASS-READ` | rule | 90 | T1003.001 | A program is reading Windows' password memory |
| `SYS-LSASS-TOUCH` | rule | 58 | T1134.001 | An unusual program reached into Windows' password keeper |
| `SYS-PIPE` | rule | 90 | T1570 | The fingerprint of a known attack tool was seen |
| `SYS-RANSOMNOTE` | rule | 90 | T1486 | A ransom note may have been dropped on your PC |
| `SYS-STOPPED` | rule | 70 | T1562.001 | The Sysmon watchdog was stopped |
| `SYS-TAMPER` | rule | 78 | T1055.012 | A program was swapped for another one while starting |
| `SYS-THREAD` | rule | 72 | T1055 | A program injected code into another program |
| `SYS-THREAD-BROWSER` | rule | 86 | T1055 | A program pushed its own code into your browser |
| `SYS-THREAD-DESKTOP` | rule | 86 | T1055 | A program pushed its own code into the Windows desktop |
| `SYS-THREAD-LSASS` | rule | 95 | T1055 | A program injected code into Windows' password keeper |
| `SYS-THREAD-SCRIPT` | rule | 84 | T1055 | A script tool pushed code into another program |
| `SYS-WMI` | rule | 85 | T1546.003 | A hidden trigger was planted in Windows (WMI) |
| `TASK` | watch | 30 | T1053.005 | A new scheduled task was created |
| `TASK-SUS` | rule | 72 | T1053.005 | A suspicious scheduled task was created |
| `TUNNEL` | rule | 60 | T1572 | A tunnel to the internet was opened from your PC |
| `UAC-BYPASS` | rule | 85 | T1548.002 | Something is trying to get administrator rights without asking you |
| `UAC-HIJACK` | watch | 90 | T1548.002 | Something is trying to get administrator rights without asking you |
| `UAC-OFF` | watch | 80 | T1548.002 | The 'Do you want to allow this app?' protection was weakened |
| `USER-LOAD` | watch | 75 | T1547.001 | A program was hidden in an old start-up setting |
| `WDIGEST` | watch | 90 | T1003.001 | Windows was told to keep your password in plain text |
| `WIFI-PW` | rule | 62 | T1552.001 | Your saved Wi-Fi passwords were displayed |
| `WIN-ACC-BROWSER` | rule | 86 | T1555.003 | A program just opened the passwords saved in your web browser |
| `WIN-ACC-DECOY` | rule | 92 | T1005 | A program opened a bait wallet that I had left for thieves |
| `WIN-ACC-WALLET` | rule | 88 | T1005 | A program just opened your crypto wallet |
| `WINLOGON` | watch | 85 | T1547.004 | The Windows login sequence was modified |
| `WMI-PERSIST` | rule | 78 | T1546.003 | A hidden trigger was planted in Windows (WMI) |
| `WMI-SUB` | rule | 80 | T1546.003 | A hidden trigger was planted in Windows (WMI) |
| `WU-OFF` | watch | 50 | T1562 | Automatic Windows updates were turned off |
| `ZIP-RUN` | rule | 45 | T1204.002 | A program was run straight from inside a zip file |
