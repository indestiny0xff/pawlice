# Pawlice

A police cat for your home computer. Windows, Linux and macOS.

Home computers usually have one guard: the antivirus. Pawlice adds a second one. **Officer Whiskers** watches
how programs behave (what starts, what makes itself come back at every login, who reads your saved passwords,
what happens to your documents) and pops up in the corner of the screen when something looks wrong. He explains
it in plain words, and the angrier he looks, the more serious it is.

![The four moods](assets/preview/moods.png)

- **No security knowledge needed.** Every alert says what happened, why it matters and what to do.
- **One question, Yes or No.** When he can fix it (stop the program, undo the change, lock the file away), he
  asks "Want me to stop it?". He never stops or changes anything on his own. A third button, **Always allow**, tells him it is fine
  for good.
- **Nothing leaves the computer.** No cloud, no account, no telemetry.
- **One file.** The same program is the installer, the background patrol and the cat.
- **Made for personal desktops and laptops**, not for servers or company networks.

**Pause until you answer.** For the most serious alerts (furious cat, ransomware, password theft) he freezes
the program until you say Yes or No, with no time limit. A frozen program cannot do anything, and nothing is
lost if you answer No. It is the one thing he does before your answer. `pawlice paused` shows what is frozen.
Switch it off in `pawlice setup custom` on Windows, or with `sudo pawlice install --no-pause` on Linux and macOS.
See [docs/how-it-works.md](docs/how-it-works.md#pause-until-you-answer).

**A look inside memory (Windows).** A few seconds after a program starts from an unusual folder (Downloads,
Temp, AppData, Documents, Pictures, Desktop, the Recycle Bin...), or without a valid signature, he looks inside its memory for a second program hidden there. That catches malware
whose file looks ordinary and which leaves no other trace.
See [docs/how-it-works.md](docs/how-it-works.md#looking-inside-a-programs-memory-windows).

| System | Status | Details |
|---|---|---|
| Windows 10 / 11 | tested | [docs/windows.md](docs/windows.md) |
| Linux (systemd desktop) | tested on Debian | [docs/linux.md](docs/linux.md) |
| macOS | **not tested yet**: it builds and its rules pass the automated tests, but it has not been run on a real Mac | [docs/macos.md](docs/macos.md) |

The three systems do not work the same way inside. On Windows Pawlice reads the event logs and the registry.
Linux and macOS keep no such logs on a home computer, so there it watches programs and files directly.

## Install

### Windows

Double-click `pawlice.exe`.

- **Quick install** turns everything on, at the beginner level (he pops up only for the most serious alerts).
- **Customize** lets you choose what he watches (Run box, start-up programs, Windows safety settings, security
  logs, PowerShell, Defender, Sysmon, clipboard, downloads) and which extra Windows recording to switch on
  (process creation with command line, PowerShell script blocks, Sysmon), and the level (beginner, intermediate,
  expert).

Windows asks for administrator permission once. Uninstall from *Settings > Apps*, or from the cat icon next to
the clock; the Windows settings changed by setup are put back.

Try it without installing: `pawlice.exe demo` shows the four moods.

### Linux

```
chmod +x pawlice-linux-amd64
sudo ./pawlice-linux-amd64 install
```

(`pawlice-linux-arm64` for ARM computers.) Everything is on by default; `--no-clipboard`, `--no-ransom` and
similar options leave parts out. Then `pawlice status`, `pawlice notebook`, `pawlice demo`, and
`sudo pawlice uninstall` to remove everything.

### macOS (not tested yet)

```
chmod +x pawlice-darwin-arm64
sudo ./pawlice-darwin-arm64 install
```

(`pawlice-darwin-amd64` for Intel Macs.) The program is not signed by Apple: see [docs/macos.md](docs/macos.md)
for what that means and for what the Mac version cannot do.

### If Windows Defender removes it

Pawlice is new and not code-signed yet. Windows Defender can mistake it for a threat (it shows a name like
`Trojan:Win32/Wacatac.B!ml`, where `!ml` means "an automatic guess") and delete it, sometimes hours after the
install. Until the program is signed, tell Defender to leave Pawlice's folder alone **before** installing:

1. Open **Windows Security** (Start menu, type "Windows Security").
2. Go to **Virus & threat protection**, then **Manage settings**.
3. Scroll down to **Exclusions** and click **Add or remove exclusions**.
4. Click **Add an exclusion**, choose **Folder**, and enter `C:\Program Files\Pawlice`.

Or, in a PowerShell window opened as administrator:

```powershell
Add-MpPreference -ExclusionPath "C:\Program Files\Pawlice"
```

Then install Pawlice. If Defender already removed it, add the exclusion and install again.

An exclusion means Defender no longer checks that one folder, so only add it for a copy of Pawlice you
downloaded from this page or built yourself. To undo it, remove the folder from the same Exclusions list.

## What he detects

Each detection has a 0-100 score and a [MITRE ATT&CK](https://attack.mitre.org/) technique. About 145 on
Windows, 70 on Linux, 65 on macOS.

| Family | Windows | Linux | macOS |
|---|---|---|---|
| Fake CAPTCHA / "paste this command" | Run box, Explorer address bar, clipboard, and "copied from a web page, then run" | commands pasted in a terminal, clipboard | same, plus fake password windows |
| Download and run | PowerShell, mshta, certutil, bitsadmin, ... | a downloader feeding a shell (the pipeline is rebuilt), encoded commands | same |
| Coming back at every start | Run keys, Startup folder, tasks, services, Winlogon, WMI | autostart entries, systemd units and timers, cron, shell start-up files | LaunchAgents, LaunchDaemons, cron, login plug-ins |
| Password and wallet theft | password store dumps, browser files, Wi-Fi keys, browser put under remote control, browser's login lock switched off | **which program opens** browser passwords, keyrings, SSH keys, wallets | keychain dumps, fake password prompts, browser and wallet files read from commands |
| Ransomware | shadow copies and backups deleted, ransom notes | bait files, mass renames, ransom notes, backups deleted | bait files, mass renames, ransom notes |
| Defences switched off | Defender, firewall, UAC, logs wiped | firewall and protections stopped, logs wiped, history hidden | download warning removed, privacy permissions edited |
| Accounts and remote access | new accounts and administrators, remote desktop | new accounts, new login keys, sudo rules | new administrators, remote login, screen sharing |
| Other | miners, tunnels, impostor system programs, disguised downloads, downloads from sites attackers like | miners, tunnels, remote shells, programs run from temporary folders, disguised downloads | same |
| Scripts and online services | Python, Node.js and other script languages doing unusual things; unusual programs contacting Telegram, Discord, paste sites, crypto networks | script languages running disguised files or grabbing the screen, clipboard or passwords; commands using those services | same as Linux |

Score to mood: below 30 only goes in the notebook, 30-49 calm, 50-69 suspicious, 70-89 angry, 90+ furious.

## Three levels: beginner, intermediate, expert

How often he pops up is your choice. The rules, the notebook and the pausing of very dangerous programs are
the same at every level; a level only decides what interrupts you.

| Level | He pops up for | Good for |
|---|---|---|
| **Beginner** (default) | what he puts on pause (password stealers, ransomware, fake CAPTCHA commands...) and anything scoring 90 or more | someone who wants protection without questions about scheduled tasks or start-up entries |
| **Intermediate** | the above, plus every alert scoring 70 or more | someone who wants to hear about serious things even when nothing is frozen |
| **Expert** | everything from 30 up | someone who wants to see it all |

Choose it on the *Customize* page (Windows) or with `--beginner`, `--intermediate`, `--expert` at install
(Linux, macOS). Change it later with `pawlice mode expert`. An installation made before levels existed stays
on expert.

## How it does against real infostealers

Infostealers are programs that steal what is saved on a PC: passwords, login cookies, crypto wallets.
A paper benchmark: the behaviour described in 25 public reports on recent infostealers was replayed
through the rule engine. No malware was run, so read it as an indication, not a guarantee.

| Outcome | Reports | Which |
|---|---|---|
| **Frozen** until you answer | 19 | Vidar 2.0, EKZ, AuraStealer, VodkaStealer, STX RAT, Katz, Evelyn, Warden, REVSTEALER, Amatera, Gremlin, W1K, RedLine, LTX, Raccoon v2, Stealc, WA Extractor, Banshee (macOS), AMOS (macOS) |
| **Cat shows**, nothing frozen | 2 | CASTLESTEALER, Lumma |
| **Essentially unseen** | 0 | |
| Could not be judged | 4 | Snake, RisePro, Rhadamanthys, AppleProcessHub |

Version 1.0.0 froze 9 of them and did not see 6. The ten that moved rely on rules written afterwards to close
those gaps: on Windows he now notes **which program opens your saved passwords, cookies and crypto wallets**
(and leaves a few bait wallets for thieves), adds up **several small warnings from the same program**, and
watches for code pushed into the desktop, Windows' build tools used as launchers, and libraries posing as
parts of Windows. Those rules were tested with made-up events and checked for false alarms on an ordinary PC;
they have not met live malware yet.

Still weak: a stealer that takes everything from the memory of the browser that is already running, and a
validly signed program installed in Program Files. Details, method and limits: [docs/benchmark.md](docs/benchmark.md).

## Understand a rule, write your own

Every copy of Pawlice can explain itself:

```
pawlice docs list             every detection of this system, with its score
pawlice docs NIX-PIPE-SH      one detection in depth: where it looks, the exact pattern, the exceptions,
                              what the cat says and what he offers
pawlice try "a command line"  which rules recognise this text (it is only read, never run)
```

And you can add rules of your own, in one small file that only an administrator can change:

```
pawlice rules new             create the file with an example
pawlice rules check           check it
```

## "Always allow"

When he warns about something you know is fine, click **Always allow** instead of Yes or No. He remembers the
narrowest thing that fits the warning (this program started by that one, this exact command, this exact
start-up entry), tells you exactly what he will stay quiet about, and keeps watching everything else.

```
pawlice allow list                                   what is allowed
pawlice allow add NIX-TMP-EXEC --program mytool      add an exception by hand (lasts 5 years)
pawlice allow add NIX-TMP-EXEC --program mytool +30d same, for 30 days (+5y +6M +2w +30d +12h +45m +90s +forever)
pawlice allow add TASK --pattern "Backup-\d+"        anything that fits a pattern (regular expression), for that rule
pawlice allow edit 2 --parent explorer +1y           change one in place (it keeps its number)
pawlice allow remove 2                               take one back
pawlice rules off NIX-HISTORY                        switch a whole rule off (on again: rules on)
```

More in the [docs](docs/README.md) folder: [how it works](docs/how-it-works.md),
[rules and scores](docs/rules.md), [your own rules](docs/custom-rules.md),
[the allow list](docs/allow-list.md), and one page per system.

## Build

Needs Go 1.24+. No C compiler. Every system can be built from any system.

```powershell
.\build.ps1 -Test -All     # runs the rule tests, then builds build\pawlice.exe and the Linux and macOS programs
```

Without the script: `go build .` on the system you are on, or for another one
`CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o pawlice-linux-amd64 .`

Useful while developing:

```
pawlice demo 4        show one sample alert (1-4 = his moods, 5 = a program put on pause), no install needed
pawlice debug 60      run the detections in the foreground for 60 s and print alerts
pawlice render out    draw the cat and sample alerts to PNG files
```

## Limits

- It warns, and fixes only when you say Yes. It is not an antivirus and does not replace one.
- Detection happens seconds after the fact: a fast command may have finished before you answer.
- Windows: the exe is not code-signed, so SmartScreen warns on first run and Windows Defender may remove it
  (see "If Windows Defender removes it" above).
- macOS: not tested yet, not signed by Apple, and it cannot see which program opens a file.
