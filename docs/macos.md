# Pawlice on macOS

Status: **not tested yet.** The Mac version is built from the same code and its rules pass the automated
tests, but it has not been run on a real Mac. Expect rough edges; reports are very welcome.

macOS is not "Linux with another look": the places where things start by themselves, where passwords are
kept, and what the system lets a program see are all different. This page says what the Mac version does and
where it is weaker than the others.

## Install and remove

```
chmod +x pawlice-darwin-arm64        (Apple chips; pawlice-darwin-amd64 for Intel Macs)
sudo ./pawlice-darwin-arm64 install
```

The program is not signed or notarized by Apple, so a copy downloaded with a browser is blocked by Gatekeeper
at first. Allow it in *System Settings > Privacy & Security* ("Open Anyway"), or build it yourself.

Same options and commands as on Linux (`--no-commands`, `--no-startup`, ..., `pawlice status`,
`pawlice notebook`, `pawlice demo`, `sudo pawlice uninstall`).

| What | Where |
|---|---|
| Program | `/usr/local/pawlice/pawlice`, with a link in `/usr/local/bin/pawlice` |
| Notebook, settings, log, your rules | `/Library/Application Support/Pawlice/` |
| Background patrol | `/Library/LaunchDaemons/com.pawlice.service.plist`, runs as root |
| The cat | `/Library/LaunchAgents/com.pawlice.agent.plist` starts `pawlice agent` in your session at login |

## What it reads

Apple's own way to watch program starts and file access (Endpoint Security) is reserved for programs signed
with a special permission from Apple, which Pawlice does not have. So the Mac version uses what any program
may do.

### Programs as they start

The service asks the system for the list of running programs four times a second and judges each new one by
its command line. Programs started together as a pipeline are grouped and judged as one text.

Consequence: a program that starts and ends in less than a quarter of a second can be missed. The state
watches below do not depend on timing.

The chain of ancestors (parent, grandparent...) is kept, so rules can tell that something was started by a
scripting language even through a shell. The rules about scripting languages (`NIX-LANG-TEMPFILE`,
`NIX-LANG-TOOLS`), browsers under remote control (`BROWSER-DEBUG`, `BROWSER-HIDDEN`) and online services in a
command (`NIX-EXFIL-SITE`, `NIX-EXFIL-API`, `NIX-DL-FAKE-BROWSER`) are the same as on Linux. Like everything on this page, they have
not been run on a real Mac yet.

### Things set to start by themselves and settings (state watches)

- `~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons`: the usual way for Mac malware to
  come back after a restart;
- cron tables, the `periodic` folders, old-style StartupItems, emond rules;
- login window plug-ins in `/Library/Security/SecurityAgentPlugins`;
- shell start-up files (`.zshrc`, `.zprofile`, `.bash_profile`, ...), `authorized_keys`, `sudoers`,
  `/etc/hosts`.

A new entry is judged by what it would run.

### Mac-specific command rules

Written for the stealers that target Macs:

- a fake password window made with a script (the way most Mac stealers get your password);
- a script checking whether a typed password is the right one;
- the login keychain being dumped or copied from the command line;
- the "downloaded from the internet" mark being removed from a file so that it runs without a warning;
- the privacy permissions database being edited;
- a program being placed in a staging folder and launched, remote login or screen sharing being switched on,
  a new administrator, silent screen captures, scripts that download and run code.

### Ransomware signs

Bait files, mass renames and ransom notes, as on Linux, checked by looking at the folders every few seconds.
The program responsible cannot be named on macOS, so the cat warns but cannot offer to stop it.

### In your session (the agent)

The clipboard (`pbpaste`) and the Downloads folder (the file's name and the site it came from, read from the
"where from" note macOS keeps with each download).

## What the Mac version does not do

- **It cannot see which program opens a file.** The "a program just opened your browser passwords / wallet /
  keys" detections of Linux do not exist on macOS. Password theft is caught through the command rules above,
  not at the file.
- macOS privacy protection may stop the service from reading some folders (Desktop, Documents, Downloads)
  until you give `pawlice` *Full Disk Access* in *System Settings > Privacy & Security*. Without it the
  ransomware watch and the Downloads check may see nothing.

## The cat window

A standard macOS dialog with the cat's picture, the explanation and Yes / No / Always allow buttons (shown
through `osascript`). "Always allow" is never the default button. It is simpler than the drawn window of Windows and Linux.

## Remedies on macOS

Stop a program and everything it started; move a file (for example a new LaunchAgent) to quarantine; take one
line out of a config file (a copy is kept); empty the clipboard.

**Pause until you answer** (on by default; `--no-pause` at install switches it off): for the most serious alerts the program is frozen until
you say Yes or No, with no time limit. See [how-it-works.md](how-it-works.md#pause-until-you-answer).

- The program and each program it started get the stop signal (`SIGSTOP`), which a program cannot refuse or catch, parents first; "No" sends `SIGCONT`. Not tried on a real Mac yet.
- Before freezing or continuing, the program's name is checked against its process number, because the system
  reuses numbers.
- `pawlice paused` shows what is frozen.
- `pawlice mode` shows the level (beginner, intermediate, expert); `pawlice mode expert` changes it.

## Every detection on macOS

Generated with `pawlice docs list mac md`. Details of one: `pawlice docs <ID>`.

| ID | Kind | Score | ATT&CK | What the cat says |
|---|---|---|---|---|
| `BROWSER-DEBUG` | rule | 62 | T1185 | Your browser was started with a remote control switched on |
| `BROWSER-HIDDEN` | rule | 78 | T1185 | Your browser was started invisibly, under remote control |
| `DL-NIX-DOUBLE` | rule | 80 | T1036.007 | You downloaded a program disguised as a document |
| `DL-NIX-RISKY` | rule | 42 | T1204.002 | You downloaded a type of file attackers love |
| `DL-SOURCE` | rule | 65 | T1204.002 | You downloaded a file from a site attackers like |
| `MAC-AUTHPLUGIN` | watch | 75 | T1547.002 | Something plugged itself into the Mac's login window |
| `MAC-CRON` | watch | 40 | T1053.003 | A task was scheduled to run by itself |
| `MAC-DSCL-AUTH` | rule | 82 | T1110 | A script is checking whether a stolen password works |
| `MAC-KEYCHAIN` | rule | 90 | T1555.001 | Something is emptying your Mac's password keychain |
| `MAC-LAUNCH-CMD` | rule | 72 | T1543.001 | A command is installing something that starts by itself |
| `MAC-LAUNCHAGENT` | watch | 32 | T1543.001 | A program was set to start at every login |
| `MAC-LAUNCHDAEMON` | watch | 38 | T1543.004 | A new background service with full power was installed |
| `MAC-NEWADMIN` | rule | 78 | T1136.001 | A new account is being created on this Mac |
| `MAC-OSA-NET` | rule | 78 | T1059.002 | An invisible script downloaded and ran something |
| `MAC-PERIODIC` | watch | 55 | T1053 | A script was planted in an old, forgotten start-up place |
| `MAC-PW-PROMPT` | rule | 90 | T1056.002 | A fake window is asking for your Mac password! |
| `MAC-QUARANTINE` | rule | 68 | T1553.001 | The 'downloaded from the internet' safety tag was removed from a file |
| `MAC-REMOTE` | rule | 76 | T1021 | Remote access to this Mac is being switched on |
| `MAC-SCREEN` | rule | 55 | T1113 | A script silently took a picture of your screen |
| `MAC-STAGING` | rule | 66 | T1560.001 | Your files are being packed up in a hidden corner |
| `MAC-TCC` | rule | 86 | T1548.006 | Something is tampering with your privacy permissions |
| `NIX-B64-SH` | rule | 80 | T1027 | A hidden command was decoded and run |
| `NIX-BACKUP-DEL` | rule | 88 | T1490 | Your backups and restore points are being deleted |
| `NIX-BROWSER-CREDS` | rule | 84 | T1555.003 | A command is touching the passwords saved in your web browser |
| `NIX-CF-LURE` | rule | 95 | T1204.004 | This is the fake "I'm not a robot" trick! |
| `NIX-CLOUD-CREDS` | rule | 70 | T1552.001 | A command is copying access keys stored on this computer |
| `NIX-CRED-TOOL` | rule | 90 | T1003 | A password-stealing tool was started |
| `NIX-CRON-NET` | rule | 80 | T1053.003 | A command is planting a task that downloads and runs things by itself |
| `NIX-DISABLE-SEC` | rule | 82 | T1562.001 | A protection of this computer is being switched off |
| `NIX-DL-CHAIN` | rule | 78 | T1105 | A program was downloaded, made runnable and started in one go |
| `NIX-DL-FAKE-BROWSER` | rule | 40 | T1036 | A download tool pretended to be a web browser |
| `NIX-EXFIL-API` | rule | 52 | T1102 | A command talks to an online service the way remote-control malware does |
| `NIX-EXFIL-SITE` | rule | 70 | T1567 | A command talks to a site often used to sneak data out |
| `NIX-EXFIL-UPLOAD` | rule | 74 | T1048 | A command is uploading your private files to the internet |
| `NIX-HISTORY` | rule | 55 | T1070.003 | The list of typed commands was erased |
| `NIX-HOSTS` | watch | 50 | T1565.001 | The address book of this computer was changed |
| `NIX-KEYLOG` | rule | 80 | T1056.001 | Something may be recording what you type |
| `NIX-LANG-TEMPFILE` | rule | 60 | T1059 | A script was run from a disguised file in the temporary folder |
| `NIX-LANG-TOOLS` | rule | 60 | T1059 | A script used a tool that looks at your screen, clipboard or saved passwords |
| `NIX-LOG-CLEAR` | rule | 85 | T1070.002 | Someone is erasing this computer's activity journals |
| `NIX-LURE-WORD` | rule | 55 | T1204.004 | A command that fetches things talks about a check or a verification |
| `NIX-MASQ` | rule | 82 | T1036.005 | A program is pretending to be part of the system |
| `NIX-MEMFD-EXEC` | rule | 82 | T1620 | A program is running straight from memory, without any file |
| `NIX-MINER` | rule | 85 | T1496 | A crypto-mining program is running |
| `NIX-PIPE-IP` | rule | 82 | T1059.004 | A command downloaded a program from a bare number address and ran it |
| `NIX-PIPE-SH` | rule | 55 | T1059.004 | A command downloaded a script and ran it right away |
| `NIX-PRELOAD` | rule | 86 | T1574.006 | Something is slipping its code into every program on this computer |
| `NIX-PY-OBF` | rule | 72 | T1027 | A scrambled program was run through Python or Perl |
| `NIX-RANSOM-CMD` | rule | 94 | T1486 | Something is locking your files with a secret code |
| `NIX-REVSHELL` | rule | 92 | T1059.004 | Someone may be taking remote control of this computer |
| `NIX-ROOT-CERT` | rule | 70 | T1553.004 | A new 'trust everything from me' certificate is being installed |
| `NIX-SHADOW` | rule | 86 | T1003.008 | A command is copying this computer's password file |
| `NIX-SHELLRC` | watch | 5 | T1546.004 | Something hooked itself into every terminal you open |
| `NIX-SHELLRC-CMD` | rule | 72 | T1546.004 | A command is hooking itself into every terminal you open |
| `NIX-SSH-BACKDOOR` | rule | 84 | T1098.004 | A command is giving someone a key to log into this computer |
| `NIX-SSH-KEY` | watch | 62 | T1098.004 | Someone was given a key to log into this computer |
| `NIX-SSH-KEYS` | rule | 72 | T1552.004 | A command is copying your private SSH keys |
| `NIX-SUDOERS` | watch | varies | T1548.003 | The rules about who is administrator were changed |
| `NIX-SUDOERS-CMD` | rule | 86 | T1548.003 | Someone is giving themselves full power without a password |
| `NIX-SUID` | rule | 85 | T1548.001 | A command is creating a permanent shortcut to full power |
| `NIX-TMP-EXEC` | rule | 55 | T1204.002 | A program was started from a temporary folder |
| `NIX-TUNNEL` | rule | 60 | T1572 | A tunnel to the internet was opened from this computer |
| `NIX-WALLET` | rule | 88 | T1005 | A command is touching a crypto wallet |
| `NIX-WIPE` | rule | 96 | T1485 | Something is erasing this computer's disk |
| `RANSOM-BURST` | rule | 95 | T1486 | Many of your files are being renamed at once! |
| `RANSOM-CANARY` | rule | 97 | T1486 | Something is destroying your files right now! |
| `RANSOM-NOTE` | rule | 90 | T1486 | A ransom note may have been dropped on your computer |
