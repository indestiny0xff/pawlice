# Pawlice on Linux

Status: **tested** on Debian (systemd, X11 through XWayland). Other desktop distributions with systemd should
behave the same; reports are welcome.

Made for a personal desktop or laptop, not for a server.

## Install and remove

```
chmod +x pawlice-linux-amd64
sudo ./pawlice-linux-amd64 install
```

Everything is on by default. To leave parts out: `--no-commands`, `--no-startup`, `--no-settings`,
`--no-secrets`, `--no-ransom`, `--no-clipboard`, `--no-downloads`.

```
pawlice status            is he running, what is on
pawlice notebook          what he has seen
pawlice demo              his four moods
sudo pawlice uninstall    removes everything, including the bait files
```

| What | Where |
|---|---|
| Program | `/opt/pawlice/pawlice`, with a link in `/usr/local/bin/pawlice` |
| Notebook, settings, log, your rules | `/var/lib/pawlice/` (`alerts.jsonl`, `config.json`, `pawlice.log`, `rules.json`) |
| Files locked away on your request | `/var/lib/pawlice/quarantine/` (kept when you uninstall, if not empty) |
| Background patrol | systemd unit `/etc/systemd/system/pawlice.service`, runs as root |
| The cat | `/etc/xdg/autostart/pawlice.desktop` starts `pawlice agent` in your session at login |

## What it reads

Linux does not keep a log of program starts or of who opens which file. Tools that do (auditd) are rarely set
up on a home computer and differ between distributions. So on Linux Pawlice asks the kernel directly and
watches a list of files. It does not load a kernel module and does not use eBPF.

### Programs as they start

The kernel announces every program start to the service (the "process events connector", a netlink socket).
For each one the service reads the command line, the program path, the parent and the user from `/proc`.

- **Pipelines are rebuilt.** When a downloader feeds a shell through a pipe, the two programs have separate
  command lines and neither looks bad alone. The service follows the pipe between them and judges them as one
  text.
- If the kernel feed is not available (some containers), the service lists `/proc` five times a second instead.
  Inside WSL and containers, where the kernel announces program numbers from outside, the announcements are
  used as a signal to look at the list at once.
- A program that starts and ends within a few milliseconds can be missed by the fallback. The file-access
  watch below does not have that weakness.
- **Programs with no file** (started from a piece of memory, `NIX-MEMFD-EXEC`) and programs started from a
  folder anyone can write to or from the trash (`NIX-TMP-EXEC`) are reported; the list of folders is in
  [how-it-works.md](how-it-works.md#unusual-folders).
- **The chain of ancestors is kept** (parent, grandparent...), so rules can tell that something was started
  by a scripting language even through a shell.

Among the command rules: a scripting language (Python, Node.js, Ruby, Perl...) running a hidden or disguised
file from `/tmp` (`NIX-LANG-TEMPFILE`) or starting a tool that captures the screen, reads the clipboard or
opens saved passwords (`NIX-LANG-TOOLS`); a browser started under remote control (`BROWSER-DEBUG`,
`BROWSER-HIDDEN`); a command using a chat webhook, a quick tunnel, a crypto-network gateway or the programming
address of an online service (`NIX-EXFIL-SITE`, `NIX-EXFIL-API`); a download tool told to introduce itself as
a browser (`NIX-DL-FAKE-BROWSER`, a low score unless what it fetched is run at once). The fake "I'm not a robot" name
(`NIX-CF-LURE`) is kept for commands that show bait to the person; a command that only mentions a word like
"captcha" is reported as `NIX-LURE-WORD`.

### Who opens files that hold secrets

This is what catches password stealers. Using the kernel's file-access notifications (fanotify), the service
is told when a program opens:

- the saved passwords and cookies of Firefox, Chrome, Chromium, Brave, Edge, Vivaldi, Opera, LibreWolf, Zen
  (also their Snap and Flatpak locations);
- the GNOME keyring and KDE wallet files;
- private SSH keys in `~/.ssh`;
- crypto wallets (Electrum, Bitcoin Core, Exodus, Atomic, Ethereum keystore, Monero, Sparrow, Wasabi).

The kernel holds the program for an instant while Pawlice notes who it is, then always lets it continue:
Pawlice warns, it does not block. The browser itself, backup tools, file managers, `ssh` and password managers
are on an allow-list, shown by `pawlice docs ACC-BROWSER`.

### Things set to start by themselves, accounts and settings (state watches)

Files and folders compared with what was remembered: desktop autostart entries, systemd units and timers
(system and user), cron tables, `rc.local`, shell start-up files (`.bashrc`, `.profile`, `.zshrc`, ...),
`authorized_keys`, `sudoers`, `/etc/passwd`, `/etc/ld.so.preload`, `/etc/hosts`, kernel modules loaded at
boot. Exact paths: the table below and `pawlice docs <ID>`.

A new line or file is judged by what it would run, so an ordinary program added to autostart only goes in the
notebook, while a line that downloads and runs something makes the cat angry.

### Ransomware signs

- **Bait files.** A hidden file named `.pawlice-bait.docx` is placed in your home folder, Documents, Desktop
  and Pictures. Nothing honest ever changes it. If it is modified, renamed or deleted, something is rewriting
  your files: furious cat, and he offers to stop the program that did it.
- **Mass renames.** Ten or more files getting the same new, unknown extension in one folder.
- **Ransom notes.** A new file whose name looks like a note left by ransomware.

### In your session (the agent)

- The clipboard (needs `xclip` or `xsel` on X11, `wl-clipboard` on Wayland).
- The Downloads folder: the file's name and, when the browser noted it, the site it came from (`DL-SOURCE`).
  Chrome, Chromium, Brave and Edge note it (`user.xdg.origin.url`); Firefox does not, so for Firefox downloads
  only the name is judged.

## The cat window

Drawn by Pawlice itself and shown as a small always-on-top window with see-through corners, through X11 (also
under Wayland sessions, through XWayland). If no X11 display can be reached, it falls back to a `zenity` or
`kdialog` dialog, then to a desktop notification.

## Remedies on Linux

Stop a program and everything it started (programs the system needs are never stopped); move a file to
quarantine; take one line out of a config file (the file as it was is kept next to it with `.before`); lock a
new account; empty the clipboard.

**Pause until you answer** (on by default; `--no-pause` at install switches it off): for the most serious alerts the program is frozen until
you say Yes or No, with no time limit. See [how-it-works.md](how-it-works.md#pause-until-you-answer).

- The program and each program it started get the stop signal (`SIGSTOP`), which a program cannot refuse or catch, parents first; "No" sends `SIGCONT`.
  A program held by two alerts continues only when both are answered.
- Before freezing or continuing, the program's name is checked against its process number, because the system
  reuses numbers.
- `pawlice paused` shows what is frozen.
- `pawlice mode` shows the level (beginner, intermediate, expert); `pawlice mode expert` changes it.

## Limits specific to Linux

- Needs root for the patrol (kernel feeds, files of all users) and a kernel with the usual desktop options
  (process events, fanotify): all mainstream distributions have them.
- No network inspection, no file scanning.
- Programs confined in Snap or Flatpak sandboxes are seen starting, but what happens inside the sandbox is
  partly hidden.
- Only systemd is supported for the background patrol.

## Every detection on Linux

Generated with `pawlice docs list linux md`. Details of one: `pawlice docs <ID>`.

| ID | Kind | Score | ATT&CK | What the cat says |
|---|---|---|---|---|
| `ACC-BROWSER` | rule | 86 | T1555.003 | A program just opened the passwords saved in your web browser |
| `ACC-KEYRING` | rule | 78 | T1555 | A program just opened your password keyring |
| `ACC-SSHKEY` | rule | 45 | T1552.004 | An unusual program read your private SSH keys |
| `ACC-WALLET` | rule | 88 | T1005 | A program just opened your crypto wallet |
| `BROWSER-DEBUG` | rule | 62 | T1185 | Your browser was started with a remote control switched on |
| `BROWSER-HIDDEN` | rule | 78 | T1185 | Your browser was started invisibly, under remote control |
| `DL-NIX-DOUBLE` | rule | 80 | T1036.007 | You downloaded a program disguised as a document |
| `DL-NIX-RISKY` | rule | 42 | T1204.002 | You downloaded a type of file attackers love |
| `DL-SOURCE` | rule | 65 | T1204.002 | You downloaded a file from a site attackers like |
| `LNX-AUTOSTART` | watch | 32 | T1547.013 | A program was set to open at every login |
| `LNX-AUTOSTART-CMD` | rule | 68 | T1547.013 | A command is making a program start at every login |
| `LNX-CLIP-GRAB` | rule | 60 | T1115 | A script is watching what you copy |
| `LNX-CRON` | watch | 32 | T1053.003 | A task was scheduled to run by itself |
| `LNX-CRON-DIR` | watch | 35 | T1053.003 | A task was scheduled to run by itself |
| `LNX-KEYRING-CMD` | rule | 70 | T1555 | A command is reading your saved passwords |
| `LNX-KMOD` | rule | 78 | T1547.006 | A piece of code is being loaded into the heart of the system |
| `LNX-MODLOAD` | watch | 55 | T1547.006 | Code was set to load into the heart of the system at boot |
| `LNX-NEWUSER` | rule | 70 | T1136.001 | A new user account is being created on this computer |
| `LNX-PASSWD` | watch | varies | T1136.001 | A new user account appeared on this computer |
| `LNX-PRELOAD` | watch | 90 | T1574.006 | Something now slips its code into every program |
| `LNX-PW-PROMPT` | rule | 58 | T1056.002 | A script is asking for your password in a pop-up |
| `LNX-RCLOCAL` | watch | 45 | T1037.004 | A command was added to the computer's boot script |
| `LNX-SYSTEMD` | watch | 30 | T1543.002 | A new background service was installed |
| `LNX-SYSTEMD-CMD` | rule | 70 | T1543.002 | A command is installing something that starts by itself |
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
