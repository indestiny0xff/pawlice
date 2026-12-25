# Pawlice

A police cat for your Windows PC.

Home computers usually have one guard: the antivirus. Pawlice adds a second one. **Officer Whiskers** reads
what Windows already writes down (event logs, registry, a few folders) and pops up in the corner of the screen
when something behaves strangely. He explains it in plain words, and the angrier he looks, the more serious it is.

![The four moods](assets/preview/moods.png)

- **No security knowledge needed.** Every alert says what happened, why it matters and what to do.
- **One question, Yes or No.** When he can fix it (stop the program, undo the registry change, switch off the
  task or service, lock the file away), he asks "Want me to stop it?". He never acts on his own.
- **Nothing leaves the PC.** No cloud, no account, no telemetry.
- **One file.** `pawlice.exe` is the installer, the background service and the cat.

## Install

Double-click `pawlice.exe`.

- **Quick install** turns everything on.
- **Customize** lets you choose what he watches (Run box, start-up programs, Windows safety settings, security
  logs, PowerShell, Defender, Sysmon, clipboard, downloads) and which extra Windows recording to switch on
  (process creation with command line, PowerShell script blocks, Sysmon).

Windows asks for administrator permission once. Uninstall from *Settings > Apps*, or from the cat icon next to
the clock; the Windows settings changed by setup are put back.

Try it without installing: `pawlice.exe demo` shows the four moods.

## What he detects

About 130 detections, each with a 0-100 score and a MITRE ATT&CK technique:

| Family | Examples |
|---|---|
| ClickFix / fake CAPTCHA | commands pasted in Win+R or the Explorer address bar, trap commands copied by a web page |
| Start-up persistence | Run/RunOnce keys, Startup folder, scheduled tasks, Winlogon, IFEO debuggers, AppInit, LSA packages, WMI subscriptions, new services, forced browser extensions |
| Password theft | SAM/SECURITY hive dumps, LSASS access and dumps, browser password files, Wi-Fi keys, WDigest |
| Defences switched off | Defender disabled or excluded, firewall off, UAC weakened, logs wiped, SmartScreen off, boot settings |
| Misused Windows tools | mshta, regsvr32, rundll32, certutil, bitsadmin, msiexec, wmic, encoded or hidden PowerShell, download-and-run |
| Ransomware signs | shadow copies and backups deleted, ransom notes |
| Accounts and remote access | new accounts, new administrators, RDP switched on, remote logons, password guessing, remote-control tools (tech-support scams) |
| Other | crypto-miners, tunnels, renamed or impostor system programs, documents launching commands, disguised downloads |

Score to mood: below 30 only goes in the notebook, 30-49 calm, 50-69 suspicious, 70-89 angry, 90+ furious.

## Build

Needs Go 1.24+ on Windows. No C compiler.

```powershell
.\build.ps1 -Test     # runs the rule tests, then builds build\pawlice.exe
```

Useful while developing:

```powershell
build\pawlice.exe demo 4        # show one sample alert (1-4), no install needed
build\pawlice.exe debug 60      # run the detections in the foreground for 60 s and print alerts
build\pawlice.exe render out    # draw the cat and sample alerts to PNG files
```

## Limits

- It warns, and fixes only when you say Yes. It is not an antivirus and does not replace one.
- Detection happens after the fact (seconds), from logs: a fast command may have finished before you answer.
- The exe is not code-signed, so SmartScreen will warn on first run, and some antivirus products may be
  suspicious of a program that installs a service and reads the clipboard.
