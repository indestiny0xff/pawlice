# How Pawlice works

## The idea

A home computer usually has one guard, the antivirus, which mostly recognises *known bad files*. Pawlice looks
at *behaviour* instead: a command that downloads and runs something, a program that makes itself start at every
login, a tool reading the passwords saved in the browser, files being renamed by the dozen. Those behaviours are
catalogued by [MITRE ATT&CK](https://attack.mitre.org/); every Pawlice detection names the technique it covers.

It is made for personal desktops and laptops, not servers and not company networks. That choice shapes the
rules: things that are normal on a server (remote logins, scheduled jobs added every day) are worth a look on a
family laptop.

## One program, several roles

There is a single executable. Its first argument decides what it does.

| Role | Runs as | Job |
|---|---|---|
| **service** | the system (SYSTEM / root) | collects events, runs the rules, writes alerts, applies remedies you approved |
| **agent** | you, in your desktop session | shows the cat, watches your clipboard and Downloads folder |
| setup / `install` | administrator, once | copies the program, registers the service and the agent |
| `notebook`, `demo`, `debug`, `docs`, `rules`, `try` | you | tools |

Two processes are needed because the part that can read system logs and stop programs must be privileged, while
the part that draws on your screen must live in your session.

## From event to cat

```
 sources                     engine                        notebook            agent
 (what happened)             (is it suspicious?)           (alerts file)       (the cat)

 program started    -+
 log record         -+   expand hidden text
 registry / file    -+-> run every rule      -> score ->   alerts.jsonl  ->   pop-up if
 changed             |   combine the hits       0-100      (append only)      score >= 30
 secret file opened -+   cooldown per rule
 documents renamed  -+
```

1. **Sources** turn something the system did into an *event*: a kind (a program start, a script, a clipboard
   text, a download, a log record, a file access, ...), a text (usually a command line) and named fields.
   A second family, **watches**, remembers the state of a place (a registry key, a folder, a config file) and
   reports what was added, changed or removed.
2. The **engine** first *expands* the text: encoded blobs are decoded and simple scrambling is undone, so that a
   hidden command is judged as what it really is. Then every rule is tried. See [rules.md](rules.md).
3. The result is one **alert** with a score from 0 to 100, a plain-language title, explanation and advice, the
   evidence ("what I saw"), and sometimes a proposed remedy.
4. The service appends the alert to `alerts.jsonl`. Only the service can write that file.
5. The agent follows the file. Under 30 the alert stays in the notebook. From 30 the cat appears:
   30 calm, 50 suspicious, 70 angry, 90 furious. He stays until you click him.

### Who started it: the chain of ancestors

A record of a program start names only the program that started it. Pawlice also works out the line above
that: the parent's parent, and so on, up to six programs. A rule can then say "started by Python, directly or
through a shell" instead of looking at the direct parent only.

- On Windows the chain is rebuilt by remembering earlier program starts (the system reuses process numbers,
  so a link is only followed when the older program really was seen first). Programs that were already
  running when the service started are known only as a direct parent.
- On Linux and macOS it is read from the system's list of programs at the moment of the start.

The rules about scripting languages (`LANG-...`) use it. When a rule used the chain, the alert shows it:
`... started through: cmd.exe < python.exe < explorer.exe`.

### Copied, then run

The cat remembers, in memory only and for five minutes, the last few texts that landed in the clipboard (on
Windows: only those copied from a browser, a mail or a chat app). When an alert arrives about a command that
is the very text copied a moment earlier, the cat adds a line saying so. That sequence (a web page hands you a
command, you paste it, it runs) is how the fake "I'm not a robot" trick works. On Windows the alert is also
shown 15 points higher; on Linux and macOS only the line is added, because the system does not say which
program the text was copied from. The notebook keeps the score the service gave.

### Signals that add up

Some things mean little alone: a program in Downloads asking for the PC's public address, a new start-up
entry, a look-up of a chat service. Each gives a calm note. But when **the same program** raises two
*different* warnings within five minutes, Pawlice treats the second one as serious: its score is raised to at
least 82 (92 for a third), the bubble names what the program did a moment earlier, and the program is paused.
Only warnings of 40 or more that point at a program count, the same warning twice counts once, and two
different programs are never added together. This is what catches a stealer that does several small, ordinary
looking things instead of one loud one.

## From "Yes" to remedy

The cat never stops or changes anything on his own (the only thing he does before your answer is freeze the program behind a very serious alert: see "Pause until you answer" below). When an alert carries a remedy, he asks one short question.

```
 agent                                   service
 you click Yes
 writes  requests/<alert id>.yes   ->    looks the alert id up in the remedies it proposed itself
                                         runs that remedy, writes the result as a new alert ("Done!")
```

The request file contains nothing but its name. The service keeps its own list of *alert id -> remedy* and
ignores ids it does not know. So a program running as you can, at worst, approve a remedy the service already
offered; it cannot ask the service to do anything else. The requests folder can be written to but not listed by
normal users.

Remedies: stop a program and everything it started; move a file to a locked quarantine folder (nothing is
deleted); remove a new start-up entry or put the old value back; take one line out of a config file (a copy is
kept); switch off a task or a service; lock a new account.

## Pause until you answer

On by default; it can be switched off. The service **freezes** the program behind a very serious alert the moment the
alert is raised, before the cat even appears, and keeps it frozen until you answer:

| Your answer | What happens |
|---|---|
| **Yes** | the program is stopped for good |
| **No** | it continues exactly where it was |
| **Always allow** | the exception is saved and it continues |
| you click the cat away, or nobody is there | **it stays frozen.** There is no time limit. |

A frozen program keeps its windows and its memory but cannot run a single instruction: it cannot read, write,
encrypt or send anything. The whole program is frozen (all of its threads), together with every program it
started. Nothing is lost if you answer No.

**Which alerts.** Only alerts that already offer "Want me to stop it?", so the program is known, and only when:

- the score is 90 or more (the furious cat), whatever the rule; or
- the score is 70 or more and the rule is about ransomware (files encrypted, backups deleted, wiping) or
  about stealing passwords, cookies or keys (browser logins, password stores, keychains, key loggers, fake
  password windows, a browser put under hidden remote control); or
- the score is 70 or more and code was pushed into a browser (`SYS-THREAD-BROWSER`) or an unsigned program
  runs from the browser's own folder (`BROWSER-STRANGER`); or
- the score is 70 or more and code was found running from memory: `MEM-THREAD`, `MEM-PROGRAM` together with
  `MEM-THREAD` (88), or on Linux a program with no file at all (`NIX-MEMFD-EXEC`). A hidden program alone
  (`MEM-PROGRAM`, 62) shows the cat but is not frozen: honest software that unpacks itself looks the same.

- the score is 70 or more and the rule is one of these: a crypto wallet being opened or copied (`NIX-WALLET`,
  `ACC-WALLET`); a remote-control backdoor (`REVSHELL`); a program lying about what it is (`MASQ-SYS`,
  `RENAMED-TOOL`, `DOUBLE-EXT`, `NIX-MASQ`); a Windows tool running code straight from the internet
  (`LOL-MSHTA`, `LOL-REGSVR32`); the first step of an attack, where pausing stops the next one: a command
  switching the antivirus or the firewall off (`AV-OFF`, `FW-OFF`), erasing the activity logs (`LOG-CLEAR`),
  or taking administrator rights without asking (`UAC-BYPASS`); or
- on Windows, the score is 70 or more and the alert is about a command typed or pasted in the Run box
  (Win+R) or the Explorer address bar: he looks for the program that command started and freezes it with everything it
  started. If the command had already finished there is nothing left to freeze, and the alert says so by
  simply not mentioning a pause.

Alerts about a setting, a start-up entry, the clipboard or a download have no running program to freeze and
are never paused. For the rules about scripting languages, the script itself is frozen.

**Which program.** Many alerts are about a small system tool (`netsh`, `wevtutil`, `reg`, a shell one-liner)
that finishes in an instant. Freezing the tool would be too late and beside the point: what matters is the
program that launched it, which is still running and about to do the next thing. So when the alert is about
a tool or a shell, he climbs the chain of "who started whom", through the shells, and freezes the first real
program he finds, with everything it started. Yes then stops that program.

| What happened | What is frozen |
|---|---|
| `invoice.exe` ran `cmd /c netsh ...` | `invoice.exe` and all it started |
| a Python script ran PowerShell, which ran `reg` | the Python script |
| a batch file was double-clicked | the shell running the batch file |
| the command was typed in a terminal | that terminal tab's shell, never the terminal or the editor itself |
| the alert is about an ordinary program (not a tool) | that program itself, never what started it |
| a program from Downloads, Temp... started the browser under remote control | that program, and the browser it started |
| a program pushed code into the browser | the program that pushed it, not the browser |

A terminal, a code editor, the desktop and the parts of the system are never frozen this way. When the
launcher is already gone, the tool itself is frozen if it is still there.

**When the program has already finished (Windows).** Some programs only start another one and leave. If the
program an alert points at is gone when the pause comes, what it started and left running is frozen in its
place.

**A command typed in the Run box (Windows).** The Run box history is read once a second, and also at once
each time the desktop starts a program, so the typed command is judged as it starts. The pause then goes to
the exact program the desktop started with that command (by its process number, with everything it started),
even when Windows replaced a `%variable%` of the typed text. Only when that record is missing are the running
programs searched for the command.

**Answering later.** `pawlice paused` lists what is frozen, `pawlice paused stop <No.>` and
`pawlice paused continue <No.>` answer without the cat. The list survives a restart of the service. Restarting
the computer ends every program, frozen or not. Removing Pawlice lets everything continue, so that nothing
stays frozen with nobody left to answer.

**Switch it off.** Windows: `pawlice setup custom`, untick "Pause the program until I answer", Install. Linux
and macOS: `sudo pawlice install --no-pause`.

**What it cannot do.**

- It is not prevention. Pawlice learns of a program a moment after it started; a very fast program may have
  finished before it is frozen. It helps most against things that keep running: encryption in progress, a
  remote-control tool, a stealer still collecting.
- Never frozen: vital parts of the system, and Pawlice itself.
- A false alarm interrupts a program instead of only showing a pop-up. That is why it can be switched off.
- "No" is passed to the service by the alert's number, like "Yes". Another program running as you could send
  that "No" for an alert. It cannot be the frozen program itself, which cannot do anything.
- On Linux and macOS a program frozen in a terminal can be continued by hand from that terminal (`fg`).

## Looking inside a program's memory (Windows)

Every other detection starts from something that left a trace: a command, a log record, a changed setting.
Some malware leaves none: the file on disk looks ordinary, and the real code is unpacked inside the program's
own memory. The memory check looks there directly, without waiting for a rule.

**Which programs.** Not all of them. Only a program that just started and that either

- runs from a folder where programs do not normally live (the list is under "Unusual folders" below); or
- carries no valid signature inside its file, and is not part of Windows' own folder; or
- is a web browser just started by a program from one of those unusual folders, or by a Windows program
  that never starts browsers (the usual first step before code is pushed into it).

**When.** About 5 seconds after it started, and once more after a minute (for code that waits before
unpacking). A file started over and over is looked at a few times only.

**What is reported.** Two things honest software rarely shows:

| Finding | Rule | Score |
|---|---|---|
| A whole second program sitting in executable memory that does not come from any file on disk | `MEM-PROGRAM` | 62 |
| A part of the program (a thread) that was started inside such memory | `MEM-THREAD` | 70 |
| Both at once | `MEM-PROGRAM` | 88 |

Memory that is merely "executable and not from a file" is **not** reported: browsers, .NET, Java, Node.js and
many others create it all day. On the PC where this was written, 68 of 196 readable programs had such memory
and none had either of the two findings.

**It only reads.** Nothing is changed in the program. "Yes" stops it; "Always allow" remembers that program.
With "Pause until you answer" on, a program with code running from memory (70 and more) is frozen until you
answer; a hidden program alone (62) is not.

**Limits.**

- Code hidden inside a signed program installed in `Program Files` is not looked at.
- Code that is only made runnable for an instant can be missed between the two looks.
- Programs Windows protects (antivirus, the password keeper) cannot be read.
- Some honest software that protects or unpacks itself (certain games, copy protections, packed tools) will
  be reported. That is what "Always allow" is for.
- Reading other programs' memory is something antivirus products watch. If yours objects, switch the check
  off: `pawlice setup custom`, untick "Look inside new programs' memory".
- It needs the "a program started" records (Security log or Sysmon), like every command rule on Windows.

## Unusual folders

Several rules ask "does this program run from a place where programs do not normally live?". The list is in
`rules/oddpaths.go`.

**Windows**

| Place | Examples |
|---|---|
| Downloads and temporary folders | `Downloads`, `Temp`, `Windows\Temp` |
| The per-user application folder | `AppData` |
| Folders meant for documents, not programs | `Desktop`, `Documents`, `Pictures`, `Music`, `Videos`, `Favorites`, `Saved Games`... and their OneDrive copies |
| Loose in a profile or at the top of a disk | `C:\Users\bob\run.exe`, `C:\run.exe`, `D:\autorun.exe` |
| Shared folders | `C:\Users\Public`, `C:\Users\Default`, `C:\ProgramData` (directly inside, or one folder down) |
| Out-of-the-way corners | the Recycle Bin, `C:\PerfLogs`, `C:\MSOCache` |
| Corners of the Windows folder anyone can write to | `Windows\Tasks`, `Windows\tracing`, `Windows\debug`, `System32\spool\drivers\color`, `System32\Tasks`, `System32\FxsTmp`... |
| Another computer | `\\server\share\tool.exe`, web shares |

Used by the memory check (all of the above), and by the rules that look at which program started another
(`LANG-RECON`, `LANG-KILL`, `BROWSER-DEBUG`, `BROWSER-HIDDEN`, `SYS-DNS-DROP`). For those rules a program in
`Documents`, `Desktop`, `Pictures`... only counts when it sits directly in the folder or one folder down, so
that a developer's own project (`Documents\GitHub\app\bin\app.exe`) stays quiet. The rules about Windows tools
loading something from an odd place (`rundll32`, `wscript`, `installutil`...) got the writable Windows corners,
PerfLogs and the Recycle Bin, but not the document folders: people do keep their own scripts there.

**Linux and macOS**

| Place | Examples |
|---|---|
| Folders anyone can write to | `/tmp`, `/var/tmp`, `/dev/shm`, `/run/shm`, `/dev/mqueue`, `/run/lock`, `/var/lock`, `/var/crash`, `/run/user/<number>`, `/Users/Shared` |
| The trash | `~/.local/share/Trash`, `~/.Trash` |
| No file at all | a program started from a piece of memory (`memfd`): rule `NIX-MEMFD-EXEC`. Container tools that do this honestly are recognised. |
| The Mac's per-user temporary area | `/private/var/folders/...` (counted for disguised scripts and impostor names, not for "started from a temporary folder": macOS itself first runs every freshly downloaded app from there) |
| Folders meant for documents, removable disks | `~/Documents`, `~/Pictures`, `~/Desktop`..., `/media`, `/run/media`, `/Volumes` (counted for impostor system names and for "an odd program started the browser") |

## "Always allow"

Most alerts also carry an *exception* the cat can offer: the narrowest description of what the alert was about
(this program started by that one, this exact command, this exact start-up entry). The third button, **Always
allow**, works like "Yes": the agent writes `requests/<alert id>.allow`, and the service saves the exception
it had computed itself for that alert into `allow.json`, then answers with a calm "Done!" that says exactly
what was allowed. From then on the engine drops any hit that an exception covers, before scoring; other rules
still apply to the same event. Details: [allow-list.md](allow-list.md).

## Three levels

Not everybody wants to be asked about a new scheduled task. The level decides when the cat pops up:

| Level | The cat pops up when |
|---|---|
| `beginner` | the alert puts a program on pause (or would, if pausing were on), or scores 90 or more |
| `intermediate` | the same, or the alert scores 70 or more |
| `expert` | the alert scores 30 or more: everything |

What does **not** change with the level: every rule still runs, every alert from 0 to 100 is still written in
the notebook, very dangerous programs are still put on pause, and the answers to something you asked for
("done", "could not do it") are always shown. So a beginner loses no protection against password stealers and
ransomware; what disappears are the questions that need some knowledge to answer (start-up entries, scheduled
tasks, a new service, a tool used in an unusual way).

The level is chosen at install (beginner by default) and changed with `pawlice mode <level>`, which needs
administrator rights; the cat picks the change up within a few seconds. A configuration saved before levels
existed counts as `expert`. The decision is `rules.Shown` in `rules/mode.go`, applied by the cat (`ui/`), not
by the service.

## Staying quiet

- **Cooldown.** After a rule fires it is silent for 45 seconds (your own rules can set another time), so one
  event does not produce ten pop-ups.
- **Baseline.** The first time a watch sees a place it only learns what is there. Installing Pawlice does not
  produce alerts about what was already on the computer.
- **Allow-lists.** Rules have "unless" patterns for well-known harmless cases (a browser reading its own
  password file, a known installer). They are visible with `pawlice docs <ID>`.
- **Itself.** Pawlice's own commands are ignored.

## What it is not

- Not an antivirus: it does not scan files and does not replace one.
- Not a blocker: it notices things seconds after they happen and asks you. A very fast attack can be finished
  before you answer. The remedies limit the damage (stop the program, remove what makes it come back).
- Not a network monitor: it does not inspect traffic.
- Nothing leaves the computer: no cloud, no account, no telemetry.

## Source map

| Folder | Content |
|---|---|
| `rules/` | Pure logic, no system calls, unit-tested: the rules (`rules_text.go`, `rules_events.go`, `rules_unix.go`), the watches (`watches.go`, `watches_unix.go`), scoring (`engine.go`), choice of remedy (`fix.go`), your own rules (`custom.go`), explanations (`describe.go`) |
| `sources/` | Collectors, one set per system (`*_windows.go`, `*_linux.go`, `*_darwin.go`, `*_unix.go`) |
| `guard/` | The service: connects sources to the engine, writes alerts, runs approved remedies |
| `fix/` | The remedies themselves |
| `ui/` | The cat: drawing (shared), and one window implementation per system |
| `setup/` | Install and uninstall per system |
| `cli/` | The `docs`, `rules`, `allow` and `try` commands |
| `core/` | Names, paths, settings, the alerts file |
