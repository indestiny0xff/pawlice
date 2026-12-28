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

## From "Yes" to remedy

The cat never acts on his own. When an alert carries a remedy, he asks one short question.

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

## "Always allow"

Most alerts also carry an *exception* the cat can offer: the narrowest description of what the alert was about
(this program started by that one, this exact command, this exact start-up entry). The third button, **Always
allow**, works like "Yes": the agent writes `requests/<alert id>.allow`, and the service saves the exception
it had computed itself for that alert into `allow.json`, then answers with a calm "Done!" that says exactly
what was allowed. From then on the engine drops any hit that an exception covers, before scoring; other rules
still apply to the same event. Details: [allow-list.md](allow-list.md).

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
