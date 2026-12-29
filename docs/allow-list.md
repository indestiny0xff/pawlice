# The allow list ("Always allow")

Sometimes the cat warns about something you know is fine: a program you use every day, a start-up entry you
added yourself. The allow list (a whitelist) lets you tell him once, so he stays quiet about it afterwards.

## From the cat's window

Next to **Yes** and **No**, an alert can have a third button: **Always allow**. Under it, one line says exactly
what would be allowed, before you click.

- **Yes** applies the remedy (stop it, remove it...).
- **No** does nothing, this time. He will warn again next time.
- **Always allow** does nothing to the program, and he will not warn about this again.

After "Always allow" the cat comes back once, calm, with **"Done! I won't warn about this again"**: what was
allowed, for which warning, its number, and how to undo it. This confirmation is always shown. If you ever see
it without having clicked anything, something else approved an exception: remove it (see below).

## What exactly gets allowed

An exception always belongs to **one rule** and is as narrow as that rule permits. Everything else stays
watched: the same program doing something *else* suspicious is still reported.

| The warning is about | What "Always allow" remembers | Example |
|---|---|---|
| An ordinary program that was started | that program **and the program that started it**, for this rule | `update` when it is started by `bash` |
| A command run through a general tool (a shell, PowerShell, a script runner, a downloader...) | the **exact command**, nothing wider | this exact command line, character for character (extra spaces ignored) |
| A tool started by a script (the `LANG-...` rules about Python, Node.js and the like) | the **exact command together with the script program** it was started through | `taskkill /F /IM chrome.exe` when it is started through `python.exe`; another command from that script, or the same command from another program, still warns |
| Something typed in the Run box, or copied to the clipboard | the exact text | |
| A program opening saved passwords, keys or a wallet (Linux) | that program, for that kind of secret | your backup tool reading browser passwords |
| Something set to start by itself, a setting, a line in a config file | that **exact entry** (place, name and content) | this start-up entry with this command; if the command changes, he warns again |
| A downloaded file | a file with that name | |
| A download from a site attackers like (`DL-SOURCE`) | that **exact site** | `my-tool.pages.dev`; another `pages.dev` site still warns |
| A record in a Windows log | the program that caused it, or the exact same event | |

Why the difference between the first two rows: tools like a shell or PowerShell run whatever they are told.
Allowing "PowerShell started by Explorer" would allow nearly every attack, so for those only the exact command
can be allowed. The list of such tools is in `rules/allow.go`.

Never offered from the cat's window:

- ransomware signs (bait file touched, mass renames, ransom notes);
- warnings based on counting (several wrong passwords in a row, a burst of look-around commands).

Very long commands are remembered as a fingerprint (SHA-256) instead of the full text.

## From the command line

```
pawlice allow list                       what is allowed, each with a number
pawlice allow recent                     the latest warnings that can be allowed, with their number
pawlice allow add <warning number>       allow what that warning was about (same as the button)
pawlice allow add <RULE> --program <path or name> [--parent <name>]
pawlice allow add <RULE> --command "<exact command>"
pawlice allow add <RULE> --pattern "<regular expression>" [--program <path or name>]
pawlice allow add <RULE> --file <name>
pawlice allow add DL-SOURCE --site <site name>
pawlice allow edit <number> ...          change one in place, see below
pawlice allow remove <number>            take one back          (pawlice allow remove all: every one)
```

### Allowing by pattern

When the thing to allow changes a little each time (a number, a date, a random folder name), an exact command
is useless. A pattern, written as a regular expression, covers the family:

```
pawlice allow add TASK --pattern "Backup-\d+ \| C:\\Tools\\backup\.exe"
pawlice allow add NIX-TMP-EXEC --pattern "^/tmp/build-\d+/tool( --\w+)*$" +1y
pawlice allow add SCRIPT-TEMP --pattern "\\Temp\\job-\d{8}\.vbs" --program wscript.exe
pawlice allow edit 4 --pattern "^/tmp/build-\d+/tool"
```

- A pattern still belongs to **one rule**. With `--program` (and `--parent`), the program must fit as well.
- It is compared with the command line, the entry or the path that the alert shows as "saw:" (the whole text,
  even when very long). It fits **anywhere** in that text: write `^` and `$` to pin the start and the end.
- The syntax is Go's (RE2): no look-ahead or look-behind. On Windows capitals do not matter.
- A pattern that fits anything (`.*`, an empty one) is refused: switch the rule off instead, so that it is
  visible for what it is.
- Keep it narrow. A pattern such as `powershell` for a PowerShell rule silences that rule for good, and
  malware would be covered too. The "Always allow" button never creates patterns.

### Changing an exception

`pawlice allow edit <number>` changes an exception without removing it: it keeps its number and the date it
was added. Only what you name changes.

```
pawlice allow edit 3 +30d                           only how long it lasts
pawlice allow edit 3 --parent explorer              only when started by this program
pawlice allow edit 3 --parent ""                    whatever program starts it
pawlice allow edit 3 --program C:\Tools\mytool.exe   another program (a bare name matches any folder)
pawlice allow edit 3 --command "<exact command>"    another exact command
pawlice allow edit 3 --file <name>                  another file name
pawlice allow edit 3 --site <name>                  another site (DL-SOURCE)
pawlice allow edit 3 --rule <RULE>                  the same thing, for another rule
```

Several can be combined in one command. It prints the exception before and after, and the change is written
in the notebook. An edit that would leave the exception empty, or make it an exact copy of another one, is
refused. An exception that switches a whole rule off can only have its duration changed.

`pawlice whitelist ...` is the same command.

### How long an exception lasts

End any `pawlice allow add ...` with a duration: `+`, a number of your choice, and a unit.

| Write | Means |
|---|---|
| `+5y` | 5 years |
| `+6M` | 6 months (capital M) |
| `+2w` | 2 weeks |
| `+30d` | 30 days |
| `+12h` | 12 hours |
| `+45m` | 45 minutes (small m) |
| `+90s` | 90 seconds |
| `+forever` | no end date |

```
pawlice allow add NIX-TMP-EXEC --program mytool +30d
pawlice allow add 1766930000000-3 +2w
```

- Without a duration, an exception added from the command line lasts **5 years**.
- The **Always allow** button in the cat's window has no end date.
- When the time is up the exception is **not deleted**: it stays in `pawlice allow list`, marked `ran out`, and
  simply stops counting, so the cat warns again. Add the same thing again to switch it back on with a new
  duration, or remove it with `pawlice allow remove <number>`.
- Adding something that is already in the list only changes its duration.

A bare program name (`--program backup-tool`) matches that name in any folder; a full path matches only that
path. On Windows, upper and lower case are ignored.

Switch a whole rule off, or back on:

```
pawlice rules off <RULE>
pawlice rules on <RULE>
```

A rule that is off is marked `[SWITCHED OFF]` in `pawlice docs list`. Prefer a narrow exception when you can:
a rule that is off sees nothing at all.

Changing the list needs administrator rights (Windows: an administrator terminal; Linux and macOS: `sudo`).
The patrol notices the change within a second or two; nothing has to be restarted. Every change made from the
command line is written in the notebook.

## Where it is kept

| System | File |
|---|---|
| Windows | `C:\ProgramData\Pawlice\allow.json` |
| Linux | `/var/lib/pawlice/allow.json` |
| macOS | `/Library/Application Support/Pawlice/allow.json` |

Warnings that only the cat sees in your own session (clipboard, Downloads) keep their exceptions in your user
folder instead; they are numbered from 1001 and you can remove them without administrator rights.

## How it is kept safe

- Only the background service (or an administrator) can write the list. The cat cannot.
- When you click "Always allow", the cat only sends the **number of the warning**. The service looks up what
  it had offered to allow for that warning, itself. A program cannot make up its own exception, and a number
  the service does not know is ignored.
- A program running as you could click for you, as with "Yes". That is why the confirmation is always shown
  and written in the notebook, why exceptions are narrow, and why ransomware warnings cannot be allowed.
- Review the list from time to time: `pawlice allow list`.
