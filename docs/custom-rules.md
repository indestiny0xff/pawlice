# Your own rules

You can add rules without rebuilding Pawlice. They live in one file:

| System | File |
|---|---|
| Windows | `C:\ProgramData\Pawlice\rules.json` |
| Linux | `/var/lib/pawlice/rules.json` |
| macOS | `/Library/Application Support/Pawlice/rules.json` |

`pawlice rules path` prints it. Only an administrator can write there. This is on purpose: otherwise a bad
program running as you could plant a rule or break the file. Your rules are *added* to the built-in ones.
To quiet a built-in rule, use an exception or switch the rule off: see [allow-list.md](allow-list.md).
To delete one of your own rules: `pawlice rules remove <its id>`.

## Quick start

From an administrator terminal (on Linux and macOS: with `sudo`):

```
pawlice rules new
```

creates the file with one example. Edit it, then:

```
pawlice rules check           says which rules are ready and what is wrong with the others
pawlice try "qbittorrent"     would it fire?
pawlice docs MY-TORRENT-CLIENT
```

There is nothing to restart: the service and the cat load the file again a few seconds after it changes.
If one rule has a mistake, only that rule is skipped; the reason is written in `pawlice.log` next to the file.

## The file

A JSON list of rules:

```json
[
  {
    "id": "torrent-client",
    "title": "A torrent program was started",
    "explain": "A program used to share files with strangers was started on this computer.",
    "advice": "Fine if it was you. If not, find out who installed it.",
    "score": 40,
    "mitre": "T1105",
    "match": "\\b(qbittorrent|transmission|utorrent|deluge)\\b",
    "unless": "--version",
    "on": ["command"],
    "fix": "stop"
  }
]
```

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | 2 to 31 letters, digits or dashes. `MY-` is put in front, so it can never collide with a built-in rule |
| `title` | yes | What the cat says. One short sentence, no jargon |
| `explain` | yes | Why it matters |
| `advice` | no | What to do |
| `score` | yes | 0-100. Under 30: notebook only. 30 calm, 50 suspicious, 70 angry, 90 furious |
| `match` | yes | Regular expression the text must match. Case is ignored |
| `and` | no | List of expressions that must all match as well |
| `unless` | no | Expression that keeps the rule quiet |
| `on` | no | Where to look: `"command"` (default: programs and scripts as they start, and the Windows Run box), `"clipboard"`, `"download"` (the name of a new file in Downloads) |
| `fix` | no | `"stop"` (default: the cat offers to stop the program, or to empty the clipboard, or to lock the download away) or `"none"` (warn only) |
| `quiet` | no | Minutes of silence after the rule fired. Default: 45 seconds |
| `mitre` | no | ATT&CK technique, shown in the corner of the alert |

## Writing the pattern

- The syntax is RE2 (<https://github.com/google/re2/wiki/Syntax>). No look-ahead or look-behind.
- In JSON a backslash is written twice: the expression `\bnc\b` is written `"\\bnc\\b"`.
- The text of a `command` event is the full command line (program and arguments). On Linux and macOS a
  pipeline (one program feeding another) is given as one text.
- Put `\b` around program names, or `nc` will also match `sync` and `func`.
- A pattern that matches empty text is refused, because it would fire on everything.
- Hidden text is decoded before matching, exactly as for built-in rules.
- A clipboard alert is only shown from score 60.

## Examples

Warn when a remote-control tool you do not use is started:

```json
{ "id": "remote-tool", "title": "A remote-control program was started",
  "explain": "This program lets someone else see the screen and use the mouse and keyboard.",
  "advice": "If someone on the phone asked you to start it, hang up: this is how fake support scams work.",
  "score": 75, "mitre": "T1219",
  "match": "\\b(rustdesk|anydesk|teamviewer)\\b", "fix": "stop" }
```

Note in the notebook, without a cat, every time a script is run from a USB stick (Linux):

```json
{ "id": "usb-script", "title": "A script was run from a USB stick",
  "explain": "A script stored on removable media was run.",
  "score": 20, "match": "(^|\\s)(/media/|/run/media/)\\S+\\.(sh|py)\\b", "fix": "none" }
```

## Limits

Your rules read text: command lines, clipboard, download names. Rules on log records, file access, registry or
file watches need code; see "Adding a built-in rule" in [rules.md](rules.md).
