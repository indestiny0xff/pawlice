# Rules, watches and scores

Everything here can be checked on your own copy: `pawlice docs list` shows every detection and
`pawlice docs <ID>` prints one of them with its exact pattern.

## Two kinds of detection

**A rule** looks at one event, as it happens: a program starting, a script, a text in the clipboard, a new
download, a log record, a file being opened.

**A watch** remembers what a place looked like (a registry key, a start-up folder, a shell start-up file, the
list of accounts) and reports differences. A watch catches the *result*, whatever tool was used to get there.

Many techniques are covered by both: adding a login item is seen by a rule if it is done with a command, and by
a watch in any case.

## What a rule is made of

| Part | Meaning |
|---|---|
| ID | Short name. `NIX-` = Linux and macOS, `LNX-` = Linux only, `MAC-` = macOS only, `ACC-` = file access, `RANSOM-` = documents, `DL-` = downloads, `MY-` = yours, the others = Windows |
| Where it looks | Which kinds of events it reads |
| Pattern | A regular expression the text must match (case is ignored) |
| And | More patterns that must *all* match too |
| Unless | A pattern that keeps the rule quiet: the allow-list |
| Fields | For log records and file accesses: patterns on named fields (program path, file name, ...) |
| Threshold | Some rules need N events within a time window (for example several wrong passwords) |
| Score | 0 to 100 |
| ATT&CK | The technique it covers |
| Title, explanation, advice | What the cat says. Always plain language |
| Remedy | What he offers, if anything |

Patterns use Go's regular expressions (RE2 syntax, see <https://github.com/google/re2/wiki/Syntax>): no
look-ahead or look-behind, and repeat counts of at most 1000. This syntax cannot be made to run for a very long
time by a specially crafted text, which matters for a program that reads untrusted text all day.

`pawlice docs <ID>` prints a rule in this order: where it looks, when it fires (each pattern, numbered, with
the exceptions), what the cat says, and what he offers to do.

## Hidden text is revealed first

Before the patterns are tried, the engine adds to the text what it finds hidden inside it:

- base64 blobs are decoded (encoded PowerShell commands, text piped through a base64 decoder into a shell);
- on Windows, scrambling with carets, back-ticks and split strings is removed.

Rules therefore see both the original and the decoded text.

## How the score is worked out

1. Every rule that matches is a *hit*. The highest score wins: its rule gives the title and the remedy.
2. Each other hit that is itself worth showing (30 or more) adds **4** and is listed under "also".
3. Signs of hiding add **4** each (hidden window, no profile, messages thrown away, running from a hidden file
   in a temporary folder, safety checks skipped, ...).
4. Steps 2 and 3 together add at most **12**.
5. On Windows, a command typed in the Run box adds **8**: almost nobody types long commands there unless a web
   page told them to.
6. The total is capped at 100.
7. A clipboard text is only reported from 60: copying a command to read it is common.

For a **watch**, the score starts at the watch's base and is adjusted by what the new entry would run:
+25 if it goes through a command-line tool, +25 if it lives in a temporary folder, +20 if it contains a web
address, less if it is an ordinary installed program. If a rule recognises that text, the score becomes at
least that rule's score + 5. A few watches have their own scoring written in code (for example a new account:
a technical account that cannot log in scores low, a second administrator scores high).

| Score | Result |
|---|---|
| 0-29 | written in the notebook only |
| 30-49 | calm cat |
| 50-69 | suspicious cat |
| 70-89 | angry cat |
| 90-100 | furious cat |

## Trying a command against the rules

`pawlice try "<command line>"` reads a text (it never runs it) and prints:

- every rule that recognises it, with its score;
- the verdict: the cat's mood, the final score, the winning rule and the question he would ask.

Add `windows`, `linux` or `mac` to try the rules of another system than the one you are on.

Rules that need more than a command line (which program opened a file, what changed in the registry) cannot be
tried this way; use `pawlice debug 60` and do the thing for real, with something harmless.

## Adding a built-in rule (for contributors)

1. Add the rule in `rules/rules_text.go`, `rules/rules_events.go` or `rules/rules_unix.go`.
2. Add test cases in `rules/rules_test.go` or `rules/rules_unix_test.go`: at least one sample that must be
   detected and one harmless look-alike that must not.
3. `go test ./rules/`. Tests check that every rule has a unique ID, a score, a technique and texts, and that
   `pawlice docs` can explain it.
4. Write the title, explanation and advice for someone who has never heard of the technique.

If you only want a rule for your own computer, you do not need any of this: see [custom-rules.md](custom-rules.md).
