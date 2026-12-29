# Pawlice documentation

| Read this | To learn |
|---|---|
| [how-it-works.md](how-it-works.md) | The parts of Pawlice, how an event becomes a cat on screen, how a "Yes" becomes a remedy, and why it is built that way |
| [rules.md](rules.md) | What a rule and a watch are made of, how the score is worked out, how to read a rule with `pawlice docs` |
| [custom-rules.md](custom-rules.md) | Writing your own rules |
| [allow-list.md](allow-list.md) | The "Always allow" button and the allow list (whitelist): what gets allowed, how to add and remove exceptions, switching a rule off |
| [benchmark.md](benchmark.md) | What Pawlice would do against 25 recent password stealers, from their public reports, and what it misses |
| [windows.md](windows.md) | Windows: what is read (event logs, registry, folders), where files live, every detection |
| [linux.md](linux.md) | Linux: what is read (program starts, file access, config files), where files live, every detection |
| [macos.md](macos.md) | macOS: what is read, where files live, every detection, and what is **not tested yet** |

The three systems do not work the same way, so each has its own page. Windows writes a lot down in event logs;
Linux and macOS mostly do not, so there Pawlice watches programs and files directly.

The same information is inside the program:

```
pawlice docs                     help
pawlice docs list                every detection of this system (add windows, linux or mac for another one)
pawlice docs NIX-PIPE-SH         one detection in depth
pawlice try "some command"       which rules recognise a command line (it is only read, never run)
pawlice rules new                start a file with your own rules
pawlice allow list               what you told the cat is fine (add, remove: see allow-list.md)
pawlice mode                     how much he tells: beginner, intermediate or expert (change: pawlice mode expert)
pawlice rules off NIX-HISTORY    switch a whole rule off (on again: pawlice rules on NIX-HISTORY)
```
