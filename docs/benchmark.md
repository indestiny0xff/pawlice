# Benchmark: password stealers

What would Pawlice do today against the password stealers ("infostealers") that security companies wrote about
recently? This page answers for 25 public technical reports.

## Read this first: how it was done, and what it is not

- **It is a paper test.** No malware was run. For each report, the behaviour it describes (who starts whom, the
  command lines, the folders, the injections, the names looked up on the network) was turned into the events
  Windows or macOS would produce, and those events were fed to Pawlice's rule engine. A real sample can behave
  differently from its write-up, and a newer build of the same family can change everything.
- **Only what a report states was tested.** Several reports are about how the malware is packed and say little
  about what it does on the PC; those score low here for lack of material, not necessarily in real life.
  Where a command line was only shown in a picture, a plausible one was used and marked *inferred*.
- **Settings assumed:** default install, everything on, Sysmon installed with Pawlice's configuration (the
  rules named `SYS-...` need it), pausing on.
- **macOS is not tested on a real Mac** at all; the three macOS lines are rule-engine results only.
- Measured with version 1.0.0.

"Frozen" means the program is put on pause until you answer, so it cannot go on while you read.

## Result

| | Reports |
|---|---|
| **Frozen** (paused until you answer) | 9 |
| **Cat shows, nothing frozen** | 6 |
| **Essentially unseen** | 6 |
| **Could not be judged** | 4 |

### Frozen

| Stealer (report) | What triggers | Where it is stopped |
|---|---|---|
| Vidar 2.0 (Trend Micro, 2025) | browser started under hidden remote control by a program from Downloads (`BROWSER-HIDDEN` 90, `BROWSER-DEBUG` 76); code pushed into the browser (`SYS-THREAD-BROWSER`) | at the browser step; the stealer itself is paused |
| EKZ Stealer (eSentire, 2026) | its unsigned copy inside the browser's own folder (`BROWSER-STRANGER` 84) | at the theft step. The download script and the program in `C:\ProgramData` raise nothing |
| AuraStealer (Intrinsec, 2026) | `iex (irm ...)` in the Run box (`PS-CRADLE` 88); code pushed into a hidden browser (`SYS-THREAD-BROWSER` 86-90); hidden browser (`BROWSER-GHOST` 80) | at the Run box, or at the browser step |
| VodkaStealer (Rapid7, 2026) | fake CAPTCHA paste in the Run box (`PS-CRADLE` 92), the copy to the clipboard (84), the second script (`PS-INJECT` 78) | at the Run box |
| STX RAT (eSentire, 2026) | `wscript` running `...xlsx.js` (`DOUBLE-EXT` 84); start-up entry running PowerShell (`RUN-KEY` 90) | at the first step |
| Katz Stealer (Nextron, 2025) | script 62, hidden PowerShell 82, `MSBuild` replaced in memory (`SYS-TAMPER` 78), hidden browser started by `MSBuild` (`BROWSER-GHOST` 80), code pushed into it (`SYS-THREAD-BROWSER` 86) | at the browser step; the taken-over `MSBuild` is paused |
| Evelyn Stealer (Trend Micro, 2026) | hidden PowerShell download 74 (*inferred*), `grpconv` replaced in memory 78, hidden off-screen browser (`BROWSER-GHOST` 80), code pushed into it 86 | at the browser step |
| Banshee (Dark Atlas, 2026, macOS) | fake password window (`MAC-PW-PROMPT` 90) | at the password window. The upload raises nothing |
| AMOS variant (glueckkanja, 2026, macOS) | fake password window 90, keychain read (`MAC-KEYCHAIN` 90), zip 70, upload 74, helper in `/tmp` 55 | at the password window |

### Cat shows, nothing frozen

| Stealer (report) | What triggers | What is missed |
|---|---|---|
| Warden (Gen Digital, 2026) | code pushed into `explorer.exe` (`SYS-THREAD` 72); follow-on download (`LOL-CERTUTIL` 78) | the theft: it borrows a thread of the running browser, which leaves no record |
| REVSTEALER (Elastic, 2026) | only its add-on modules: `LOGON-SCRIPT` 90, `AV-EXCL` 75, `SYS-TAMPER` 78, `RUN-KEY` 45, `TASK` 40 | the stealer itself: it starts the browser as a debugger, with nothing unusual on the command line |
| Amatera / PavinLoader (Malwarebytes, 2026) | one accidental match (75) on `conhost --headless` | the whole `MSBuild` chain and its look-ups |
| Gremlin (Unit 42, 2026) | `SYS-DNS-DROP` 68 for Telegram, when run from Downloads or Temp | everything else (the report gives little host detail) |
| W1K (Medium, 2026) | `SYS-DNS-DROP` 68 for Discord, `RUN-KEY` 60 | the uploads to file-sharing sites |
| RedLine (ThreatSpike, 2023) | encoded PowerShell (`PS-ENC` 55), a program replaced in memory (`SYS-TAMPER` 78) | the theft itself |

### Essentially unseen

| Stealer (report) | Why |
|---|---|
| CASTLESTEALER / OXLOADER (Elastic, 2026) | a `.bat` downloads a program and asks for administrator rights; everything else stays inside that program (*command inferred*) |
| LTX Stealer (CYFIRMA, 2026) | an installer the user runs and approves; it then reads the browser files directly |
| Raccoon v2 (Sekoia, 2022) | reads the browser files directly, then drops a program in Temp |
| WA Extractor / WA Sync (Acronis, 2026) | only the `.vbs` lure is noticed (`SCRIPT-TEMP` 66); the rest is done by hand through a genuine remote-management tool |
| Lumma (2026, static analysis) | a signed program loading a bad library; only a calm note if run from inside an archive (`ZIP-RUN` 45) |
| Stealc (Sekoia, 2023) | reads the browser files directly; only `ZIP-RUN` 45 |

### Could not be judged

| Report | Why |
|---|---|
| Snake Keylogger (Medium) | the page could not be read |
| RisePro (Huntress) | an overview page without any behaviour to test |
| Rhadamanthys (Outpost24) | the page could not be read in full |
| AppleProcessHub (Kandji / Iru, macOS) | the script it runs is not quoted; a script written from the description is frozen (`MAC-KEYCHAIN` 98), which proves little |

## What the misses have in common

1. **Reading the browser's files directly, on Windows.** Windows does not say which program opens a file unless
   it is asked to file by file, and Pawlice does not ask yet. On Linux it does (`ACC-BROWSER`, `ACC-WALLET`).
2. **A program the user ran on purpose and that does everything inside itself.** A program started from
   Downloads is not an alert by itself: that would be every installer.
3. **Borrowing a thread of the browser that is already running**, or driving it as a debugger. Neither leaves a
   record that Pawlice reads today.

## With the three levels

At the **beginner** level the cat shows up for the "Frozen" table only (and for anything scoring 90 or more).
The "Cat shows" table is what the **intermediate** (70 and more) and **expert** levels add. See
[how it works](how-it-works.md#three-levels).
