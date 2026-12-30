# Benchmark: infostealers

What would Pawlice do today against the infostealers (programs that steal saved passwords, login cookies and
crypto wallets) that security companies wrote about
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
  rules named `SYS-...` need it), "Note who opens saved passwords" on (the rules named `WIN-ACC-...` need it),
  pausing on.
- **The newest rules have never met live malware.** The file watch, the library rule, the debugger check and
  "signals that add up" were built after the first round of this benchmark, to close its gaps, and were tested
  with made-up events and on one ordinary PC for false alarms. The lines marked *new* below rest on them: they
  say what the rules do with the behaviour a report describes, not that it was seen working against the sample.
- **macOS is not tested on a real Mac** at all; the three macOS lines are rule-engine results only.
- First measured with version 1.0.0; measured again with version 1.0.1, which added the rules marked *new*.

"Frozen" means the program is put on pause until you answer, so it cannot go on while you read.

## Result

| | Reports | With version 1.0.0 |
|---|---|---|
| **Frozen** (paused until you answer) | 19 | 9 |
| **Cat shows, nothing frozen** | 2 | 6 |
| **Essentially unseen** | 0 | 6 |
| **Could not be judged** | 4 | 4 |

### Frozen

| Stealer (report) | What triggers | Where it is stopped |
|---|---|---|
| Vidar 2.0 (Trend Micro, 2025) | browser started under hidden remote control by a program from Downloads (`BROWSER-HIDDEN` 90, `BROWSER-DEBUG` 76); code pushed into the browser (`SYS-THREAD-BROWSER`) | at the browser step; the stealer itself is paused |
| EKZ Stealer (eSentire, 2026) | its unsigned copy inside the browser's own folder (`BROWSER-STRANGER` 84) | at the theft step. The download script and the program in `C:\ProgramData` raise nothing |
| AuraStealer (Intrinsec, 2026) | `iex (irm ...)` in the Run box (`PS-CRADLE` 88); code pushed into a hidden browser (`SYS-THREAD-BROWSER` 86-90); hidden browser (`BROWSER-GHOST` 80) | at the Run box, or at the browser step |
| VodkaStealer (Rapid7, 2026) | fake CAPTCHA paste in the Run box (`PS-CRADLE` 92), the copy to the clipboard (84), the second script (`PS-INJECT` 78); *new:* PowerShell pushing code into `svchost` (`SYS-THREAD-SCRIPT` 84) | at the Run box |
| STX RAT (eSentire, 2026) | `wscript` running `...xlsx.js` (`DOUBLE-EXT` 84); start-up entry running PowerShell (`RUN-KEY` 90) | at the first step |
| Katz Stealer (Nextron, 2025) | script 62, hidden PowerShell 82, `MSBuild` replaced in memory (`SYS-TAMPER` 78), hidden browser started by `MSBuild` (`BROWSER-GHOST` 80), code pushed into it (`SYS-THREAD-BROWSER` 86) | at the browser step; the taken-over `MSBuild` is paused |
| Evelyn Stealer (Trend Micro, 2026) | hidden PowerShell download 74 (*inferred*), `grpconv` replaced in memory 78, hidden off-screen browser (`BROWSER-GHOST` 80), code pushed into it 86 | at the browser step |
| Banshee (Dark Atlas, 2026, macOS) | fake password window (`MAC-PW-PROMPT` 90) | at the password window. The upload raises nothing |
| AMOS variant (glueckkanja, 2026, macOS) | fake password window 90, keychain read (`MAC-KEYCHAIN` 90), zip 70, upload 74, helper in `/tmp` 55 | at the password window |
| Warden (Gen Digital, 2026) | *new:* code pushed into `explorer.exe` by a program from a user folder (`SYS-THREAD-DESKTOP` 86); follow-on download (`LOL-CERTUTIL` 78) | when it moves into the desktop, before the theft. The theft itself (a borrowed thread of the running browser) still leaves no record |
| REVSTEALER (Elastic, 2026) | *new:* the browser it starts has a debugger attached (`BROWSER-DEBUGGED` 90), if the stealer runs from an unusual folder; its add-on modules as before (`LOGON-SCRIPT` 90, `AV-EXCL` 75, `SYS-TAMPER` 78) | at the browser step; the stealer is paused, not the browser. From Program Files the debugger check does not look |
| Amatera / PavinLoader (Malwarebytes, 2026) | *new:* `MSBuild` run on a `.cmd` file in AppData (`LOL-MSBUILD` 78); the renamed `MSBuild` (`RENAMED-TOOL` 82); `MSBuild` looking up a blockchain gateway (`SYS-DNS-LOL` 60) | at the first `MSBuild` |
| Gremlin (Unit 42, 2026) | *new:* public-address look-up (`SYS-DNS-IPCHECK` 42) then Telegram (`SYS-DNS-DROP` 68) by the same program: together 82 | at the second look-up, when run from Downloads, Temp or AppData |
| W1K (Medium, 2026) | *new:* public-address look-up 42, Discord 68, upload to a file-sharing site (now on the list, 68): the second one makes 82; `RUN-KEY` 60 | at the second look-up, when run from Downloads, Temp or AppData |
| RedLine (ThreatSpike, 2023) | encoded PowerShell 55, a program replaced in memory (`SYS-TAMPER` 78); *new:* that taken-over Windows tool opening the browser's password files (`WIN-ACC-BROWSER` 86) | at the first password file |
| LTX Stealer (CYFIRMA, 2026) | *new:* its program opening the browser's password files (`WIN-ACC-BROWSER` 86), because it is unsigned although installed in Program Files; hiding its folder (`HIDE-PROGRAM` 46) | at the first password file. If its program carried a valid signature, only the calm note would remain |
| Raccoon v2 (Sekoia, 2022) | *new:* opening the browser's password files and wallets (`WIN-ACC-BROWSER` 86, `WIN-ACC-WALLET` 88) | at the first file |
| Stealc (Sekoia, 2023) | *new:* opening the browser's password files (`WIN-ACC-BROWSER` 86); `ZIP-RUN` 45 before it | at the first file |
| WA Extractor / WA Sync (Acronis, 2026) | the `.vbs` lure (`SCRIPT-TEMP` 66); *new:* a fake `wuauclt.exe` in `C:\Windows\SystemTemp` (`MASQ-SYS` 85) | when the fake Windows program starts. What the attacker then does by hand through a genuine remote-management tool is not judged |

### Cat shows, nothing frozen

| Stealer (report) | What triggers | What is missed |
|---|---|---|
| CASTLESTEALER / OXLOADER (Elastic, 2026) | *new:* the `.bat` that downloads a program and starts it as administrator (`PS-DL-RUN` about 80, *command inferred*) | what the program does afterwards is not described in enough detail to test. If it opens the browser's files like the others, `WIN-ACC-BROWSER` pauses it |
| Lumma (2026, static analysis) | `ZIP-RUN` 45 if run from inside an archive; *new:* `SYS-DLL-IMPOSTOR` 66 to 80 **only if** the bad library has the name of a Windows component, which the report does not say. Both together would pause it | a bad library with a name of its own |

### Essentially unseen

None of the 21 reports that could be judged is left here. That is a statement about these reports, not about
infostealers in general: see the limits below.

### Could not be judged

| Report | Why |
|---|---|
| Snake Keylogger (Medium) | the page could not be read |
| RisePro (Huntress) | an overview page without any behaviour to test |
| Rhadamanthys (Outpost24) | the page could not be read in full |
| AppleProcessHub (Kandji / Iru, macOS) | the script it runs is not quoted; a script written from the description is frozen (`MAC-KEYCHAIN` 98), which proves little |

## What is still weak

1. **A stealer that takes everything from the browser's memory** by borrowing a thread of the browser that is
   already running, without starting it, without pushing code into it and without opening its files. Nothing
   Pawlice reads records that.
2. **A signed program installed in Program Files** is trusted to open the browser's files (password managers
   and backup tools do). A stealer that is validly signed and installs itself there passes the file watch.
3. **The first file is read before the pause.** The file watch reacts to the record of the opening. It stops
   the collection and, usually, the upload; it does not un-read a file.
4. **Without the options**, less is seen: no file watch without "Note who opens saved passwords", and none of
   the `SYS-...` rules without Sysmon.
5. **A program the user ran on purpose that does one quiet thing**, for example only uploading documents to a
   site that honest programs also use.

## With the three levels

At the **beginner** level the cat shows up for the "Frozen" table only (and for anything scoring 90 or more).
The "Cat shows" table is what the **intermediate** (70 and more) and **expert** levels add. See
[how it works](how-it-works.md#three-levels).
