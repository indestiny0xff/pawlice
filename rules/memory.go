package rules

import (
	"regexp"
	"strings"
)

// KindMemory is what the memory check found inside a running program
// (Windows): fields "image", "processid", "finding" and "detail".
const KindMemory = "memory"

// MemInteresting reports whether a program that just started is worth a look
// at its memory because of where it runs from: a downloads or temporary
// folder, the per-user application folder, or the shared Public folder.
// (Programs elsewhere are looked at only when they carry no valid signature;
// the caller checks that.)
func MemInteresting(image string) bool {
	return reMemOddPlace.MatchString(image)
}

// MemSystemPlace reports whether a program is part of Windows itself, where
// "no signature inside the file" is normal and means nothing.
func MemSystemPlace(image string) bool {
	return reMemSystem.MatchString(image)
}

var (
	reMemOddPlace = regexp.MustCompile(`(?i)` + winOddAnywhere) // see oddpaths.go
	reMemSystem   = regexp.MustCompile(`(?i)^[a-z]:\\windows\\`)
)

const advMem = "If this is a program you installed on purpose and trust (some games, protected or packed software do this), choose Always allow. If you don't know it, say Yes so I stop it, then run a full scan with Windows Security."

// MemRules judge what the memory check reports. A finding alone is a warning
// sign, not proof: both findings together are much more serious.
var MemRules = []Rule{
	{ID: "MEM-PROGRAM", Score: 62, Mitre: "T1620", Kinds: []string{KindMemory},
		Title:   "A program is carrying a second, hidden program in its memory",
		Explain: "I looked inside a program that had just started and found a whole second program there, ready to run, that was never a file on your disk. Malware does this to keep its real code away from antivirus scans. A few honest programs that protect or unpack themselves do it too.",
		Advice:  advMem, Fix: "kill-proc", Evidence: "{image}   {detail}",
		When:  "a whole program (its header) is found in executable memory that does not come from a file on disk",
		Field: map[string]*regexp.Regexp{"finding": re(`program`)}, FieldUnless: map[string]*regexp.Regexp{"finding": re(`debugged`)},
		DynScore: func(e *Event) int {
			if strings.Contains(e.F("finding"), "thread") {
				return 84
			}
			return 62
		}},
	{ID: "MEM-THREAD", Score: 70, Mitre: "T1055", Kinds: []string{KindMemory},
		Title:   "A program is running code that was never a file on disk",
		Explain: "I looked inside a program that had just started. Part of it is running from a piece of memory that does not come from any file on your disk. That is how code hidden or injected by malware runs. A few honest programs that protect themselves do it too.",
		Advice:  advMem, Fix: "kill-proc", Evidence: "{image}   {detail}",
		When:  "a thread of the program was started inside executable memory that does not come from a file on disk",
		Field: map[string]*regexp.Regexp{"finding": re(`thread`)}, FieldUnless: map[string]*regexp.Regexp{"finding": re(`debugged`)}},
}
