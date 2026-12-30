// Package rules holds every detection Pawlice knows about, plus the small
// engine that scores events. It is pure Go (no Windows calls) so it can be
// unit-tested anywhere.
package rules

import (
	"regexp"
	"strings"
	"time"
)

// Event kinds.
const (
	KindProc      = "proc"      // a process started (Sysmon 1, Security 4688, PowerShell 400)
	KindScript    = "script"    // a PowerShell script block (4104)
	KindRunMRU    = "runmru"    // something typed in Win+R or the Explorer address bar
	KindClipboard = "clipboard" // text that just landed in the clipboard
	KindDownload  = "download"  // a new file in the Downloads folder
	KindWinEvent  = "winevent"  // any other Windows event log record
	KindAccess    = "access"    // Linux: a program opened a file that holds secrets
	KindFiles     = "files"     // Linux and Mac: something is happening to the user's documents
)

// Event is one normalised observation.
type Event struct {
	Kind    string
	Source  string // human label, e.g. "Sysmon", "Security log"
	Channel string // short channel id, e.g. "sysmon", "security"
	ID      int
	Fields  map[string]string // lower-cased keys
	Text    string            // main text the text rules look at
	Time    time.Time
}

// F returns a field by (case-insensitive) name.
func (e *Event) F(name string) string {
	if e.Fields == nil {
		return ""
	}
	return e.Fields[strings.ToLower(name)]
}

// Alert is what the cat shows.
type Alert struct {
	ID       string    `json:"id"`
	Time     time.Time `json:"time"`
	RuleID   string    `json:"rule"`
	Title    string    `json:"title"`
	Explain  string    `json:"explain"`
	Advice   string    `json:"advice"`
	Mitre    string    `json:"mitre,omitempty"`
	Score    int       `json:"score"`
	Level    int       `json:"level"`
	Evidence string    `json:"evidence,omitempty"`
	Source   string    `json:"source,omitempty"`
	Also     []string  `json:"also,omitempty"`
	Fix      *Fix      `json:"fix,omitempty"`
	Allow    *Allow    `json:"allow,omitempty"`  // the exception the cat can offer ("Always allow")
	Paused   bool      `json:"paused,omitempty"` // the program was put on pause until the user answers
	Combo    int       `json:"combo,omitempty"`  // how many different warning signs this program raised within a few minutes
}

// Techniques for which an angry alert (70+) is already enough to pause:
// destroying or encrypting files, and stealing passwords, cookies or keys.
var pauseFrom70 = []string{"T1486", "T1490", "T1485", // ransomware, backups deleted, wiping
	"T1003", "T1555", "T1539", "T1552", "T1185", "T1056"} // password stores, browser logins and cookies, keys, browser hijack, fake password windows

// Rules for which an angry alert (70+) is enough to pause, whatever their
// technique: code found running from memory. (A hidden program alone scores
// 62 and is not paused: honest self-unpacking software shows that too.)
var pauseRules70 = map[string]bool{"MEM-THREAD": true, "MEM-PROGRAM": true, "NIX-MEMFD-EXEC": true,
	// a crypto wallet being opened or copied: gone in seconds
	"NIX-WALLET": true, "ACC-WALLET": true,
	// a remote-control backdoor: someone can type commands while it runs
	"REVSHELL": true,
	// a program lying about what it is
	"MASQ-SYS": true, "RENAMED-TOOL": true, "DOUBLE-EXT": true, "NIX-MASQ": true,
	// Windows tools running code straight from the internet
	"LOL-MSHTA": true, "LOL-REGSVR32": true,
	// the first step of an attack: protections switched off, tracks erased,
	// administrator rights taken without asking. Pausing stops the next step.
	"AV-OFF": true, "FW-OFF": true, "LOG-CLEAR": true, "UAC-BYPASS": true,
	// code pushed into the browser, or a stranger posing as a part of it
	"SYS-THREAD-BROWSER": true, "BROWSER-STRANGER": true,
	// a wallet opened by a stranger; code pushed into the desktop or out of a script tool; a build tool run on hidden code
	"WIN-ACC-WALLET": true, "WIN-ACC-DECOY": true, "SYS-THREAD-DESKTOP": true, "SYS-THREAD-SCRIPT": true,
	"SYS-BROWSER-WRITE": true, "LOL-MSBUILD": true, "SYS-DLL-IMPOSTOR": true,
}

// ShouldPause reports whether an alert is serious enough for the program
// behind it to be put on pause until the user answers (when that option is
// on): a furious alert, or an angry one about ransomware or password theft. It needs a known
// program, so only alerts that offer "stop it" qualify.
func ShouldPause(a *Alert) bool {
	if a == nil || a.Fix == nil {
		return false
	}
	// A command typed or pasted in the Run box (Win+R) that raised an angry
	// alert (70+: it fetches, hides or runs something): whatever it started is
	// paused. Scam pages ask for exactly that. Milder Run box alerts (an
	// unusual tool, an encoded command) only show the cat.
	if a.Fix.Kind == FixKillCmd {
		return a.Score >= 70
	}
	if a.Fix.Kind != FixKill {
		return false
	}
	if a.Score >= 90 {
		return true
	}
	if a.Score >= 70 {
		if a.Combo >= 2 { // several different warning signs from one program
			return true
		}
		if pauseRules70[a.RuleID] {
			return true
		}
		for _, t := range pauseFrom70 {
			if strings.HasPrefix(a.Mitre, t) {
				return true
			}
		}
	}
	return false
}

// Levels: 0 = only written in the notebook, 1..4 = the cat shows up.
const (
	LevelSilent   = 0
	LevelCurious  = 1 // 30-49
	LevelWary     = 2 // 50-69
	LevelAngry    = 3 // 70-89
	LevelFurious  = 4 // 90+
	ScoreShowFrom = 30
)

// LevelFor converts a 0-100 score to a cat mood.
func LevelFor(score int) int {
	switch {
	case score >= 90:
		return LevelFurious
	case score >= 70:
		return LevelAngry
	case score >= 50:
		return LevelWary
	case score >= ScoreShowFrom:
		return LevelCurious
	}
	return LevelSilent
}

// Rule is one detection.
type Rule struct {
	ID      string
	Title   string
	Explain string
	Advice  string
	Mitre   string
	Score   int

	Kinds    []string // event kinds this applies to; empty = any
	Channel  string   // restrict to one event log channel
	EventIDs []int

	Text        *regexp.Regexp   // must match the (expanded) text
	And         []*regexp.Regexp // all must match too
	Unless      *regexp.Regexp   // must NOT match
	Field       map[string]*regexp.Regexp
	FieldUnless map[string]*regexp.Regexp
	Custom      func(*Event) bool
	DynScore    func(*Event) int // overrides Score; <=0 means "no match"

	When      string // plain words for "pawlice docs", when the check is written in code
	Evidence  string // template like "{image} -> {targetimage}"
	Cooldown  time.Duration
	Threshold int // need this many hits ...
	Window    time.Duration

	IsText  bool   // generic text rule: also used to judge registry values, tasks, ...
	Custom2 bool   // written by the user (rules.json)
	Fix     string // "" = default, "none", "svc", "user", "kill-proc", "kill-source"
}

func re(p string) *regexp.Regexp { return regexp.MustCompile("(?is)" + p) }

var textKinds = []string{KindProc, KindScript, KindRunMRU, KindClipboard}

// tx builds a generic text rule.
func tx(id string, score int, mitre, title, explain, advice, pattern string) Rule {
	return Rule{ID: id, Score: score, Mitre: mitre, Title: title, Explain: explain, Advice: advice,
		Text: re(pattern), Kinds: textKinds, IsText: true}
}

// ev builds an event-log rule.
func ev(id string, score int, mitre, channel string, ids []int, title, explain, advice string) Rule {
	return Rule{ID: id, Score: score, Mitre: mitre, Title: title, Explain: explain, Advice: advice,
		Channel: channel, EventIDs: ids}
}

func (r Rule) and(p ...string) Rule {
	for _, s := range p {
		r.And = append(r.And, re(s))
	}
	return r
}
func (r Rule) unless(p string) Rule { r.Unless = re(p); return r }
func (r Rule) only(kinds ...string) Rule {
	r.Kinds = kinds
	return r
}
func (r Rule) field(name, p string) Rule {
	m := map[string]*regexp.Regexp{}
	for k, v := range r.Field {
		m[k] = v
	}
	m[name] = re(p)
	r.Field = m
	r.IsText = false
	return r
}
func (r Rule) fieldUnless(name, p string) Rule {
	m := map[string]*regexp.Regexp{}
	for k, v := range r.FieldUnless {
		m[k] = v
	}
	m[name] = re(p)
	r.FieldUnless = m
	return r
}
func (r Rule) custom(f func(*Event) bool) Rule { r.Custom = f; r.IsText = false; return r }
func (r Rule) dyn(f func(*Event) int) Rule     { r.DynScore = f; return r }
func (r Rule) show(t string) Rule              { r.Evidence = t; return r }
func (r Rule) fix(k string) Rule               { r.Fix = k; return r }
func (r Rule) cool(d time.Duration) Rule       { r.Cooldown = d; return r }
func (r Rule) atLeast(n int, w time.Duration) Rule {
	r.Threshold, r.Window = n, w
	return r
}

func (r *Rule) kindOK(kind string) bool {
	if len(r.Kinds) == 0 {
		return true
	}
	for _, k := range r.Kinds {
		if k == kind {
			return true
		}
	}
	return false
}

func (r *Rule) matches(e *Event, text string) bool {
	if !r.kindOK(e.Kind) {
		return false
	}
	if r.Channel != "" && r.Channel != e.Channel {
		return false
	}
	if len(r.EventIDs) > 0 {
		ok := false
		for _, id := range r.EventIDs {
			if id == e.ID {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if r.Text != nil && !r.Text.MatchString(text) {
		return false
	}
	for _, a := range r.And {
		if !a.MatchString(text) {
			return false
		}
	}
	if r.Unless != nil && r.Unless.MatchString(text) {
		return false
	}
	for k, x := range r.Field {
		if !x.MatchString(e.Fields[k]) {
			return false
		}
	}
	for k, x := range r.FieldUnless {
		if x.MatchString(e.Fields[k]) {
			return false
		}
	}
	if r.Custom != nil && !r.Custom(e) {
		return false
	}
	return true
}

// matchesText is used when judging free text (a registry value, a task
// action...): only the text conditions apply.
func (r *Rule) matchesText(text string) bool {
	if !r.IsText || r.Text == nil || !r.Text.MatchString(text) {
		return false
	}
	for _, a := range r.And {
		if !a.MatchString(text) {
			return false
		}
	}
	if r.Unless != nil && r.Unless.MatchString(text) {
		return false
	}
	return true
}

// Fix is a one-tap remedy the cat can offer with an alert. The question must
// stay short and plain: the user only answers Yes or No.
type Fix struct {
	Kind     string `json:"kind"`
	Question string `json:"question"`
	Target   string `json:"target,omitempty"`
	Arg      string `json:"arg,omitempty"`
	Old      string `json:"old,omitempty"`
	// For "kill": the program that launched the tool the alert is about
	// (pid and path), when there is one. It is what gets paused, and then
	// stopped on Yes, instead of the tool, which has usually finished.
	Up    string `json:"up,omitempty"`
	UpArg string `json:"upArg,omitempty"`
}

// Fix kinds. The first group needs the background service (administrator
// power); the last two are done by the cat itself in the user's session.
const (
	FixKill        = "kill"       // Target = pid, Arg = program path
	FixKillCmd     = "kill-cmd"   // Arg = command line typed in the Run box
	FixRegDelete   = "reg-delete" // Target = key, Arg = value name
	FixRegSet      = "reg-set"    // same, Old = value to put back
	FixQuarantine  = "quarantine" // Target = file
	FixTaskOff     = "task-off"   // Target = task name
	FixSvcOff      = "svc-off"    // Target = service name
	FixUserOff     = "user-off"   // Target = account name
	FixClipClear   = "clip-clear" // done by the agent
	FixUserFileOff = "user-file"  // Target = file in the user's Downloads, done by the agent
	FixLineDel     = "line-del"   // Target = text file, Arg = the line to take out (Linux and Mac)
)

// Local reports whether the agent can apply the fix without the service.
func (f *Fix) Local() bool { return f.Kind == FixClipClear || f.Kind == FixUserFileOff }
