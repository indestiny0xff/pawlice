package rules

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Allow is one exception: something the user said is fine, so the cat does
// not warn about it again. An exception always belongs to one rule and is as
// narrow as the rule permits.
type Allow struct {
	N       int       `json:"n"`                 // number shown by "pawlice allow list"
	Rule    string    `json:"rule"`              // the rule or watch it silences
	By      string    `json:"by"`                // how it recognises the thing, see the By* constants
	Program string    `json:"program,omitempty"` // program path (or bare name)
	Parent  string    `json:"parent,omitempty"`  // name of the program that started it
	Text    string    `json:"text,omitempty"`    // exact command, entry or file name (long ones are stored as a fingerprint)
	Label   string    `json:"label,omitempty"`   // plain words, for people
	Added   time.Time `json:"added"`
	Until   time.Time `json:"until,omitzero"` // when it stops counting; zero = it never does
}

// Expired reports whether the exception has run out.
func (a *Allow) Expired(now time.Time) bool { return !a.Until.IsZero() && now.After(a.Until) }

// Lasts says in plain words until when the exception counts.
func (a *Allow) Lasts(now time.Time) string {
	switch {
	case a.Until.IsZero():
		return "always"
	case a.Expired(now):
		return "ran out"
	case a.Until.Sub(now) < 48*time.Hour:
		return a.Until.Format("2006-01-02 15:04")
	}
	return a.Until.Format("2006-01-02")
}

// DefaultSpan is how long an exception added from the command line lasts
// when no duration is given.
const DefaultSpan = "+5y"

// ParseSpan reads a duration such as +5y, +6M, +2w, +30d, +12h, +45m or +90s
// (y years, M months, w weeks, d days, h hours, m minutes, s seconds; mind the
// capital M for months) and returns the moment it ends, counted from now.
// "forever" gives the zero time: no end.
func ParseSpan(s string, now time.Time) (time.Time, error) {
	bad := fmt.Errorf("%q is not a duration I understand. Write + a number and a unit: +5y (years), +6M (months), +2w (weeks), +30d (days), +12h (hours), +45m (minutes), +90s (seconds), or +forever", s)
	t := strings.TrimPrefix(strings.TrimSpace(s), "+")
	switch strings.ToLower(t) {
	case "forever", "always":
		return time.Time{}, nil
	}
	if len(t) < 2 {
		return now, bad
	}
	n := 0
	for _, c := range t[:len(t)-1] {
		if c < '0' || c > '9' || n > 100000000 {
			return now, bad
		}
		n = n*10 + int(c-'0')
	}
	if n == 0 {
		return now, bad
	}
	var end time.Time
	switch t[len(t)-1] {
	case 'y', 'Y':
		end = now.AddDate(min(n, 5000), 0, 0)
	case 'M':
		end = now.AddDate(0, min(n, 60000), 0)
	case 'w', 'W':
		end = now.AddDate(0, 0, 7*min(n, 250000))
	case 'd', 'D':
		end = now.AddDate(0, 0, min(n, 1800000))
	case 'h', 'H':
		end = now.Add(time.Duration(n) * time.Hour)
	case 'm':
		end = now.Add(time.Duration(n) * time.Minute)
	case 's', 'S':
		end = now.Add(time.Duration(n) * time.Second)
	default:
		return now, bad
	}
	return end, nil
}

// The ways an exception can recognise something.
const (
	ByRule    = "rule"    // the whole rule is switched off
	ByProgram = "program" // this program (and, when known, the program that started it)
	ByCommand = "command" // this exact command
	ByEntry   = "entry"   // this exact start-up entry, setting or line
	ByFile    = "file"    // a file with this name
	BySame    = "same"    // the exact same thing happening again
	BySite    = "site"    // downloads from this site
	ByPattern = "pattern" // a command, entry or path that fits a pattern (regular expression)
)

// CheckPattern says whether a pattern can be used as an exception.
func CheckPattern(p string) error {
	p = strings.TrimSpace(p)
	if p == "" {
		return fmt.Errorf("the pattern is empty")
	}
	if len(p) > 500 {
		return fmt.Errorf("the pattern is too long (500 characters at most)")
	}
	x, err := regexp.Compile(p)
	if err != nil {
		return fmt.Errorf("this is not a pattern I can read: %v", err)
	}
	if x.MatchString("") || x.MatchString("x") {
		return fmt.Errorf("this pattern fits anything at all; to silence a whole rule use: pawlice rules off <RULE>")
	}
	return nil
}

var (
	patMu    sync.Mutex
	patCache = map[string]*regexp.Regexp{}
)

// pattern compiles (once) the pattern of an exception; nil when it is bad.
func (e *Engine) pattern(p string) *regexp.Regexp {
	key := p
	if e.os == "windows" {
		key = "(?i)" + p // Windows does not tell capitals from small letters
	}
	patMu.Lock()
	defer patMu.Unlock()
	if x, ok := patCache[key]; ok {
		return x
	}
	if len(patCache) > 500 {
		patCache = map[string]*regexp.Regexp{}
	}
	var x *regexp.Regexp
	if CheckPattern(p) == nil {
		x, _ = regexp.Compile(key)
	}
	patCache[key] = x
	return x
}

// identity is everything stable we know about what an alert is about. An
// exception matches when each part it mentions is equal.
type identity struct {
	program, parent, text string
	raw                   string // the text before long ones are replaced by a fingerprint, for patterns
	through               bool   // parent is the script found higher in the chain, not the direct parent
}

// NormText makes a command or entry comparable: spaces collapsed, and very
// long texts replaced by a fingerprint.
func NormText(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 300 {
		sum := sha256.Sum256([]byte(s))
		return "sha256:" + hex.EncodeToString(sum[:16])
	}
	return s
}

// flat collapses the spaces of a text, like NormText, but keeps long texts whole.
func flat(s string) string { return strings.Join(strings.Fields(s), " ") }

func baseName(p string) string {
	p = strings.Trim(strings.TrimSpace(p), `"'`)
	return p[strings.LastIndexAny(p, `\/`)+1:]
}

// firstProgram returns the program name at the start of a command line.
func firstProgram(cmd string) string {
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return ""
	}
	if cmd[0] == '"' {
		if i := strings.IndexByte(cmd[1:], '"'); i >= 0 {
			return baseName(cmd[1 : 1+i])
		}
	}
	if strings.ContainsAny(cmd, `\`) && strings.Contains(strings.ToLower(cmd), ".exe") { // Windows path, maybe with spaces
		i := strings.Index(strings.ToLower(cmd), ".exe")
		return baseName(cmd[:i+4])
	}
	return baseName(strings.Fields(cmd)[0])
}

// Tools that run whatever they are told to: allowing "this program" would
// allow far too much, so for them only the exact command can be allowed.
var genericTools = map[string]bool{"powershell": true, "pwsh": true, "cmd": true, "mshta": true, "wscript": true, "cscript": true,
	"rundll32": true, "regsvr32": true, "certutil": true, "bitsadmin": true, "msiexec": true, "wmic": true, "conhost": true,
	"schtasks": true, "reg": true, "net": true, "net1": true, "sc": true, "forfiles": true, "explorer": true, "svchost": true,
	"dllhost": true, "taskhostw": true, "installutil": true, "msbuild": true, "regasm": true, "odbcconf": true, "at": true,
	"curl": true, "wget": true, "fetch": true, "bash": true, "sh": true, "zsh": true, "dash": true, "ksh": true, "fish": true,
	"perl": true, "ruby": true, "node": true, "php": true, "lua": true, "osascript": true, "nc": true, "ncat": true, "netcat": true,
	"socat": true, "sudo": true, "su": true, "doas": true, "env": true, "nohup": true, "setsid": true, "xargs": true, "busybox": true,
	"java": true, "dotnet": true, "ssh": true, "scp": true, "base64": true, "openssl": true, "dd": true, "cat": true, "cp": true,
	"mv": true, "rm": true, "tar": true, "zip": true, "chmod": true, "chown": true, "crontab": true, "systemctl": true,
	"launchctl": true, "security": true, "defaults": true, "sqlite3": true, "find": true, "grep": true, "head": true, "tail": true,
	"tee": true, "echo": true, "printf": true, "true": true, "runuser": true, "pkexec": true, "timeout": true, "awk": true, "sed": true}

func generic(image string) bool {
	b := strings.ToLower(baseName(image))
	b = strings.TrimSuffix(b, ".exe")
	return b == "" || genericTools[b] || strings.HasPrefix(b, "python")
}

func (e *Engine) same(a, b string) bool {
	if e.os == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func (e *Engine) sameProgram(want, got string) bool {
	if want == "" {
		return true
	}
	if got == "" {
		return false
	}
	if !strings.ContainsAny(want, `\/`) { // a bare name matches any folder
		return e.same(strings.TrimSuffix(strings.ToLower(want), ".exe"), strings.TrimSuffix(strings.ToLower(baseName(got)), ".exe"))
	}
	return e.same(want, got)
}

// allowedLocked reports whether an exception covers this. e.mu must be held.
func (e *Engine) allowedLocked(rule string, id identity) bool {
	now := time.Now()
	for i := range e.allows {
		a := &e.allows[i]
		if !strings.EqualFold(a.Rule, rule) || a.Expired(now) {
			continue
		}
		if a.By == ByRule {
			return true
		}
		if a.Program == "" && a.Parent == "" && a.Text == "" {
			continue // an empty exception allows nothing
		}
		if !e.sameProgram(a.Program, id.program) {
			continue
		}
		if a.Parent != "" && !e.sameProgram(baseName(a.Parent), id.parent) {
			continue
		}
		if a.By == ByPattern {
			x := e.pattern(a.Text)
			if x == nil || id.raw == "" || !x.MatchString(id.raw) {
				continue
			}
			return true
		}
		if a.Text != "" && !e.same(a.Text, id.text) {
			continue
		}
		return true
	}
	return false
}

// identify collects what is stable about an event, for one rule.
func (e *Engine) identify(r *Rule, ev *Event) identity {
	id := identity{program: strings.TrimSpace(ev.F("image"))}
	if p := ev.F("parent"); p != "" {
		id.parent = firstProgram(p)
	}
	if img, _ := starterOf(r, ev); img != "" {
		id.parent, id.through = baseName(img), true
	}
	switch ev.Kind {
	case KindProc, KindScript, KindRunMRU, KindClipboard, KindDownload:
		t := ev.Text
		if t == "" {
			t = ev.F("cmdline")
		}
		id.text, id.raw = NormText(t), flat(t)
		if r != nil && r.ID == DownloadSourceID {
			_, site, _ := originHit(ev)
			id.text = "site:" + site
		}
	case KindAccess, KindFiles:
		id.text, id.raw = NormText(ev.F("path")), flat(ev.F("path"))
	default:
		t := ev.Text
		if r != nil && r.Evidence != "" {
			t = fill(r.Evidence, ev)
		}
		id.text, id.raw = NormText(t), flat(t)
	}
	return id
}

func short(s string, n int) string {
	if strings.HasPrefix(s, "sha256:") {
		return "this exact (long) text"
	}
	return clip(s, n)
}

// propose picks the narrowest sensible exception for an alert, or nil when
// this kind of alert must never be silenced from the cat's window.
func (e *Engine) propose(r *Rule, ev *Event, id identity) *Allow {
	if r.Threshold > 0 || r.ID == reconRule.ID || ev.Kind == KindFiles {
		return nil // counted events and ransomware signs have nothing stable to allow
	}
	a := &Allow{Rule: r.ID}
	program := func(withParent bool) *Allow {
		a.By, a.Program = ByProgram, id.program
		a.Label = "the program " + baseName(id.program)
		if withParent && id.parent != "" {
			a.Parent = id.parent
			a.Label += " when it is started by " + id.parent
		}
		return a
	}
	textual := func(by, what string) *Allow {
		if id.text == "" || id.text == "?" {
			return nil
		}
		a.By, a.Text = by, id.text
		a.Label = what + ": " + short(id.text, 110)
		return a
	}
	switch ev.Kind {
	case KindProc:
		if id.through { // "taskkill" alone would allow every script: keep the command and the script together
			if t := textual(ByCommand, "this exact command"); t != nil {
				t.Parent = id.parent
				t.Label += ", when it is started through " + id.parent
				return t
			}
			return nil
		}
		if !generic(id.program) {
			return program(true)
		}
		return textual(ByCommand, "this exact command")
	case KindScript, KindRunMRU:
		return textual(ByCommand, "this exact command")
	case KindClipboard:
		return textual(ByCommand, "this exact copied text")
	case KindDownload:
		if r.ID == DownloadSourceID {
			if id.text == "site:" {
				return nil
			}
			a.By, a.Text, a.Label = BySite, id.text, "downloads from the site "+strings.TrimPrefix(id.text, "site:")
			return a
		}
		return textual(ByFile, "a downloaded file named")
	case KindAccess:
		if id.program == "" {
			return nil
		}
		return program(false)
	default: // other log records
		if !generic(id.program) {
			return program(false)
		}
		return textual(BySame, "this exact thing")
	}
}

func changeIdentity(c *Change) identity {
	what := c.New
	if c.Detail != "" {
		what = c.Detail
	}
	parts := []string{prettyKey(c.Scope), c.Name, what}
	if c.Deleted {
		parts = append(parts, "(removed)")
	}
	t := strings.Join(parts, " | ")
	return identity{text: NormText(t), raw: flat(t)}
}

// ----------------------------------------------------------------- storage

// LoadAllow reads an exceptions file. A missing file is an empty list.
func LoadAllow(path string) ([]Allow, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Allow
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("%s is damaged: %v", path, err)
	}
	return out, nil
}

func saveAllow(path string, list []Allow) error {
	b, _ := json.MarshalIndent(list, "", "  ")
	tmp := path + ".new"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0o644)
	return os.Rename(tmp, path)
}

func sameAllow(a, b *Allow) bool {
	return strings.EqualFold(a.Rule, b.Rule) && a.By == b.By && a.Program == b.Program && a.Parent == b.Parent && a.Text == b.Text
}

// AddAllow stores an exception and returns it with its number. Adding the
// same one twice keeps a single copy, with the duration given last.
func AddAllow(path string, a Allow) (Allow, error) {
	list, err := LoadAllow(path)
	if err != nil {
		return a, err
	}
	max := 0
	for i := range list {
		if sameAllow(&list[i], &a) {
			if list[i].Until.Equal(a.Until) {
				return list[i], nil
			}
			list[i].Until = a.Until
			return list[i], saveAllow(path, list)
		}
		if list[i].N > max {
			max = list[i].N
		}
	}
	if a.N > max+1 { // a list may start its numbers higher (a user's own list)
		max = a.N - 1
	}
	a.N = max + 1
	if a.Added.IsZero() {
		a.Added = time.Now()
	}
	return a, saveAllow(path, append(list, a))
}

// EditAllow changes exception number n in place (it keeps its number and its
// date) and returns the result. found is false when the file has no such
// number. change may refuse by returning an error.
func EditAllow(path string, n int, change func(*Allow) error) (out Allow, found bool, err error) {
	list, err := LoadAllow(path)
	if err != nil {
		return out, false, err
	}
	for i := range list {
		if list[i].N != n {
			continue
		}
		a := list[i]
		if err := change(&a); err != nil {
			return list[i], true, err
		}
		for j := range list {
			if j != i && sameAllow(&list[j], &a) {
				return list[i], true, fmt.Errorf("exception #%d already covers exactly that", list[j].N)
			}
		}
		list[i] = a
		return a, true, saveAllow(path, list)
	}
	return out, false, nil
}

// RemoveAllow deletes the exceptions for which pick says yes and returns them.
func RemoveAllow(path string, pick func(*Allow) bool) ([]Allow, error) {
	list, err := LoadAllow(path)
	if err != nil {
		return nil, err
	}
	var keep, gone []Allow
	for i := range list {
		if pick(&list[i]) {
			gone = append(gone, list[i])
		} else {
			keep = append(keep, list[i])
		}
	}
	if len(gone) == 0 {
		return nil, nil
	}
	return gone, saveAllow(path, keep)
}

// Describe says in plain words what an exception covers.
func (a *Allow) Describe() string {
	switch {
	case a.By == ByRule:
		return "everything (the whole rule is switched off)"
	case a.Label != "":
		return a.Label
	}
	var p []string
	if a.Program != "" {
		p = append(p, "program "+a.Program)
	}
	if a.Parent != "" {
		p = append(p, "started by "+a.Parent)
	}
	if a.Text != "" && a.By == ByPattern {
		p = append(p, "anything that fits the pattern "+short(a.Text, 110))
	} else if a.Text != "" {
		p = append(p, "text "+short(a.Text, 110))
	}
	return strings.Join(p, ", ")
}

// SetAllow replaces the exceptions of a running engine.
func (e *Engine) SetAllow(list []Allow) {
	e.mu.Lock()
	e.allows = append([]Allow(nil), list...)
	e.mu.Unlock()
}

// FollowAllow loads the exceptions from the given files now and again
// whenever one of them changes, until stop is closed.
func (e *Engine) FollowAllow(stop <-chan struct{}, logf func(string, ...any), paths ...string) {
	last := ""
	for {
		stamp := ""
		for _, p := range paths {
			if st, err := os.Stat(p); err == nil {
				stamp += fmt.Sprintf("%s:%d:%d;", p, st.Size(), st.ModTime().UnixNano())
			}
		}
		if stamp != last {
			last = stamp
			var all []Allow
			for _, p := range paths {
				list, err := LoadAllow(p)
				if err != nil {
					logf("exceptions not loaded: %v", err)
					continue
				}
				all = append(all, list...)
			}
			sort.SliceStable(all, func(i, j int) bool { return all[i].N < all[j].N })
			e.SetAllow(all)
			logf("%d exception(s) in the allow list", len(all))
		}
		select {
		case <-stop:
			return
		case <-time.After(time.Second):
		}
	}
}
