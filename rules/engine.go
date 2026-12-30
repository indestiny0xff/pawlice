package rules

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

const defaultCooldown = 45 * time.Second

// How much of a command or script an alert keeps as "what I saw". The cat's
// bubble shows the first lines and the rest on demand.
const evidenceMax = 1500

// Engine scores events. It is safe for concurrent use.
type Engine struct {
	os      string // "windows", "linux" or "darwin"
	rules   []Rule
	text    []Rule
	amps    []amp
	ampRes  []*regexp.Regexp
	tools   map[string]string
	ncustom int     // how many of the last rules are the user's own
	allows  []Allow // what the user said is fine
	mu      sync.Mutex
	last    map[string]time.Time
	hits    map[string][]time.Time
	recon   map[string]time.Time
	seq     int
	// when a command last force-closed a browser
	browserKill time.Time
	// warning signs raised lately, per program (see combine)
	combo map[string]map[string]comboSeen
	Now   func() time.Time
}

// NewEngine returns a ready engine with the Windows rules.
func NewEngine() *Engine { return NewEngineFor("windows") }

// Unix reports whether the engine uses the Linux or Mac rules.
func (e *Engine) Unix() bool { return e.os != "windows" }

// Count returns how many rules the engine has loaded.
func (e *Engine) Count() int { return len(e.rules) }

// NewEngineFor returns an engine loaded with the rules of one operating
// system: "windows", "linux" or "darwin".
func NewEngineFor(os string) *Engine {
	e := newEngine()
	e.os = os
	switch os {
	case "linux", "darwin":
		e.rules, e.text, e.amps, e.tools = RulesFor(os), UnixTextFor(os), unixAmplifiers, map[string]string{}
	default:
		e.os, e.rules, e.text, e.amps, e.tools = "windows", All, TextRules, amplifiers, reconTools
	}
	for _, a := range e.amps {
		e.ampRes = append(e.ampRes, re(a.re))
	}
	return e
}

func newEngine() *Engine {
	return &Engine{last: map[string]time.Time{}, hits: map[string][]time.Time{}, recon: map[string]time.Time{}, Now: time.Now}
}

var (
	reUnixB64  = regexp.MustCompile(`(?i)(?:echo|printf)\s+(?:-[ne]+\s+)?["']?([A-Za-z0-9+/]{24,}={0,2})["']?\s*\|\s*base64\s+(?:-d|-D|--decode)`)
	reEnc      = regexp.MustCompile(`(?i)-e(?:nc|ncodedcommand|c)?\s+["']?([A-Za-z0-9+/]{24,}={0,2})`)
	reB64      = regexp.MustCompile(`(?i)frombase64string\(\s*["']([A-Za-z0-9+/]{24,}={0,2})["']`)
	deobf      = strings.NewReplacer("^", "", "`", "", "'+'", "", `"+"`, "", "' + '", "", `" + "`, "")
	reSelf     = regexp.MustCompile(`(?i)\\pawlice\\pawlice\.exe|\\pawlice\.exe["']?\s+(agent|service)\b|(^|/)pawlice\s+(agent|service|debug|install|uninstall)\b|^/(opt|usr/local)/pawlice/`)
	reTmpl     = regexp.MustCompile(`\{([^{}]+)\}`)
	reconTools = map[string]string{"whoami": "whoami", "systeminfo": "systeminfo", "ipconfig": "ipconfig", "net": "net", "net1": "net",
		"nltest": "nltest", "tasklist": "tasklist", "quser": "quser", "qwinsta": "quser", "arp": "arp", "route": "route",
		"netstat": "netstat", "nslookup": "nslookup", "hostname": "hostname", "cmdkey": "cmdkey", "driverquery": "driverquery"}

	// content judging
	reCLol     = re(`\b(powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|conhost|cmd(\.exe)?["']?\s+/[ck])`)
	reCTemp    = re(`\\users\\public\\|\\windows\\temp\\|\\appdata\\local\\temp\\|\\\$recycle|%temp%|\$env:temp|\\perflogs\\|\\downloads\\|` + winOddCmd)
	reCAppData = re(`\\appdata\\|\\programdata\\|%appdata%|%localappdata%|%programdata%`)
	reCURL     = re(`https?://|ftp://`)
	reCScript  = re(`\.(vbs|vbe|js|jse|wsf|bat|cmd|ps1|hta|scr|pif)\b`)
	reCTrusted = re(`^\s*["']?(c:\\(program files( \(x86\))?|windows)\\|%programfiles|%systemroot%|%windir%)`)
)

func decodeB64(s string) string {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
		if err != nil {
			return ""
		}
	}
	if len(raw) < 8 {
		return ""
	}
	// UTF-16LE (what PowerShell -enc uses) if every other byte is mostly zero.
	zeros := 0
	for i := 1; i < len(raw); i += 2 {
		if raw[i] == 0 {
			zeros++
		}
	}
	if zeros*2 > len(raw)/2 {
		u := make([]uint16, len(raw)/2)
		for i := range u {
			u[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
		}
		return string(utf16.Decode(u))
	}
	printable := 0
	for _, b := range raw {
		if b == '\n' || b == '\r' || b == '\t' || (b >= 32 && b < 127) {
			printable++
		}
	}
	if printable*10 >= len(raw)*9 {
		return string(raw)
	}
	return ""
}

// Expand returns the text plus de-obfuscated and base64-decoded versions of
// it, so that hiding a command doesn't hide it from the rules.
func Expand(text string) (full, decoded string) {
	if len(text) > 200_000 {
		text = text[:200_000]
	}
	full = text
	for depth := 0; depth < 3; depth++ {
		found := ""
		for _, rx := range []*regexp.Regexp{reEnc, reB64, reUnixB64} {
			for _, m := range rx.FindAllStringSubmatch(text, 4) {
				if d := decodeB64(m[1]); d != "" {
					found += d + "\n"
				}
			}
		}
		if found == "" {
			break
		}
		decoded += found
		full += "\n" + found
		text = found
	}
	if d := deobf.Replace(full); d != full {
		full += "\n" + d
	}
	return full, strings.TrimSpace(decoded)
}

func clip(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

func fill(tmpl string, e *Event) string {
	return reTmpl.ReplaceAllStringFunc(tmpl, func(m string) string {
		v := strings.TrimSpace(e.F(m[1 : len(m)-1]))
		if v == "" {
			return "?"
		}
		return clip(v, 160)
	})
}

type hit struct {
	r     *Rule
	score int
}

func (e *Engine) threshold(r *Rule, now time.Time) bool {
	h := e.hits[r.ID]
	keep := h[:0]
	for _, t := range h {
		if now.Sub(t) <= r.Window {
			keep = append(keep, t)
		}
	}
	keep = append(keep, now)
	if len(keep) >= r.Threshold {
		e.hits[r.ID] = nil
		return true
	}
	e.hits[r.ID] = keep
	return false
}

func (e *Engine) reconHit(ev *Event, now time.Time) bool {
	img := strings.ToLower(ev.F("image"))
	base := strings.TrimSuffix(img[strings.LastIndexAny(img, `\/`)+1:], ".exe")
	tool, ok := e.tools[base]
	if !ok {
		return false
	}
	e.recon[tool] = now
	n := 0
	for k, t := range e.recon {
		if now.Sub(t) > 90*time.Second {
			delete(e.recon, k)
			continue
		}
		n++
	}
	return n >= 4
}

func (e *Engine) newID(now time.Time) string {
	e.seq++
	return fmt.Sprintf("%d-%d", now.UnixMilli(), e.seq)
}

// Evaluate scores one event. It returns nil when nothing matched (or when the
// same thing was already reported moments ago).
func (e *Engine) Evaluate(ev *Event) *Alert {
	if ev.Kind == KindRunMRU {
		ev.Text = strings.TrimSuffix(ev.Text, `\1`)
	}
	if reSelf.MatchString(ev.Text) || reSelf.MatchString(ev.F("image")) || reSelf.MatchString(ev.F("parent")) {
		return nil
	}
	text, decoded := Expand(ev.Text)
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.Now()

	if (ev.Kind == KindProc || ev.Kind == KindScript || ev.Kind == KindRunMRU) && reBrowserKill.MatchString(text) {
		e.browserKill = now
	}
	var hits []hit
	all := e.rules
	for i := range all {
		r := &all[i]
		if !r.matches(ev, text) {
			continue
		}
		s := r.Score
		if r.DynScore != nil {
			s = r.DynScore(ev)
		}
		if s <= 0 {
			continue
		}
		if r.Threshold > 0 && !e.threshold(r, now) {
			continue
		}
		hits = append(hits, hit{r, s})
	}
	if ev.Kind == KindProc && e.reconHit(ev, now) {
		e.recon = map[string]time.Time{}
		hits = append(hits, hit{&reconRule, reconRule.Score})
	}
	if len(e.allows) > 0 { // drop what the user said is fine; other rules still apply
		keep := hits[:0]
		for _, h := range hits {
			if !e.allowedLocked(h.r.ID, e.identify(h.r, ev)) {
				keep = append(keep, h)
			}
		}
		hits = keep
	}
	if len(hits) == 0 {
		return nil
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].score > hits[j].score })
	top := hits[0]
	score := top.score
	var also []string
	for _, h := range hits[1:] {
		if h.score >= ScoreShowFrom {
			also = append(also, h.r.Title)
			score += 4
		}
	}
	if top.r.IsText {
		for i, a := range e.ampRes {
			if a.MatchString(text) {
				score += 4
				also = append(also, "It also tried to stay unseen ("+e.amps[i].what+")")
			}
		}
	}
	if score > top.score+12 {
		score = top.score + 12
	}
	if ev.Kind == KindRunMRU && !strings.HasPrefix(top.r.ID, "CF-") {
		score += 8
	}
	// Close the browser, then start it again under remote control: together
	// that is a stealer unlocking the files and taking the logins.
	if browserDriven[top.r.ID] && !e.browserKill.IsZero() && now.Sub(e.browserKill) < browserKillWindow {
		if score < 92 {
			score = 92
		}
		also = append([]string{"A command had just force-closed your browser"}, also...)
	}
	if score > 100 {
		score = 100
	}
	if ev.Kind == KindClipboard && score < 60 {
		return nil
	}
	cd := top.r.Cooldown
	if cd == 0 {
		cd = defaultCooldown
	}
	if t, ok := e.last[top.r.ID]; ok && now.Sub(t) < cd {
		return nil
	}
	e.last[top.r.ID] = now

	a := &Alert{ID: e.newID(now), Time: now, RuleID: top.r.ID, Mitre: top.r.Mitre, Score: score, Level: LevelFor(score),
		Title: fill(top.r.Title, ev), Explain: fill(top.r.Explain, ev), Advice: top.r.Advice, Source: ev.Source, Also: also}
	switch {
	case top.r.Evidence != "":
		a.Evidence = fill(top.r.Evidence, ev)
	case ev.F("cmdline") != "":
		a.Evidence = clip(ev.F("cmdline"), evidenceMax)
	default:
		a.Evidence = clip(ev.Text, evidenceMax)
	}
	if decoded != "" {
		a.Evidence = clip(a.Evidence, 180) + "  ⇒ decoded: " + clip(decoded, 220)
	}
	a.Fix = fixFor(top.r, ev, a.Level)
	// Two different warning signs from the same program within a few minutes
	// are rarely a coincidence: together they are serious.
	if before := e.combine(a, now); len(before) > 0 {
		a.Combo = len(before) + 1
		want := 82
		if len(before) >= 2 {
			want = 92
		}
		if a.Score < want {
			a.Score = want
			a.Level = LevelFor(a.Score)
		}
		a.Also = append([]string{"A moment ago the same program also did this: " + strings.Join(before, "; ")}, a.Also...)
	}
	a.Allow = e.propose(top.r, ev, e.identify(top.r, ev))
	switch ev.Kind {
	case KindClipboard:
		if top.r.ID != "CLIP-CMD" {
			a.Title = "Don't paste what you just copied!"
		}
		a.Explain = "A command just landed in your clipboard. " + a.Explain + " Scam pages (fake \"I'm not a robot\" checks) copy commands like this for you and then ask you to paste them."
		a.Advice = "Don't paste it into the Run box (Win+R), PowerShell or a terminal. Close the page that asked you to."
		if e.Unix() {
			a.Explain = "A command just landed in your clipboard. " + fill(top.r.Explain, ev) + " Scam pages (fake \"I'm not a robot\" checks, fake fixes) copy commands like this for you and then ask you to paste them into a terminal."
			a.Advice = "Don't paste it into a terminal. Close the page that asked you to."
		}
	case KindRunMRU:
		if !strings.HasPrefix(top.r.ID, "CF-") {
			a.Explain += " It was typed or pasted into the Run box (Win+R) or the Explorer address bar, which is exactly what scam pages ask people to do (the trick is called ClickFix)."
			a.Mitre = "T1204.004"
		}
	}
	return a
}

// judge looks at free text (a registry value, a task action...) and says how
// suspicious the thing it points to is.
func (e *Engine) judge(base int, text string) (int, []string) {
	full, _ := Expand(text)
	if e.Unix() {
		return e.judgeUnix(base, text, full)
	}
	s := base
	var why []string
	lol := reCLol.MatchString(full)
	if lol {
		s += 25
		why = append(why, "It runs through a command-line tool instead of being a normal program")
	}
	if reCTemp.MatchString(full) {
		s += 25
		why = append(why, "It lives in a temporary or public folder")
	} else if reCAppData.MatchString(full) {
		s += 10
	}
	if reCURL.MatchString(full) {
		s += 20
		why = append(why, "It contains a web address")
	}
	if reCScript.MatchString(full) {
		s += 15
		why = append(why, "It is a script, not a regular program")
	}
	if !lol && reCTrusted.MatchString(text) {
		s -= 15
	}
	best := 0
	for i := range e.text {
		r := &e.text[i]
		if r.matchesText(full) && r.Score > best {
			best = r.Score
			why = append([]string{r.Title}, why...)
		}
	}
	if best > 0 {
		if best+5 > s {
			s = best + 5
		} else {
			s += 5
		}
	}
	if s > 100 {
		s = 100
	}
	if s < 0 {
		s = 0
	}
	if len(why) > 3 {
		why = why[:3]
	}
	return s, why
}

// EvaluateChange scores a difference found by a watch.
func (e *Engine) EvaluateChange(c *Change) *Alert {
	w := c.Watch
	sep := `\`
	if e.Unix() {
		sep = "/"
	}
	if w.Kind != "" {
		if c.Deleted || strings.EqualFold(c.Name, "MRUList") || c.New == "" {
			return nil
		}
		return e.Evaluate(&Event{Kind: w.Kind, Source: "Run box history", Text: c.New, Time: time.Now()})
	}
	if c.Deleted && !w.OnDelete {
		return nil
	}
	if w.Cond != nil && !w.Cond(c) {
		return nil
	}
	content := c.New
	switch w.Type {
	case WDir:
		content = c.Name + " " + c.Detail
		if e.Unix() {
			content = c.Detail
		}
	case WTasks:
		content = c.Detail
	case WRegSubkeys:
		content = c.Name
	}
	if reSelf.MatchString(content) {
		return nil
	}
	score := w.Base
	if w.Score != nil {
		score = w.Score(c)
	}
	var also []string
	if w.Content {
		score, also = e.judge(score, content)
	}
	cid := changeIdentity(c)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.allowedLocked(w.ID, cid) {
		return nil
	}
	now := e.Now()
	a := &Alert{ID: e.newID(now), Time: now, RuleID: w.ID, Mitre: w.Mitre, Score: score, Level: LevelFor(score),
		Title: w.Title, Explain: w.Explain, Advice: w.Advice, Also: also, Source: "Registry watch"}
	switch w.Type {
	case WDir:
		a.Source = "Folder watch"
		a.Evidence = clip(c.Scope+sep+c.Name, 200)
		if c.Detail != "" {
			a.Evidence += "  ⇒ " + clip(c.Detail, 200)
		}
	case WTasks:
		a.Source = "Scheduled tasks"
		a.Evidence = clip(c.Name, 120) + "  ⇒ runs: " + clip(c.Detail, 280)
	case WFile:
		a.Source = "File watch"
		a.Evidence = clip(c.Detail, evidenceMax)
	case WRegSubkeys:
		a.Evidence = clip(c.Scope+`\`+c.Name, 400)
	default:
		if c.Deleted {
			a.Evidence = clip(prettyKey(c.Scope)+`\`+c.Name+"  (removed)", 400)
		} else {
			a.Evidence = clip(c.Name+" = "+c.New, 300) + "   in " + clip(prettyKey(c.Scope), 140)
		}
	}
	a.Fix = fixForChange(c, a.Level, e.Unix())
	if cid.text != "" {
		a.Allow = &Allow{Rule: w.ID, By: ByEntry, Text: cid.text, Label: "this exact entry: " + clip(a.Evidence, 110)}
	}
	if e.Unix() && w.Type != WDir && w.Type != WFile {
		a.Source = "File watch"
	}
	return a
}

var reSIDKey = regexp.MustCompile(`^HKU\\S-1-5-21-[\d-]+\\`)

// prettyKey shows a user's registry key the way people know it (HKCU).
func prettyKey(k string) string { return reSIDKey.ReplaceAllString(k, `HKCU\`) }
