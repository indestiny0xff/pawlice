package rules

import (
	"fmt"
	"sort"
	"strings"
)

// Entry is one line of the catalogue shown by "pawlice docs list".
type Entry struct {
	ID, Title, Mitre, What string // What: "rule", "watch" or "your rule"
	Score                  int
}

var moodNames = []string{"notebook only", "calm", "suspicious", "angry", "furious"}

// MoodName is the cat's mood for a score.
func MoodName(score int) string { return moodNames[LevelFor(score)] }

func osName(os string) string {
	switch os {
	case "linux":
		return "Linux"
	case "darwin":
		return "macOS"
	}
	return "Windows"
}

// Catalog lists every rule and watch of an operating system, plus the user's own.
func Catalog(os string, custom []Rule) []Entry {
	var out []Entry
	for _, r := range RulesFor(os) {
		out = append(out, Entry{r.ID, r.Title, r.Mitre, "rule", r.Score})
	}
	if os == "windows" {
		out = append(out, Entry{reconRule.ID, reconRule.Title, reconRule.Mitre, "rule", reconRule.Score})
	}
	for _, w := range WatchesFor(os) {
		out = append(out, Entry{w.ID, w.Title, w.Mitre, "watch", w.Base})
	}
	for _, r := range custom {
		out = append(out, Entry{r.ID, r.Title, r.Mitre, "your rule", r.Score})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

var kindWords = map[string]string{
	KindProc: "programs and commands as they start", KindScript: "PowerShell scripts as they run", KindRunMRU: "what is typed in the Run box (Win+R)",
	KindClipboard: "text that lands in the clipboard", KindDownload: "new files in the Downloads folder (their name, and the site they came from)", KindWinEvent: "Windows event log records",
	KindAccess: "programs opening files that hold secrets", KindFiles: "what happens to the documents folders", KindMemory: "the memory of programs that just started from an unusual folder or without a signature",
}

func pat(s string) string { return strings.TrimPrefix(s, "(?is)") }

func wrap(label, text string) string {
	return fmt.Sprintf("%s\n    %s\n", label, strings.ReplaceAll(text, "\n", "\n    "))
}

func describeRule(r *Rule, os string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s  -  %s\n", r.ID, r.Title)
	fmt.Fprintf(&b, "%s\n\n", strings.Repeat("=", len(r.ID)+5+len(r.Title)))
	kind := "Built-in rule"
	if r.Custom2 {
		kind = "One of your own rules (rules.json)"
	}
	fmt.Fprintf(&b, "%s for %s\n", kind, osName(os))
	if r.DynScore != nil {
		fmt.Fprintf(&b, "Score:   worked out for each case by a built-in check (base %d)\n", r.Score)
	} else {
		fmt.Fprintf(&b, "Score:   %d  ->  cat mood: %s\n", r.Score, MoodName(r.Score))
	}
	if r.Mitre != "" {
		fmt.Fprintf(&b, "ATT&CK:  %s  (https://attack.mitre.org/techniques/%s/)\n", r.Mitre, strings.ReplaceAll(r.Mitre, ".", "/"))
	}
	b.WriteString("\nWHERE IT LOOKS\n")
	if len(r.Kinds) == 0 && r.Channel == "" {
		b.WriteString("    everything the patrol sees\n")
	}
	for _, k := range r.Kinds {
		fmt.Fprintf(&b, "    - %s\n", kindWords[k])
	}
	if r.Channel != "" {
		ids := ""
		if len(r.EventIDs) > 0 {
			ids = fmt.Sprintf(", event id %v", r.EventIDs)
		}
		fmt.Fprintf(&b, "    - the %q event log%s\n", r.Channel, ids)
	}
	b.WriteString("\nWHEN IT FIRES\n")
	n := 0
	cond := func(label, p string) {
		n++
		b.WriteString(wrap(fmt.Sprintf("  %d. %s", n, label), p))
	}
	if r.Text != nil {
		cond("the text matches this pattern (upper/lower case ignored):", pat(r.Text.String()))
	}
	for _, a := range r.And {
		cond("AND it also matches:", pat(a.String()))
	}
	if r.Unless != nil {
		cond("UNLESS it matches (then the rule stays quiet):", pat(r.Unless.String()))
	}
	var fs []string
	for k := range r.Field {
		fs = append(fs, k)
	}
	sort.Strings(fs)
	for _, k := range fs {
		cond(fmt.Sprintf("the field %q of the record matches:", k), pat(r.Field[k].String()))
	}
	fs = fs[:0]
	for k := range r.FieldUnless {
		fs = append(fs, k)
	}
	sort.Strings(fs)
	for _, k := range fs {
		cond(fmt.Sprintf("UNLESS the field %q matches:", k), pat(r.FieldUnless[k].String()))
	}
	if r.When != "" {
		for _, l := range strings.Split(r.When, "\n") {
			b.WriteString("  " + l + "\n")
		}
	}
	if r.Custom != nil {
		cond("AND a built-in check written in code agrees", "(see the rule's source in the rules/ folder of the repository)")
	}
	if r.Threshold > 0 {
		cond("AND it happened often enough:", fmt.Sprintf("%d times within %s", r.Threshold, r.Window))
	}
	b.WriteString("\n  Before matching, hidden text is revealed: base64 blobs are decoded and\n  simple scrambling (^ ` \"a\"+\"b\") is removed, so hiding a command does not hide it.\n")
	cd := r.Cooldown
	if cd == 0 {
		cd = defaultCooldown
	}
	fmt.Fprintf(&b, "  After firing, this rule stays quiet for %s (no repeated pop-ups).\n", cd)
	b.WriteString("\nWHAT THE CAT SAYS\n")
	b.WriteString(wrap("  Explanation:", r.Explain))
	b.WriteString(wrap("  Advice:", r.Advice))
	b.WriteString("\nWHAT HE OFFERS TO DO (only if you answer Yes)\n")
	switch r.Fix {
	case "none":
		b.WriteString("    nothing: this one only warns\n")
	case "svc":
		b.WriteString("    switch the new service off\n")
	case "user":
		b.WriteString("    lock the account\n")
	default:
		b.WriteString("    stop the program and everything it started (clipboard: empty it; download: lock the file away)\n")
	}
	return b.String()
}

var typeWords = map[string]string{
	WRegValues: "every value of a registry key", WRegNamed: "named values of a registry key", WRegSubVal: "one value in each sub-key of a registry key",
	WRegSubkeys: "the list of sub-keys of a registry key", WDir: "the files in a folder", WFile: "the lines of a text file", WTasks: "the scheduled tasks",
}

func describeWatch(w *Watch, os string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s  -  %s\n", w.ID, w.Title)
	fmt.Fprintf(&b, "%s\n\n", strings.Repeat("=", len(w.ID)+5+len(w.Title)))
	fmt.Fprintf(&b, "Built-in watch for %s (it remembers a state and reports what changes)\n", osName(os))
	if w.Mitre != "" {
		fmt.Fprintf(&b, "ATT&CK:  %s  (https://attack.mitre.org/techniques/%s/)\n", w.Mitre, strings.ReplaceAll(w.Mitre, ".", "/"))
	}
	every := w.Every
	if every <= 0 {
		every = 15
	}
	fmt.Fprintf(&b, "\nWHAT IT WATCHES  (%s, checked every %d s)\n", typeWords[w.Type], every)
	for _, h := range w.Hives {
		for _, p := range w.Paths {
			fmt.Fprintf(&b, "    %s\\%s\n", h, p)
		}
	}
	if len(w.Hives) == 0 {
		for _, p := range w.Paths {
			fmt.Fprintf(&b, "    %s\n", p)
		}
	}
	if len(w.Names) > 0 {
		fmt.Fprintf(&b, "    only: %s\n", strings.Join(w.Names, ", "))
	}
	b.WriteString("\nWHEN IT FIRES\n")
	b.WriteString("    The first time it sees a place, it only learns what is there (no alert).\n    After that, anything NEW or CHANGED there is reported")
	if w.OnDelete {
		b.WriteString(", and so is anything REMOVED")
	}
	b.WriteString(".\n")
	if w.Cond != nil {
		b.WriteString("    A built-in check written in code filters out harmless values.\n")
	}
	if w.Kind != "" {
		fmt.Fprintf(&b, "    The new text is then given to all the command rules, as: %s.\n", kindWords[w.Kind])
	}
	b.WriteString("\nHOW THE SCORE IS WORKED OUT\n")
	if w.Score != nil {
		b.WriteString("    By a built-in check that looks at the new value.\n")
	} else {
		fmt.Fprintf(&b, "    Starts at %d (%s).\n", w.Base, MoodName(w.Base))
	}
	if w.Content {
		b.WriteString("    Then what the new entry would run is judged:\n      +25 it goes through a command-line tool (a shell, a downloader...)\n      +25 it lives in a temporary or public folder (+10/+20 for other unusual places)\n      +20 it contains a web address\n      +10/15 it is a script\n      -15 it is a normal program in a system or applications folder\n    and if a command rule matches that text, the score becomes at least that rule's score + 5.\n")
	}
	b.WriteString("\nWHAT THE CAT SAYS\n")
	b.WriteString(wrap("  Explanation:", w.Explain))
	b.WriteString(wrap("  Advice:", w.Advice))
	b.WriteString("\nWHAT HE OFFERS TO DO (only if you answer Yes)\n")
	switch {
	case w.Fix == "none":
		b.WriteString("    nothing: this one only warns\n")
	case w.Fix == "user":
		b.WriteString("    lock the new account\n")
	case w.Type == WDir:
		b.WriteString("    move the file to a locked quarantine folder (nothing is deleted)\n")
	case w.Type == WTasks:
		b.WriteString("    switch the task off\n")
	case w.Type == WFile && os != "windows":
		b.WriteString("    take the new line out of the file (a copy of the file is kept)\n")
	case w.Type == WFile:
		b.WriteString("    nothing: this one only warns\n")
	default:
		b.WriteString("    remove the new value, or put the old one back\n")
	}
	return b.String()
}

// Describe explains one rule or watch in depth. ok is false when the id is unknown.
func Describe(os, id string, custom []Rule) (string, bool) {
	id = strings.ToUpper(strings.TrimSpace(id))
	for _, set := range [][]Rule{RulesFor(os), custom, {reconRule}} {
		for i := range set {
			if set[i].ID == id || set[i].ID == "MY-"+id {
				return describeRule(&set[i], os), true
			}
		}
	}
	ws := WatchesFor(os)
	for i := range ws {
		if ws[i].ID == id {
			return describeWatch(&ws[i], os), true
		}
	}
	return "", false
}

// Match is one rule that recognises a piece of text.
type Match struct {
	ID, Title string
	Score     int
}

// Try tells which rules recognise a command line, and what the cat would do.
func Try(os, text string, custom []Rule) ([]Match, *Alert) {
	full, _ := Expand(text)
	var out []Match
	for _, set := range [][]Rule{RulesFor(os), custom} {
		for i := range set {
			r := &set[i]
			if r.Text == nil || len(r.Field) > 0 || r.Custom != nil {
				continue
			}
			ok := false
			for _, k := range []string{KindProc, KindClipboard, KindRunMRU, KindScript, KindDownload} {
				if r.kindOK(k) {
					ok = true
				}
			}
			if !ok || !r.Text.MatchString(full) {
				continue
			}
			good := true
			for _, a := range r.And {
				good = good && a.MatchString(full)
			}
			if good && (r.Unless == nil || !r.Unless.MatchString(full)) {
				out = append(out, Match{r.ID, r.Title, r.Score})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	e := NewEngineFor(os)
	e.SetCustom(custom)
	a := e.Evaluate(&Event{Kind: KindProc, Text: text, Fields: map[string]string{"cmdline": text}})
	return out, a
}
