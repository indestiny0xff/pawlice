package rules

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// Pasted remembers what recently landed in the clipboard, so that the cat can
// tell when a command that just ran is the very text a web page handed over a
// moment earlier. Copy, paste, run: that sequence is the whole ClickFix trick.
type Pasted struct {
	mu    sync.Mutex
	items []pastedItem
}

type pastedItem struct {
	text string // normalised
	from string // program it was copied from, when known
	at   time.Time
}

const (
	pastedKeep   = 5 * time.Minute
	pastedMax    = 8
	pastedBoost  = 15
	pastedMinLen = 16
)

// normPaste makes a copied text and a command line comparable.
func normPaste(s string) string {
	s = strings.ToLower(strings.Join(strings.Fields(s), " "))
	s = strings.TrimSuffix(s, `\1`) // how the Run box stores its history
	s = strings.TrimSuffix(s, "…")
	return strings.TrimSpace(s)
}

// Note records a text that was just copied. from is the program it was copied
// from (empty when the system does not say).
func (p *Pasted) Note(text, from string, now time.Time) {
	t := normPaste(text)
	if len(t) < pastedMinLen {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	keep := p.items[:0]
	for _, it := range p.items {
		if now.Sub(it.at) < pastedKeep && it.text != t {
			keep = append(keep, it)
		}
	}
	p.items = append(keep, pastedItem{t, from, now})
	if len(p.items) > pastedMax {
		p.items = p.items[len(p.items)-pastedMax:]
	}
}

func cut(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// samePaste says whether a command line is the copied text. The program name
// at the start may differ (the Run box turns "powershell" into its full
// path), so the part after it is enough when it is long.
func samePaste(copied, ran string) bool {
	if len(ran) < pastedMinLen {
		return false
	}
	if strings.Contains(ran, cut(copied, 160)) {
		return true
	}
	// what ran may be shown cut short, but it must still be most of the copied text
	if len(ran)*3 >= len(cut(copied, 400))*2 && strings.Contains(copied, cut(ran, 160)) {
		return true
	}
	if i := strings.IndexByte(copied, ' '); i > 0 {
		if args := strings.TrimSpace(copied[i:]); len(args) >= 24 && strings.Contains(ran, cut(args, 160)) {
			return true
		}
	}
	return false
}

func ago(d time.Duration) string {
	if d < 90*time.Second {
		n := int(d.Seconds())
		if n < 2 {
			return "a moment ago"
		}
		return fmt.Sprintf("%d seconds ago", n)
	}
	return fmt.Sprintf("%d minutes ago", int(d.Minutes()+0.5))
}

// Mark looks whether the alert is about a text that was copied shortly
// before. If so it adds a line saying it and, when boost is set, makes the
// alert more serious. It returns whether a match was found.
func (p *Pasted) Mark(al *Alert, now time.Time, boost bool) bool {
	if al == nil || al.Evidence == "" || strings.HasPrefix(al.Source, "Clipboard") {
		return false
	}
	ran := normPaste(al.Evidence)
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := len(p.items) - 1; i >= 0; i-- {
		it := p.items[i]
		d := now.Sub(it.at)
		if d < 0 || d > pastedKeep || !samePaste(it.text, ran) {
			continue
		}
		line := "This exact text was in your clipboard " + ago(d) + ": it was copied from somewhere, then run"
		if it.from != "" {
			name := strings.TrimSuffix(strings.TrimSuffix(it.from, ".exe"), ".EXE")
			line = "You copied this exact text from " + name + " " + ago(d) + ", then it was run. Scam pages work exactly like that"
		}
		al.Also = append([]string{line}, al.Also...)
		if boost {
			al.Score = min(al.Score+pastedBoost, 100)
			al.Level = LevelFor(al.Score)
		}
		return true
	}
	return false
}
