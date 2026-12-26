package guard

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"pawlice/core"
	"pawlice/fix"
	"pawlice/rules"
)

// pending remembers the remedies the service itself proposed. The cat can only
// ask for one of these by its alert number: it can never send its own orders.
type pending struct {
	mu    sync.Mutex
	m     map[string]*rules.Fix
	allow map[string]*rules.Alert // alerts whose exception the cat may ask for
}

func newPending() *pending {
	p := &pending{m: map[string]*rules.Fix{}, allow: map[string]*rules.Alert{}}
	all := core.ReadAlerts(core.AlertsFile())
	if len(all) > 300 {
		all = all[len(all)-300:]
	}
	for i := range all {
		p.add(&all[i])
	}
	return p
}

func (p *pending) add(a *rules.Alert) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if a.Allow != nil {
		if len(p.allow) > 600 { // keep the memory small: forget everything old
			p.allow = map[string]*rules.Alert{}
		}
		c := *a
		p.allow[a.ID] = &c
	}
	if a.Fix == nil || a.Fix.Local() {
		return
	}
	p.m[a.ID] = a.Fix
}

func (p *pending) takeAllow(id string) *rules.Alert {
	p.mu.Lock()
	defer p.mu.Unlock()
	a := p.allow[id]
	delete(p.allow, id)
	delete(p.m, id) // allowed: the remedy is no longer on offer
	return a
}

func (p *pending) take(id string) *rules.Fix {
	p.mu.Lock()
	defer p.mu.Unlock()
	f := p.m[id]
	delete(p.m, id)
	return f
}

var reReq = regexp.MustCompile(`^[0-9]+-[0-9]+\.(yes|allow)$`)

// serve waits for "yes" notes and carries out the matching remedy.
func (p *pending) serve(stop <-chan struct{}, logf func(string, ...any)) {
	dir := core.RequestsDir()
	_ = os.MkdirAll(dir, 0o755)
	t := time.NewTicker(300 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		ents, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range ents {
			name := e.Name()
			_ = os.Remove(filepath.Join(dir, name))
			if e.IsDir() || !reReq.MatchString(name) {
				continue
			}
			if id, ok := strings.CutSuffix(name, ".allow"); ok {
				if al := p.takeAllow(id); al != nil {
					saved, err := rules.AddAllow(core.AllowFile(), *al.Allow)
					logf("allow rule=%s by=%s %q err=%v", saved.Rule, saved.By, saved.Describe(), err)
					_ = core.AppendAlert(core.AlertsFile(), Allowed(al, &saved, err))
				}
				continue
			}
			f := p.take(strings.TrimSuffix(name, ".yes"))
			if f == nil {
				continue
			}
			msg, err := fix.Apply(f)
			logf("fix %s target=%q -> %q err=%v", f.Kind, f.Target, msg, err)
			_ = core.AppendAlert(core.AlertsFile(), Result(msg, err))
		}
	}
}

// Result builds the little follow-up the cat shows after a remedy.
func Result(msg string, err error) *rules.Alert {
	now := time.Now()
	a := &rules.Alert{ID: fmt.Sprintf("%d-0", now.UnixMilli()), Time: now, Source: core.Name}
	if err != nil {
		a.RuleID, a.Score, a.Level = "FIX-FAIL", 50, rules.LevelWary
		a.Title = "I couldn't do it"
		a.Explain = "Sorry: " + err.Error() + "."
		a.Advice = "Follow the advice from my previous warning" + scanTip(", and run a full scan with Windows Security") + "."
		return a
	}
	a.RuleID, a.Score, a.Level = "FIX-OK", 30, rules.LevelCurious
	a.Title = "Done!"
	a.Explain = msg
	a.Advice = "Nothing else to do right now." + scanTip(" A quick scan with Windows Security never hurts.")
	return a
}

// scanTip keeps the Windows-only advice out of the Linux and Mac messages.
func scanTip(s string) string {
	if runtime.GOOS == "windows" {
		return s
	}
	return ""
}

// Allowed builds what the cat says after "Always allow": exactly what will
// no longer be reported, and how to change one's mind. It is always shown, so
// that an exception can never be added without the user seeing it.
func Allowed(al *rules.Alert, saved *rules.Allow, err error) *rules.Alert {
	now := time.Now()
	a := &rules.Alert{ID: fmt.Sprintf("%d-0", now.UnixMilli()), Time: now, Source: core.Name}
	if err != nil {
		a.RuleID, a.Score, a.Level = "ALLOW-FAIL", 50, rules.LevelWary
		a.Title = "I couldn't remember that"
		a.Explain = "Sorry: " + err.Error() + ". I will keep warning you about it."
		return a
	}
	a.RuleID, a.Score, a.Level = "ALLOW-OK", 30, rules.LevelCurious
	a.Title = "Done! I won't warn about this again"
	a.Explain = "From now on I stay quiet about " + saved.Describe() + ". Only for this warning: \"" + al.Title + "\". Everything else is still watched."
	a.Evidence = fmt.Sprintf("allowed #%d  ·  rule %s  ·  %s", saved.N, saved.Rule, saved.Describe())
	who := "An administrator can"
	if saved.N > 1000 { // a user's own exception (clipboard, Downloads)
		who = "You can"
	}
	a.Advice = fmt.Sprintf("Changed your mind? %s undo it with: pawlice allow remove %d   (see them all: pawlice allow list)", who, saved.N)
	return a
}
