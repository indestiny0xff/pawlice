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
	mu sync.Mutex
	m  map[string]*rules.Fix
}

func newPending() *pending {
	p := &pending{m: map[string]*rules.Fix{}}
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
	if a.Fix == nil || a.Fix.Local() {
		return
	}
	p.mu.Lock()
	p.m[a.ID] = a.Fix
	p.mu.Unlock()
}

func (p *pending) take(id string) *rules.Fix {
	p.mu.Lock()
	defer p.mu.Unlock()
	f := p.m[id]
	delete(p.m, id)
	return f
}

var reReq = regexp.MustCompile(`^[0-9]+-[0-9]+\.yes$`)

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
