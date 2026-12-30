package guard

import (
	"errors"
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

// RunBoxStarted, when set, gives the process numbers of the programs that
// were just started with a command typed in the Run box (Windows).
var RunBoxStarted func(typed string) []int

// Hold puts the program behind a very serious alert on pause, when that
// option is on, and says so in the alert. It stays paused until the user
// answers: nothing here ever resumes it by itself.
func Hold(a *rules.Alert, cfg core.Config, logf func(string, ...any)) {
	if !cfg.Pause || !rules.ShouldPause(a) {
		return
	}
	var name string
	var err error
	if a.Fix.Kind == rules.FixKillCmd {
		// The programs the desktop just started with that command, by their
		// process number; failing that, a search of what is running. The
		// record of the start may come a moment after the Run box history.
		for try := 0; try < 2; try++ {
			var pids []int
			if RunBoxStarted != nil {
				pids = RunBoxStarted(a.Fix.Arg)
			}
			if name, err = fix.HoldCommand(a.ID, a.RuleID, a.Title, a.Fix.Arg, pids...); err == nil {
				break
			}
			if try == 0 {
				time.Sleep(350 * time.Millisecond)
			}
		}
	} else {
		// The program that launched the tool, when there is one: the tool has
		// usually finished already, its launcher has not. From then on Yes
		// stops that program (and the tool with it).
		err = errors.New("no launcher")
		if a.Fix.Up != "" {
			if name, err = fix.Hold(a.ID, a.RuleID, a.Title, a.Fix.Up, a.Fix.UpArg); err == nil {
				a.Fix.Target, a.Fix.Arg = a.Fix.Up, a.Fix.UpArg
			} else {
				logf("pause launcher target=%q: %v", a.Fix.Up, err)
			}
		}
		if err != nil {
			name, err = fix.Hold(a.ID, a.RuleID, a.Title, a.Fix.Target, a.Fix.Arg)
		}
	}
	if err != nil {
		logf("pause target=%q: %v", a.Fix.Target, err)
		return
	}
	logf("paused %s (pid %s) for alert %s", name, a.Fix.Target, a.ID)
	a.Paused = true
	a.Fix.Question = "It is on pause. Stop it for good?"
	// first in the list: the cat's bubble only has room for the first lines
	a.Also = append([]string{"I put " + name + " on pause: it cannot do anything until you answer."}, a.Also...)
}

var reReq = regexp.MustCompile(`^[0-9]+-[0-9]+\.(yes|no|allow)$`)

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
					if err == nil {
						release(id, logf)
					}
				}
				continue
			}
			if id, ok := strings.CutSuffix(name, ".no"); ok {
				// "No" only matters for something on pause: let it continue.
				if p.take(id) != nil || fix.IsHeld(id) {
					release(id, logf)
				}
				continue
			}
			id := strings.TrimSuffix(name, ".yes")
			f := p.take(id)
			if f == nil {
				continue
			}
			held := fix.IsHeld(id)
			msg, err := fix.Apply(f)
			logf("fix %s target=%q -> %q err=%v", f.Kind, f.Target, msg, err)
			if held && err == nil {
				fix.Forget(id)
			} else if held {
				p.put(id, f) // still on pause: the answer can be given again
				err = fmt.Errorf("%v. It is still on pause", err)
			}
			_ = core.AppendAlert(core.AlertsFile(), Result(msg, err))
		}
	}
}

func (p *pending) put(id string, f *rules.Fix) {
	p.mu.Lock()
	p.m[id] = f
	p.mu.Unlock()
}

// release lets what was on pause for an alert continue, and tells the user.
func release(id string, logf func(string, ...any)) {
	name, n, ok := fix.Release(id)
	if !ok {
		return
	}
	logf("resumed %s for alert %s (%d program(s))", name, id, n)
	if n == 0 {
		_ = core.AppendAlert(core.AlertsFile(), Result(name+" was no longer there, so there was nothing to let continue.", nil))
		return
	}
	_ = core.AppendAlert(core.AlertsFile(), Result("I took "+name+" off pause. It continues where it was.", nil))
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
