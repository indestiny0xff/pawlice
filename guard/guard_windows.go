//go:build windows

// Package guard is the background patrol: it wires the collectors to the rule
// engine and writes alerts to the notebook. It runs as a Windows service.
package guard

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/windows/svc"

	"pawlice/core"
	"pawlice/fix"
	"pawlice/rules"
	"pawlice/sources"
)

// Run patrols until stop is closed. Every alert is handed to sink.
func Run(stop <-chan struct{}, cfg core.Config, statePath string, sink func(*rules.Alert), logf func(string, ...any)) {
	eng := rules.NewEngine()
	go eng.FollowCustom(core.CustomRulesFile(), stop, logf)
	go eng.FollowAllow(stop, logf, core.AllowFile())
	var wg sync.WaitGroup
	var mem *sources.MemScanner
	if cfg.MemScan {
		mem = sources.NewMemScanner(stop, func(ev *rules.Event) {
			if a := eng.Evaluate(ev); a != nil {
				sink(a)
			}
		}, logf)
	}
	if cfg.FileAudit && cfg.SecurityLog {
		go sources.FollowSecrets(stop, logf)
	}
	groups := map[string]bool{rules.GroupStartup: cfg.Startup, rules.GroupSettings: cfg.Settings, rules.GroupRunBox: cfg.RunBox}
	p := sources.NewPoller(groups, statePath)
	RunBoxStarted = sources.RunBoxStarted
	on := map[string]bool{"security": cfg.SecurityLog, "powershell": cfg.PowerShell, "defender": cfg.Defender, "sysmon": cfg.Sysmon}
	for _, ch := range sources.Channels {
		if !on[ch.Group] {
			continue
		}
		wg.Add(1)
		go func(ch sources.Channel) {
			defer wg.Done()
			sources.Subscribe(ch, stop, func(ev *rules.Event) {
				if mem != nil {
					mem.Note(ev)
				}
				// Started by the desktop: perhaps a command typed in the Run box.
				// Remember its process number and read the Run box history now.
				if cfg.RunBox && sources.StartedByDesktop(ev) {
					sources.NoteStart(ev)
					p.Kick("RUNMRU")
				}
				if a := eng.Evaluate(ev); a != nil {
					sink(a)
				}
			}, logf)
		}(ch)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		p.Run(stop, func(c *rules.Change) {
			if a := eng.EvaluateChange(c); a != nil {
				sink(a)
			}
		})
	}()
	logf("patrol started (%d rules, %d watches)", len(rules.All), len(rules.Watches))
	<-stop
	wg.Wait()
	logf("patrol stopped")
}

type handler struct{}

func (handler) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	s <- svc.Status{State: svc.StartPending}
	_ = os.MkdirAll(core.DataDir(), 0o755)
	var logger *log.Logger
	if f, err := os.OpenFile(core.LogFile(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
		defer f.Close()
		if st, _ := f.Stat(); st != nil && st.Size() > 2<<20 {
			_ = f.Truncate(0)
		}
		logger = log.New(f, "", log.LstdFlags)
	}
	logf := func(format string, a ...any) {
		if logger != nil {
			logger.Printf(format, a...)
		}
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	pend := newPending()
	fix.Prune()
	cfg := core.LoadConfig()
	go pend.serve(stop, logf)
	go func() {
		defer close(done)
		Run(stop, cfg, core.StateFile(), func(a *rules.Alert) {
			Hold(a, cfg, logf)
			pend.add(a)
			logf("alert %s score=%d %s | %s", a.RuleID, a.Score, a.Title, a.Evidence)
			if err := core.AppendAlert(core.AlertsFile(), a); err != nil {
				logf("cannot write alert: %v", err)
			}
		}, logf)
	}()
	s <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			s <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			s <- svc.Status{State: svc.StopPending}
			close(stop)
			select {
			case <-done:
			case <-time.After(8 * time.Second):
			}
			return false, 0
		}
	}
	return false, 0
}

// RunService is the entry point when started by the Windows service manager.
func RunService() error { return svc.Run(core.ServiceName, handler{}) }

// RunDebug runs the patrol in the foreground and prints alerts. Without
// administrator rights some logs (Security, Sysmon) are simply not visible.
func RunDebug(seconds int) {
	stop := make(chan struct{})
	dir := filepath.Join(os.TempDir(), "pawlice-debug")
	_ = os.MkdirAll(dir, 0o755)
	logf := func(format string, a ...any) { fmt.Printf("[patrol] "+format+"\n", a...) }
	for _, ch := range sources.Channels {
		if err := sources.CanRead(ch); err != nil {
			logf("cannot read %-48s %v", ch.Path, err)
		} else {
			logf("reading     %s", ch.Path)
		}
	}
	if seconds > 0 {
		go func() { time.Sleep(time.Duration(seconds) * time.Second); close(stop) }()
	}
	cfg := core.DefaultConfig()
	cfg.Pause = false // a foreground try-out never freezes anything
	Run(stop, cfg, filepath.Join(dir, "state.json"), func(a *rules.Alert) {
		fmt.Printf("ALERT level=%d score=%d rule=%s mitre=%s src=%q\n  %s\n  saw: %s\n", a.Level, a.Score, a.RuleID, a.Mitre, a.Source, a.Title, a.Evidence)
		for _, x := range a.Also {
			fmt.Printf("  also: %s\n", x)
		}
		if a.Allow != nil {
			fmt.Printf("  can be allowed: %s\n", a.Allow.Describe())
		}
	}, logf)
}
