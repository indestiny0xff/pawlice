//go:build !windows

// Package guard is the background patrol: it wires the collectors to the rule
// engine and writes alerts to the notebook.
package guard

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"

	"pawlice/core"
	"pawlice/fix"
	"pawlice/rules"
	"pawlice/sources"
)

// Run patrols until stop is closed. Every alert is handed to sink.
func Run(stop <-chan struct{}, cfg core.Config, statePath string, sink func(*rules.Alert), logf func(string, ...any)) {
	eng := rules.NewEngineFor(runtime.GOOS)
	go eng.FollowCustom(core.CustomRulesFile(), stop, logf)
	go eng.FollowAllow(stop, logf, core.AllowFile())
	var wg sync.WaitGroup
	emit := func(ev *rules.Event) {
		if a := eng.Evaluate(ev); a != nil {
			sink(a)
		}
	}
	bg := func(f func()) {
		wg.Add(1)
		go func() { defer wg.Done(); f() }()
	}
	if cfg.Commands {
		bg(func() { sources.ProcWatch(stop, emit, logf) })
	}
	p := sources.NewFilePoller(runtime.GOOS, map[string]bool{rules.GroupStartup: cfg.Startup, rules.GroupSettings: cfg.Settings}, statePath)
	bg(func() {
		p.Run(stop, func(c *rules.Change) {
			if a := eng.EvaluateChange(c); a != nil {
				sink(a)
			}
		})
	})
	who := extras(stop, cfg, emit, logf, bg)
	if cfg.Ransom {
		bg(func() { sources.RansomWatch(stop, who, emit, logf) })
	}
	logf("patrol started (%d rules, %d watches)", eng.Count(), p.Count())
	<-stop
	wg.Wait()
	logf("patrol stopped")
}

// RunService is the background service (started by systemd or launchd).
func RunService() error {
	if err := os.MkdirAll(core.DataDir(), 0o755); err != nil {
		return err
	}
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
			_ = os.Chmod(core.AlertsFile(), 0o644)
		}, logf)
	}()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	<-sig
	close(stop)
	select {
	case <-done:
	case <-time.After(8 * time.Second):
	}
	return nil
}

// RunDebug runs the patrol in the foreground and prints alerts. Without
// administrator rights it sees less (no secret-file watch, other people's
// programs hidden).
func RunDebug(seconds int) {
	stop := make(chan struct{})
	dir := filepath.Join(os.TempDir(), "pawlice-debug")
	_ = os.MkdirAll(dir, 0o755)
	logf := func(format string, a ...any) { fmt.Printf("[patrol] "+format+"\n", a...) }
	if os.Geteuid() != 0 {
		logf("not running as administrator: some checks are limited")
	}
	if seconds > 0 {
		go func() { time.Sleep(time.Duration(seconds) * time.Second); close(stop) }()
	} else {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
		go func() { <-sig; close(stop) }()
	}
	Run(stop, core.DefaultConfig(), filepath.Join(dir, "state.json"), func(a *rules.Alert) { // (a foreground try-out never freezes anything: pausing lives in the service)
		fmt.Printf("ALERT level=%d score=%d rule=%s mitre=%s src=%q\n  %s\n  saw: %s\n", a.Level, a.Score, a.RuleID, a.Mitre, a.Source, a.Title, a.Evidence)
		for _, x := range a.Also {
			fmt.Printf("  also: %s\n", x)
		}
		if a.Allow != nil {
			fmt.Printf("  can be allowed: %s\n", a.Allow.Describe())
		}
		if a.Fix != nil {
			fmt.Printf("  fix: %s %s\n", a.Fix.Kind, a.Fix.Target)
		}
	}, logf)
}
