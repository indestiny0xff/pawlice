//go:build linux

package guard

import (
	"pawlice/core"
	"pawlice/rules"
	"pawlice/sources"
)

// extras starts what only Linux offers: the kernel tells us which program
// opens the files that hold secrets, and which one rewrites documents.
func extras(stop <-chan struct{}, cfg core.Config, emit func(*rules.Event), logf func(string, ...any), bg func(func())) sources.Toucher {
	if !cfg.Secrets && !cfg.Ransom {
		return nil
	}
	a, err := sources.NewAccess()
	if err != nil {
		logf("secret-file watch not available: %v", err)
		return nil
	}
	bg(func() { a.Run(stop, cfg.Secrets, cfg.Ransom, emit, logf) })
	return a.Who
}
