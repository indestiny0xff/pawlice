//go:build darwin

package guard

import (
	"pawlice/core"
	"pawlice/rules"
	"pawlice/sources"
)

// extras: macOS gives no simple way to learn which program opens a file
// without special Apple permissions, so there is nothing extra to start.
func extras(stop <-chan struct{}, cfg core.Config, emit func(*rules.Event), logf func(string, ...any), bg func(func())) sources.Toucher {
	return nil
}
