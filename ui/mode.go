package ui

import (
	"sync"
	"time"

	"pawlice/core"
)

var modeCache = struct {
	sync.Mutex
	at   time.Time
	mode string
}{}

// currentMode returns the level the user chose (beginner, intermediate or
// expert). It is read again every few seconds, so "pawlice mode ..." takes
// effect without restarting the cat.
func currentMode() string {
	modeCache.Lock()
	defer modeCache.Unlock()
	if time.Since(modeCache.at) > 5*time.Second {
		modeCache.mode, modeCache.at = core.LoadConfig().Mode, time.Now()
	}
	return modeCache.mode
}
