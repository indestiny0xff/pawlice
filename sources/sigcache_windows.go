//go:build windows

package sources

import (
	"os"
	"strings"
	"sync"
	"time"
)

// A small memory of signature checks, so that a browser starting dozens of
// helper processes costs one check per file and not one per process.
var sigCache = struct {
	sync.Mutex
	m map[string]sigSeen
}{m: map[string]sigSeen{}}

type sigSeen struct {
	ok   bool
	mod  time.Time
	size int64
}

// signedCached reports whether a file carries a valid signature. A file that
// cannot be looked at is not called unsigned.
func signedCached(path string) bool {
	st, err := os.Stat(path)
	if err != nil {
		return true
	}
	key := strings.ToLower(path)
	sigCache.Lock()
	c, ok := sigCache.m[key]
	sigCache.Unlock()
	if ok && c.mod.Equal(st.ModTime()) && c.size == st.Size() {
		return c.ok
	}
	c = sigSeen{Signed(path), st.ModTime(), st.Size()}
	sigCache.Lock()
	if len(sigCache.m) > 2000 {
		sigCache.m = map[string]sigSeen{}
	}
	sigCache.m[key] = c
	sigCache.Unlock()
	return c.ok
}
