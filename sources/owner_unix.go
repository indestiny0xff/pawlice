//go:build !windows

package sources

import (
	"os"
	"syscall"
)

func ownerOf(path string) (uid, gid int) {
	st, err := os.Stat(path)
	if err != nil {
		return -1, -1
	}
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return int(s.Uid), int(s.Gid)
	}
	return -1, -1
}
