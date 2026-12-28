//go:build windows

package ui

import (
	"os"
	"strings"
	"time"
)

// fileOrigin reads where a downloaded file came from. Browsers note it in a
// small hidden companion of the file (the "Zone.Identifier" stream): the
// address of the file and of the page that offered it. A browser may write
// it a moment after the file appears, so we look twice.
func fileOrigin(path string) (link, page string) {
	for try := 0; try < 2; try++ {
		if b, err := os.ReadFile(path + ":Zone.Identifier"); err == nil {
			for _, l := range strings.Split(string(b), "\n") {
				k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
				switch strings.ToLower(k) {
				case "hosturl":
					link = v
				case "referrerurl":
					page = v
				}
			}
			if link != "" || page != "" {
				return
			}
		}
		time.Sleep(1500 * time.Millisecond)
	}
	return
}
