//go:build darwin

package ui

import (
	"regexp"

	"golang.org/x/sys/unix"
)

var reWhereFrom = regexp.MustCompile(`(https?|ftp)://[\x21-\x7e]+`)

// fileOrigin reads where a downloaded file came from. macOS keeps it in the
// "where from" attribute of the file: a small list holding the address of
// the file and then of the page that offered it.
func fileOrigin(path string) (link, page string) {
	buf := make([]byte, 8192)
	n, err := unix.Getxattr(path, "com.apple.metadata:kMDItemWhereFroms", buf)
	if err != nil || n <= 0 {
		return "", ""
	}
	found := reWhereFrom.FindAllString(string(buf[:n]), 2)
	if len(found) > 0 {
		link = found[0]
	}
	if len(found) > 1 {
		page = found[1]
	}
	return link, page
}
