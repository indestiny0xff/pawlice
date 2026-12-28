//go:build linux

package ui

import "golang.org/x/sys/unix"

func xattr(path, name string) string {
	buf := make([]byte, 4096)
	n, err := unix.Getxattr(path, name, buf)
	if err != nil || n <= 0 {
		return ""
	}
	return string(buf[:n])
}

// fileOrigin reads where a downloaded file came from. Chromium-based
// browsers (and wget or curl with --xattr) note it in the file's extended
// attributes; Firefox does not, and then nothing is known.
func fileOrigin(path string) (link, page string) {
	return xattr(path, "user.xdg.origin.url"), xattr(path, "user.xdg.referrer.url")
}
