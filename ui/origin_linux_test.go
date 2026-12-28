//go:build linux

package ui

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestFileOrigin(t *testing.T) {
	p := filepath.Join(t.TempDir(), "install.sh")
	if err := os.WriteFile(p, []byte("# nothing"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setxattr(p, "user.xdg.origin.url", []byte("https://abc.trycloudflare.com/install.sh"), 0); err != nil {
		t.Skip("this disk keeps no extended attributes:", err)
	}
	_ = unix.Setxattr(p, "user.xdg.referrer.url", []byte("https://abc.trycloudflare.com/"), 0)
	link, page := fileOrigin(p)
	if link != "https://abc.trycloudflare.com/install.sh" || page != "https://abc.trycloudflare.com/" {
		t.Errorf("got %q and %q", link, page)
	}
}
