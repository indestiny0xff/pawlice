//go:build windows

package ui

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFileOrigin(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tool.exe")
	if err := os.WriteFile(p, []byte("not a program"), 0o644); err != nil {
		t.Fatal(err)
	}
	mark := "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://my-tool.pages.dev/\r\nHostUrl=https://my-tool.pages.dev/tool.exe\r\n"
	if err := os.WriteFile(p+":Zone.Identifier", []byte(mark), 0o644); err != nil {
		t.Skip("this disk keeps no companion streams:", err)
	}
	link, page := fileOrigin(p)
	if link != "https://my-tool.pages.dev/tool.exe" || page != "https://my-tool.pages.dev/" {
		t.Errorf("got %q and %q", link, page)
	}
}
