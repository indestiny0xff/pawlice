//go:build windows

package ui

import (
	"os"
	"path/filepath"
)

func fontPaths(bold, mono bool) []string {
	name := "segoeui.ttf"
	switch {
	case mono:
		name = "consola.ttf"
	case bold:
		name = "segoeuib.ttf"
	}
	return []string{filepath.Join(os.Getenv("SystemRoot"), "Fonts", name)}
}
