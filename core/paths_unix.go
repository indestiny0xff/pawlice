//go:build !windows

package core

import (
	"os"
	"path/filepath"
	"runtime"
)

// ExeName is the program's file name.
const ExeName = "pawlice"

// InstallDir is where the program lives once installed.
func InstallDir() string {
	if runtime.GOOS == "darwin" {
		return "/usr/local/pawlice"
	}
	return "/opt/pawlice"
}

// DataDir is the machine-wide data folder (written by the service only).
func DataDir() string {
	if v := os.Getenv("PAWLICE_DATA"); v != "" {
		return v // used by "pawlice debug" and by tests
	}
	if runtime.GOOS == "darwin" {
		return "/Library/Application Support/Pawlice"
	}
	return "/var/lib/pawlice"
}

// UserDir is the per-user data folder.
func UserDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(os.TempDir(), "pawlice-"+os.Getenv("USER"))
	}
	if runtime.GOOS == "darwin" {
		return filepath.Join(home, "Library", "Application Support", Name)
	}
	return filepath.Join(env("XDG_STATE_HOME", filepath.Join(home, ".local", "state")), "pawlice")
}
