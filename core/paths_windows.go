//go:build windows

package core

import (
	"os"
	"path/filepath"
)

// ExeName is the program's file name.
const ExeName = "pawlice.exe"

// InstallDir is where the program lives once installed.
func InstallDir() string { return filepath.Join(env("ProgramFiles", `C:\Program Files`), Name) }

// DataDir is the machine-wide data folder (written by the service only).
func DataDir() string { return filepath.Join(env("ProgramData", `C:\ProgramData`), Name) }

// UserDir is the per-user data folder.
func UserDir() string { return filepath.Join(env("LOCALAPPDATA", os.TempDir()), Name) }
