//go:build windows

// Pawlice: a police cat that watches your Windows PC and warns you, in plain
// words, when something looks fishy.
package main

import (
	"fmt"
	"os"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"pawlice/cli"
	"pawlice/core"
	"pawlice/guard"
	"pawlice/ui"
)

// attachConsole lets the text commands print when started from a terminal
// (the program is built as a windowed app, so it has no console of its own).
func attachConsole() {
	if h, _ := windows.GetStdHandle(windows.STD_OUTPUT_HANDLE); h != 0 && h != windows.InvalidHandle {
		return // output is already redirected somewhere
	}
	if r, _, _ := windows.NewLazySystemDLL("kernel32.dll").NewProc("AttachConsole").Call(^uintptr(0)); r != 0 {
		if f, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
			os.Stdout, os.Stderr = f, f
			borrowed = true
			fmt.Println() // the terminal has already printed its prompt: start on a fresh line
		}
	}
}

// borrowed is set when the text is printed in a terminal we attached to.
var borrowed bool

// done ends a text command. A terminal does not wait for a windowed program:
// it prints its prompt first and our text lands after it, which leaves the
// cursor on an empty line as if the command were still running. Pressing
// Enter for the user makes the terminal draw its prompt again.
func done(code int) {
	if borrowed {
		type keyRecord struct {
			Type   uint16
			_      uint16
			Down   int32
			Repeat uint16
			VKey   uint16
			Scan   uint16
			Char   uint16
			State  uint32
		}
		name, _ := windows.UTF16PtrFromString("CONIN$")
		if h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0); err == nil {
			keys := [2]keyRecord{{Type: 1, Down: 1, Repeat: 1, VKey: 0x0D, Scan: 0x1C, Char: 13}, {Type: 1, Repeat: 1, VKey: 0x0D, Scan: 0x1C, Char: 13}}
			var n uint32
			windows.NewLazySystemDLL("kernel32.dll").NewProc("WriteConsoleInputW").Call(uintptr(h),
				uintptr(unsafe.Pointer(&keys[0])), 2, uintptr(unsafe.Pointer(&n)))
			windows.CloseHandle(h)
		}
	}
	os.Exit(code)
}

func main() {
	if is, _ := svc.IsWindowsService(); is {
		_ = guard.RunService()
		return
	}
	cmd, arg := "", ""
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	if len(os.Args) > 2 {
		arg = os.Args[2]
	}
	switch cmd {
	case "":
		if core.RunningInstalled() {
			ui.RunAgent(0) // started from the install folder: be the cat
		} else {
			ui.RunSetup("", "")
		}
	case "agent":
		ui.RunAgent(0)
	case "service":
		_ = guard.RunService()
	case "setup":
		ui.RunSetup("", arg)
	case "do-install", "do-uninstall", "uninstall":
		ui.RunSetup(cmd, arg)
	case "notebook":
		ui.RunNotebook()
	case "demo":
		n, _ := strconv.Atoi(arg)
		if n == 0 {
			n = -1 // all four moods
		}
		ui.RunAgent(n)
	case "debug":
		attachConsole()
		n, _ := strconv.Atoi(arg)
		guard.RunDebug(n)
		done(0)
	case "render":
		attachConsole()
		if err := ui.RenderSamples(arg, 2); err != nil {
			fmt.Println(err)
		}
		if err := ui.RenderPages(arg, 2); err != nil {
			fmt.Println(err)
		}
		done(0)
	case "docs":
		attachConsole()
		done(cli.Docs(os.Args[2:]))
	case "rules":
		attachConsole()
		done(cli.Rules(os.Args[2:]))
	case "try":
		attachConsole()
		done(cli.Try(os.Args[2:]))
	case "allow", "whitelist":
		attachConsole()
		done(cli.Allow(os.Args[2:]))
	case "paused":
		attachConsole()
		done(cli.Paused(os.Args[2:]))
	case "mode":
		attachConsole()
		done(cli.Mode(os.Args[2:]))
	case "version":
		attachConsole()
		fmt.Println(core.Name, core.Version)
		done(0)
	default:
		attachConsole()
		fmt.Println("usage: pawlice [setup | notebook | demo [1-5] | debug [seconds] | docs | rules | allow | paused | mode [beginner|intermediate|expert] | try <command> | uninstall | version]")
		done(1)
	}
}
