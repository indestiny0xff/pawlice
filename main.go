//go:build windows

// Pawlice: a police cat that watches your Windows PC and warns you, in plain
// words, when something looks fishy.
package main

import (
	"fmt"
	"os"
	"strconv"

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
	if windows.NewLazySystemDLL("kernel32.dll").NewProc("AttachConsole").Call(^uintptr(0)); true {
		if f, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
			os.Stdout, os.Stderr = f, f
		}
	}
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
	case "render":
		attachConsole()
		if err := ui.RenderSamples(arg, 2); err != nil {
			fmt.Println(err)
		}
	case "docs":
		attachConsole()
		os.Exit(cli.Docs(os.Args[2:]))
	case "rules":
		attachConsole()
		os.Exit(cli.Rules(os.Args[2:]))
	case "try":
		attachConsole()
		os.Exit(cli.Try(os.Args[2:]))
	case "allow", "whitelist":
		attachConsole()
		os.Exit(cli.Allow(os.Args[2:]))
	case "version":
		attachConsole()
		fmt.Println(core.Name, core.Version)
	default:
		attachConsole()
		fmt.Println("usage: pawlice [setup | notebook | demo [1-4] | debug [seconds] | docs | rules | allow | try <command> | uninstall | version]")
	}
}
