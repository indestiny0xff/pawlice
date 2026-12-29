//go:build !windows

// Pawlice: a police cat that watches your computer and warns you, in plain
// words, when something looks fishy. This is the Linux and Mac entry point.
package main

import (
	"fmt"
	"os"
	"strconv"

	"pawlice/cli"
	"pawlice/core"
	"pawlice/guard"
	"pawlice/rules"
	"pawlice/setup"
	"pawlice/ui"
)

func usage() {
	fmt.Println(core.Name + " " + core.Version + " - " + core.CatName + ", the police cat for your computer")
	fmt.Println()
	fmt.Println("  sudo ./pawlice install       install with everything switched on (the quick way)")
	fmt.Println("  sudo pawlice uninstall       remove it")
	fmt.Println("  pawlice status               is he on patrol, and what does he watch?")
	fmt.Println("  pawlice notebook [n]         the last things he wrote down")
	fmt.Println("  pawlice demo [1-5]           see his moods (5 = a program put on pause), nothing gets installed")
	fmt.Println("  pawlice debug [seconds]      run the detections here and print what he sees")
	fmt.Println("  pawlice docs                 understand the rules, write your own, try a command against them")
	fmt.Println("  pawlice allow                the allow list: what he stays quiet about (list, add, remove)")
	fmt.Println()
	fmt.Println("To choose what he watches, add any of these to 'install':")
	for _, o := range setup.Options {
		if o.Flag == "--no-pause" {
			fmt.Printf("  %-16s no %s\n", o.Flag, o.What)
		} else {
			fmt.Printf("  %-16s don't watch %s\n", o.Flag, o.What)
		}
	}
	fmt.Println()
	fmt.Println("  --beginner       (the default) he pops up only for the most serious alerts")
	fmt.Println("  --intermediate   he pops up for serious alerts and up")
	fmt.Println("  --expert         he pops up for everything his rules recognise")
	fmt.Println()
	fmt.Println("  pawlice paused               programs he put on pause that still wait for your answer")
	fmt.Println("  pawlice mode [level]         see or change that level later (beginner, intermediate, expert)")
}

func main() {
	cmd, arg := "", ""
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	if len(os.Args) > 2 {
		arg = os.Args[2]
	}
	fail := func(err error) {
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	switch cmd {
	case "paused":
		os.Exit(cli.Paused(os.Args[2:]))
	case "mode":
		os.Exit(cli.Mode(os.Args[2:]))
	case "install":
		cfg := core.DefaultConfig()
		for _, a := range os.Args[2:] {
			known := false
			for _, m := range rules.Modes {
				if a == "--"+m {
					cfg.Mode, known = m, true
				}
			}
			for _, o := range setup.Options {
				if a == o.Flag {
					o.Set(&cfg)
					known = true
				}
			}
			if !known {
				fmt.Fprintln(os.Stderr, "I don't know the option "+a+"\n")
				usage()
				os.Exit(2)
			}
		}
		if !setup.IsRoot() {
			fail(setup.Elevate(os.Args[1:]...))
			return
		}
		fail(setup.Install(cfg))
	case "uninstall":
		if !setup.IsRoot() {
			fail(setup.Elevate("uninstall"))
			return
		}
		fail(setup.Uninstall())
	case "service":
		fail(guard.RunService())
	case "agent":
		ui.RunAgent(0)
	case "status":
		setup.Status()
	case "notebook":
		n, _ := strconv.Atoi(arg)
		if n <= 0 {
			n = 25
		}
		ui.PrintNotebook(n)
	case "demo":
		n, _ := strconv.Atoi(arg)
		if n == 0 {
			n = -1 // all four moods
		}
		ui.RunAgent(n)
	case "debug":
		n, _ := strconv.Atoi(arg)
		guard.RunDebug(n)
	case "render":
		fail(ui.RenderSamples(arg, 2))
	case "docs":
		os.Exit(cli.Docs(os.Args[2:]))
	case "rules":
		os.Exit(cli.Rules(os.Args[2:]))
	case "try":
		os.Exit(cli.Try(os.Args[2:]))
	case "allow", "whitelist":
		os.Exit(cli.Allow(os.Args[2:]))
	case "version":
		fmt.Println(core.Name, core.Version)
	default:
		usage()
	}
}
