package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"pawlice/core"
	"pawlice/fix"
)

// Paused handles "pawlice paused ...": the programs the cat put on pause
// that still wait for an answer.
func Paused(args []string) int {
	list := fix.LoadPaused()
	if len(args) == 0 || args[0] == "list" {
		if !core.LoadConfig().Pause {
			fmt.Println("Pausing is switched off. With it on, " + core.CatName + " freezes a very dangerous program until you answer Yes or No.")
			fmt.Println("Switch it on: Windows: pawlice setup custom   Linux and macOS: sudo pawlice install (without --no-pause)")
		}
		if len(list) == 0 {
			fmt.Println("Nothing is on pause.")
			return 0
		}
		fmt.Printf("%-4s %-17s %-18s %-22s %s\n", "No.", "SINCE", "RULE", "PROGRAM", "WHY")
		for i, h := range list {
			fmt.Printf("%-4d %-17s %-18s %-22s %s\n", i+1, h.Since.Format("2006-01-02 15:04"), h.Rule, fmt.Sprintf("%s (+%d)", h.Name, len(h.Procs)-1), h.Title)
		}
		fmt.Println("\nThey stay on pause until you decide:")
		fmt.Println("  pawlice paused stop <No.>       stop it for good")
		fmt.Println("  pawlice paused continue <No.>   let it continue where it was")
		return 0
	}
	ext := ""
	switch args[0] {
	case "stop", "kill", "yes":
		ext = ".yes"
	case "continue", "resume", "no":
		ext = ".no"
	default:
		fmt.Println("pawlice paused                  what is on pause\npawlice paused stop <No.>       stop it for good\npawlice paused continue <No.>   let it continue where it was")
		return 1
	}
	if len(args) < 2 {
		fmt.Println("Which one? Give the number shown by: pawlice paused")
		return 1
	}
	n, err := strconv.Atoi(args[1])
	if err != nil || n < 1 || n > len(list) {
		fmt.Println("Nothing on pause has that number. See them with: pawlice paused")
		return 1
	}
	h := list[n-1]
	// Like the cat, only pass the alert's number: the background patrol does the rest.
	if err := os.WriteFile(filepath.Join(core.RequestsDir(), h.Alert+ext), nil, 0o644); err != nil {
		fmt.Println("I could not reach the background patrol (is " + core.Name + " installed and running?)")
		return 1
	}
	for i := 0; i < 20; i++ { // wait for the patrol to act
		time.Sleep(150 * time.Millisecond)
		if !fix.IsHeld(h.Alert) {
			if ext == ".yes" {
				fmt.Println("Done: " + h.Name + " was stopped for good.")
			} else {
				fmt.Println("Done: " + h.Name + " continues where it was.")
			}
			return 0
		}
	}
	fmt.Println("I asked the background patrol, but " + h.Name + " is still on pause. Is the patrol running?")
	return 1
}
