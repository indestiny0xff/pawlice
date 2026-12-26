//go:build darwin

package ui

import (
	"os/exec"
	"strings"

	"pawlice/core"
	"pawlice/rules"
)

// On macOS the cat speaks through a standard system dialog, with his face as
// the icon. The dialog stays until it is answered.
func showAlert(al *rules.Alert, more int) int {
	title := core.Name + " - " + core.CatName
	if more > 0 {
		title += "  (+" + itoa(more) + " more)"
	}
	text := al.Title + "\n\n" + AlertText(al)
	// A system dialog takes at most three buttons. "Always allow" is never the default one.
	buttons, def := `{"OK"}`, "OK"
	switch {
	case al.Fix != nil && al.Allow != nil:
		buttons, def = `{"Always allow", "No", "Yes"}`, "No"
	case al.Fix != nil:
		buttons, def = `{"No", "Yes"}`, "No"
	case al.Allow != nil:
		buttons = `{"Always allow", "OK"}`
	}
	run := func(icon string) (string, error) {
		args := []string{"-e", "on run argv",
			"-e", "display dialog (item 1 of argv) with title (item 2 of argv) buttons " + buttons + " default button \"" + def + "\" " + icon,
			"-e", "end run", text, title, catPNG(al.Level)}
		out, err := exec.Command("/usr/bin/osascript", args...).Output()
		return string(out), err
	}
	out, err := run("with icon POSIX file (item 3 of argv)")
	if err != nil { // most likely the picture could not be used: fall back to a system icon
		icon := "with icon caution"
		if al.Level >= 4 {
			icon = "with icon stop"
		}
		out, _ = run(icon)
	}
	switch {
	case strings.Contains(out, "button returned:Yes"):
		return ChoiceYes
	case strings.Contains(out, "button returned:Always allow"):
		return ChoiceAllow
	case strings.Contains(out, "button returned:No"):
		return ChoiceNo
	}
	return ChoiceDismiss
}

func readClipboard() string {
	out, err := exec.Command("/usr/bin/pbpaste").Output()
	if err != nil || len(out) > 20000 {
		return ""
	}
	return string(out)
}

func clearClipboard() {
	c := exec.Command("/usr/bin/pbcopy")
	c.Stdin = strings.NewReader("")
	_ = c.Run()
}
