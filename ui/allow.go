package ui

import (
	"fmt"
	"os"
	"path/filepath"

	"pawlice/core"
	"pawlice/guard"
	"pawlice/rules"
)

// userAllowFrom is where the numbers of a user's own exceptions start, so
// that they never look like the computer-wide ones.
const userAllowFrom = 1001

// allowChoice carries out "Always allow" for an alert. local says the alert
// came from the cat's own checks in this session (clipboard, Downloads).
// It returns what to show right away, or nil when the background patrol will
// answer by itself.
func allowChoice(al *rules.Alert, local bool) *rules.Alert {
	if al == nil || al.Allow == nil {
		return nil
	}
	switch {
	case al.Fix != nil && al.Fix.Kind == "demo", al.RuleID == "DEMO":
		return guard.Result("This was only a demonstration, so nothing was added to my allow list. In real life I would now stay quiet about "+al.Allow.Describe()+".", nil)
	case local:
		// Only this user's session sees these, so the exception is kept with the user.
		ex := *al.Allow
		ex.N = userAllowFrom
		_ = os.MkdirAll(core.UserDir(), 0o700)
		saved, err := rules.AddAllow(core.UserAllowFile(), ex)
		return guard.Allowed(al, &saved, err)
	}
	// The background patrol keeps the list: leave it a note with the alert
	// number. It looks up by itself what it had offered to allow.
	if err := os.WriteFile(filepath.Join(core.RequestsDir(), al.ID+".allow"), nil, 0o644); err != nil {
		return guard.Result("", fmt.Errorf("I could not reach the background patrol (is %s installed?)", core.Name))
	}
	return nil
}

// demoAllow gives the sample alerts an "Always allow" button to try.
func demoAllow(s []*rules.Alert) []*rules.Alert {
	for i, a := range s {
		switch i {
		case 0:
			a.Allow = &rules.Allow{Rule: a.RuleID, By: rules.ByEntry, Label: "this exact entry: " + a.Evidence}
		case 1:
			a.Allow = &rules.Allow{Rule: a.RuleID, By: rules.ByCommand, Label: "this exact command"}
		case 2:
			a.Allow = &rules.Allow{Rule: a.RuleID, By: rules.ByProgram, Label: "the program named in this warning"}
		}
	}
	return s
}
