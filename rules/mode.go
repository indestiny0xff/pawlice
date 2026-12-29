package rules

import "strings"

// How much the cat tells: three levels, chosen by the user.
const (
	ModeBeginner     = "beginner"     // only what is frozen or as serious as it gets
	ModeIntermediate = "intermediate" // serious alerts and up
	ModeExpert       = "expert"       // everything the rules recognise
)

// Modes lists the levels, quietest first.
var Modes = []string{ModeBeginner, ModeIntermediate, ModeExpert}

// NormMode reads a level name; anything unknown is the full level.
func NormMode(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case ModeBeginner, "beginner mode", "easy", "simple":
		return ModeBeginner
	case ModeIntermediate, "medium", "normal":
		return ModeIntermediate
	}
	return ModeExpert
}

// ModeWords says in plain words what a level shows.
func ModeWords(mode string) string {
	switch NormMode(mode) {
	case ModeBeginner:
		return "only the most serious alerts: what he puts on pause, and the furious cat"
	case ModeIntermediate:
		return "serious alerts and up (the worried and the furious cat)"
	}
	return "everything his rules recognise"
}

// Shown reports whether the cat pops up for this alert at this level.
// Whatever the level, every alert is written in the notebook, the rules and
// the freezing work the same: a level only decides what interrupts the user.
func Shown(mode string, a *Alert) bool {
	if a == nil || a.Level < LevelCurious {
		return false
	}
	// answers to something the user just asked for are always shown
	if strings.HasPrefix(a.RuleID, "FIX-") || strings.HasPrefix(a.RuleID, "ALLOW-") {
		return true
	}
	serious := a.Paused || ShouldPause(a)
	switch NormMode(mode) {
	case ModeBeginner:
		return serious || a.Score >= 90
	case ModeIntermediate:
		return serious || a.Score >= 70
	}
	return true
}
