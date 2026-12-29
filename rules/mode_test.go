package rules

import "testing"

func TestShownByMode(t *testing.T) {
	kill := &Fix{Kind: FixKill, Target: "1"}
	cases := []struct {
		what          string
		a             *Alert
		beg, mid, exp bool
	}{
		{"notebook only", &Alert{RuleID: "X", Score: 20, Level: LevelFor(20)}, false, false, false},
		{"a new scheduled task", &Alert{RuleID: "TASK", Score: 40, Level: LevelFor(40), Mitre: "T1053.005"}, false, false, true},
		{"a start-up entry", &Alert{RuleID: "RUN-KEY", Score: 60, Level: LevelFor(60)}, false, false, true},
		{"a serious alert that is not frozen", &Alert{RuleID: "PS-CRADLE", Score: 80, Level: LevelFor(80), Fix: kill}, false, true, true},
		{"the furious cat", &Alert{RuleID: "CRED-LSASS", Score: 95, Level: LevelFor(95)}, true, true, true},
		{"a password stealer that gets frozen", &Alert{RuleID: "BROWSER-HIDDEN", Score: 78, Level: LevelFor(78), Mitre: "T1185", Fix: kill}, true, true, true},
		{"ransomware signs", &Alert{RuleID: "RANSOM-BACKUP", Score: 75, Level: LevelFor(75), Mitre: "T1490", Fix: kill}, true, true, true},
		{"a program already on pause", &Alert{RuleID: "X", Score: 72, Level: LevelFor(72), Paused: true}, true, true, true},
		{"the answer to a Yes", &Alert{RuleID: "FIX-OK", Score: 30, Level: LevelCurious}, true, true, true},
		{"the answer to Always allow", &Alert{RuleID: "ALLOW-OK", Score: 30, Level: LevelCurious}, true, true, true},
	}
	for _, c := range cases {
		for mode, want := range map[string]bool{ModeBeginner: c.beg, ModeIntermediate: c.mid, ModeExpert: c.exp, "": c.exp, "nonsense": c.exp} {
			if got := Shown(mode, c.a); got != want {
				t.Errorf("%s, level %q: shown = %v, want %v", c.what, mode, got, want)
			}
		}
	}
}
