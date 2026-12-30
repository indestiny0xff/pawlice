package ui

import (
	"strings"

	"pawlice/rules"
)

// CopyText is an alert as plain text, complete, for copying: what the cat
// said, what he saw, what to do, and where it came from.
func CopyText(a *rules.Alert) string {
	var b strings.Builder
	line := func(s ...string) {
		t := strings.TrimSpace(strings.Join(s, ""))
		if t != "" {
			b.WriteString(t + "\r\n")
		}
	}
	line(a.Title)
	line(a.Explain)
	if a.Evidence != "" {
		b.WriteString("\r\n")
		line("What I saw: ", a.Evidence)
	}
	for _, s := range a.Also {
		line("+ ", s)
	}
	if a.Advice != "" {
		b.WriteString("\r\n")
		line("What to do: ", a.Advice)
	}
	b.WriteString("\r\n")
	var meta []string
	if !a.Time.IsZero() {
		meta = append(meta, a.Time.Format("2006-01-02 15:04:05"))
	}
	if a.Source != "" {
		meta = append(meta, a.Source)
	}
	if a.RuleID != "" {
		meta = append(meta, "rule "+a.RuleID)
	}
	meta = append(meta, "score "+itoa(a.Score)+"/100")
	if a.Mitre != "" {
		meta = append(meta, "MITRE ATT&CK "+a.Mitre)
	}
	line(strings.Join(meta, "  -  "))
	return b.String()
}
