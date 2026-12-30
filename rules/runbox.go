package rules

import (
	"regexp"
	"strings"
)

var reEnvVar = regexp.MustCompile(`%[^%\s\\/"']{1,40}%`)

// RunBoxMatch reports whether a running command line is what was typed in
// the Run box. Windows may have replaced the %variables% of the typed text
// and written the program's name in full, so the comparison is made on the
// pieces around the variables, after the program's name: every piece must be
// there, in the same order. Too little text to compare is never a match.
func RunBoxMatch(typed, cmdline string) bool {
	needle := strings.ToLower(runBoxArgs(typed))
	if len(needle) < 8 {
		needle = strings.ToLower(strings.TrimSpace(typed))
	}
	hay := strings.ToLower(cmdline)
	total, at := 0, 0
	for _, piece := range reEnvVar.Split(needle, -1) {
		piece = strings.TrimSpace(piece)
		if piece == "" {
			continue
		}
		i := strings.Index(hay[at:], piece)
		if i < 0 {
			return false
		}
		at += i + len(piece)
		total += len(piece)
	}
	return total >= 8
}

// runBoxArgs is a command without the program's name at its start.
func runBoxArgs(cmd string) string {
	cmd = strings.TrimSpace(cmd)
	if strings.HasPrefix(cmd, `"`) {
		if i := strings.Index(cmd[1:], `"`); i >= 0 {
			return strings.TrimSpace(cmd[i+2:])
		}
	}
	if i := strings.IndexAny(cmd, " \t"); i >= 0 {
		return strings.TrimSpace(cmd[i+1:])
	}
	return ""
}
