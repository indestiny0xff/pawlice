package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"pawlice/core"
	"pawlice/rules"
)

const needAdmin = "This needs administrator rights (Windows: an administrator terminal; Linux and macOS: sudo), and Pawlice installed."

func allowHelp() {
	fmt.Println(`The allow list: things you told ` + core.CatName + ` are fine. He stays quiet about them.
An exception always belongs to ONE rule and is as narrow as possible. Everything else stays watched.

  pawlice allow list                         what is allowed, each with a number
  pawlice allow recent                       the latest warnings that can be allowed, with their number
  pawlice allow add <warning number>         allow what that warning was about
  pawlice allow add <RULE> --program <path or name> [--parent <name>]
                                             this program for this rule (only when started by <name>, if given)
  pawlice allow add <RULE> --command "<exact command>"
  pawlice allow add <RULE> --pattern "<regular expression>" [--program <path or name>]
                                             any command, entry or path that fits the pattern, for this rule only
                                             (example: --pattern "^schtasks /create /tn \"Backup-\d+\" ")
                                             It fits anywhere in the text: use ^ and $ to pin the start and the end.
  pawlice allow add <RULE> --file <name>     a downloaded file with this name
  pawlice allow add DL-SOURCE --site <name>  downloads from this site (example: tools.pages.dev)
        End any "add" with how long it should last, any number you like:
          +5y years   +6M months   +2w weeks   +30d days   +12h hours   +45m minutes   +90s seconds   +forever
        (capital M = months, small m = minutes). Without it: ` + rules.DefaultSpan + `. Adding the same thing again changes its duration.
        The "Always allow" button in the cat's window has no end date.
  pawlice allow edit <number> [--program <path or name>] [--parent <name>] [--command "<exact command>"]
                             [--pattern "<regular expression>"] [--file <name>] [--site <name>] [--rule <RULE>] [+duration]
                                             change an exception in place: it keeps its number.
                                             Only what you name changes. --parent "" removes the "started by" part.
  pawlice allow remove <number>              take one exception back        (remove all: every one of them)

Switch a whole rule off or on again:
  pawlice rules off <RULE>
  pawlice rules on <RULE>
Delete one of your own rules:
  pawlice rules remove <MY-RULE>

Changing the list needs administrator rights. The patrol notices changes within a second or two.`)
}

func note(title, what string) {
	now := time.Now()
	_ = core.AppendAlert(core.AlertsFile(), &rules.Alert{ID: fmt.Sprintf("%d-0", now.UnixMilli()), Time: now, RuleID: "ALLOW-EDIT",
		Title: title, Evidence: what, Source: "Command line", Explain: "The allow list was changed from the command line."})
}

func knownRule(id string) (string, bool) {
	id = strings.ToUpper(strings.TrimSpace(id))
	if _, ok := rules.Describe(runtime.GOOS, id, custom()); ok {
		return id, true
	}
	if _, ok := rules.Describe(runtime.GOOS, "MY-"+id, custom()); ok {
		return "MY-" + id, true
	}
	return id, false
}

func allowList() int {
	sys, err := rules.LoadAllow(core.AllowFile())
	if err != nil {
		fmt.Println(err)
	}
	own, _ := rules.LoadAllow(core.UserAllowFile())
	if len(sys)+len(own) == 0 {
		fmt.Println("The allow list is empty: " + core.CatName + " warns about everything his rules recognise.")
		return 0
	}
	now := time.Now()
	fmt.Printf("%-5s %-18s %-11s %-17s %s\n", "No.", "RULE", "ADDED", "UNTIL", "WHAT HE STAYS QUIET ABOUT")
	for _, a := range append(sys, own...) {
		fmt.Printf("%-5d %-18s %-11s %-17s %s\n", a.N, a.Rule, a.Added.Format("2006-01-02"), a.Lasts(now), a.Describe())
	}
	if len(own) > 0 {
		fmt.Println("\nNumbers from 1001 are your own (clipboard and Downloads warnings); you can remove them without administrator rights.")
	}
	fmt.Println("\nChange one:     pawlice allow edit <No.> ...\nTake one back:  pawlice allow remove <No.>")
	return 0
}

func allowable() []rules.Alert {
	var out []rules.Alert
	for _, a := range append(core.ReadAlerts(core.AlertsFile()), core.ReadAlerts(core.UserAlertsFile())...) {
		if a.Allow != nil {
			out = append(out, a)
		}
	}
	if len(out) > 15 {
		out = out[len(out)-15:]
	}
	return out
}

func allowRecent() int {
	as := allowable()
	if len(as) == 0 {
		fmt.Println("No recent warning can be allowed.")
		return 0
	}
	for _, a := range as {
		fmt.Printf("%s   %s  [%s, score %d]\n    %s\n    would allow: %s\n", a.ID, a.Time.Format("2006-01-02 15:04"), a.RuleID, a.Score, a.Title, a.Allow.Describe())
	}
	fmt.Println("\nAllow one:  pawlice allow add <the number at the start of its line>")
	return 0
}

func allowAdd(args []string) int {
	if len(args) == 0 {
		allowHelp()
		return 1
	}
	span, now := rules.DefaultSpan, time.Now()
	var rest []string
	for _, a := range args {
		if strings.HasPrefix(a, "+") {
			span = a
		} else {
			rest = append(rest, a)
		}
	}
	args = rest
	until, err := rules.ParseSpan(span, now)
	if err != nil {
		fmt.Println(err)
		return 1
	}
	if len(args) == 0 {
		allowHelp()
		return 1
	}
	var ex rules.Allow
	if len(args) == 1 { // the number of a warning
		for _, a := range allowable() {
			if a.ID == args[0] {
				ex = *a.Allow
			}
		}
		if ex.Rule == "" {
			fmt.Printf("I find no recent warning numbered %q that can be allowed. See them with: pawlice allow recent\n", args[0])
			return 1
		}
	} else {
		id, ok := knownRule(args[0])
		if !ok {
			fmt.Printf("I don't know a rule called %q. See them all with: pawlice docs list\n", args[0])
			return 1
		}
		ex.Rule = id
		for i := 1; i < len(args); i++ {
			if i+1 >= len(args) {
				fmt.Println("The option " + args[i] + " needs a value.")
				return 1
			}
			v := args[i+1]
			i++
			switch args[i-1] {
			case "--program":
				ex.By, ex.Program = rules.ByProgram, v
			case "--parent":
				ex.Parent = v
			case "--command":
				ex.By, ex.Text = rules.ByCommand, rules.NormText(v)
			case "--pattern", "--regex":
				if err := rules.CheckPattern(v); err != nil {
					fmt.Printf("Not added: %v.\n", err)
					return 1
				}
				ex.By, ex.Text = rules.ByPattern, strings.TrimSpace(v)
			case "--file":
				ex.By, ex.Text = rules.ByFile, rules.NormText(v)
			case "--site":
				ex.Rule, ex.By, ex.Text = rules.DownloadSourceID, rules.BySite, "site:"+strings.ToLower(strings.TrimSpace(v))
			default:
				fmt.Println("I don't know the option " + args[i-1] + ". Use --program, --parent, --command, --pattern, --file or --site.")
				return 1
			}
		}
		if ex.Program == "" && ex.Text == "" {
			fmt.Println("Say what to allow: --program <path or name>, --command \"<exact command>\", --file <name> or --site <address>.\nTo silence the whole rule instead: pawlice rules off " + ex.Rule)
			return 1
		}
		if ex.Program != "" && ex.Text == "" {
			ex.By = rules.ByProgram
		}
	}
	ex.Until = until
	saved, err := rules.AddAllow(core.AllowFile(), ex)
	if err != nil {
		fmt.Printf("I could not change the allow list: %v\n%s\n", err, needAdmin)
		return 1
	}
	fmt.Printf("Done. Exception #%d: for the rule %s, %s stays quiet about %s.\nIt lasts until: %s  (%s)\nTake it back with: pawlice allow remove %d\n",
		saved.N, saved.Rule, core.CatName, saved.Describe(), saved.Lasts(now), span, saved.N)
	note("An exception was added to the allow list", fmt.Sprintf("#%d  %s  %s  (until: %s)", saved.N, saved.Rule, saved.Describe(), saved.Lasts(now)))
	return 0
}

// allowEdit changes one exception in place.
func allowEdit(args []string) int {
	if len(args) < 2 {
		fmt.Println(`Say which one and what to change, for example:
  pawlice allow edit 3 +30d                      only how long it lasts
  pawlice allow edit 3 --parent explorer         only when started by this program
  pawlice allow edit 3 --program C:\Tools\mytool.exe
  pawlice allow edit 3 --command "<exact command>"
  pawlice allow edit 3 --pattern "<regular expression>"
Numbers: pawlice allow list`)
		return 1
	}
	n, err := strconv.Atoi(args[0])
	if err != nil {
		fmt.Println("Give me the number shown by: pawlice allow list")
		return 1
	}
	now := time.Now()
	type set struct{ opt, val string }
	var sets []set
	span := ""
	for i := 1; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "+") {
			span = a
			continue
		}
		switch a {
		case "--program", "--parent", "--command", "--pattern", "--regex", "--file", "--site", "--rule":
		default:
			fmt.Println("I don't know the option " + a + ". Use --program, --parent, --command, --pattern, --file, --site, --rule or a duration such as +30d.")
			return 1
		}
		if i+1 >= len(args) {
			fmt.Println("The option " + a + " needs a value.")
			return 1
		}
		sets = append(sets, set{a, strings.TrimSpace(args[i+1])})
		i++
	}
	var until time.Time
	if span != "" {
		if until, err = rules.ParseSpan(span, now); err != nil {
			fmt.Println(err)
			return 1
		}
	}
	before := ""
	change := func(a *rules.Allow) error {
		before = a.Describe()
		if a.By == rules.ByRule && len(sets) > 0 {
			return fmt.Errorf("#%d switches the whole rule %s off; only its duration can be changed. To allow one thing instead: pawlice rules on %s, then pawlice allow add", a.N, a.Rule, a.Rule)
		}
		for _, s := range sets {
			if s.val == "" && s.opt != "--parent" {
				return fmt.Errorf("the option %s needs a value", s.opt)
			}
			switch s.opt {
			case "--rule":
				id, ok := knownRule(s.val)
				if !ok {
					return fmt.Errorf("I don't know a rule called %q. See them all with: pawlice docs list", s.val)
				}
				a.Rule = id
				continue // what it covers stays the same
			case "--pattern", "--regex":
				if err := rules.CheckPattern(s.val); err != nil {
					return err
				}
				a.By, a.Text = rules.ByPattern, s.val
			case "--program":
				a.Program = s.val
				if a.Text == "" {
					a.By = rules.ByProgram
				}
			case "--parent":
				a.Parent = s.val
			case "--command":
				a.By, a.Text = rules.ByCommand, rules.NormText(s.val)
			case "--file":
				a.By, a.Text = rules.ByFile, rules.NormText(s.val)
			case "--site":
				a.Rule, a.By, a.Text, a.Program, a.Parent = rules.DownloadSourceID, rules.BySite, "site:"+strings.ToLower(s.val), "", ""
			}
			a.Label = "" // the old description no longer fits
		}
		if a.By != rules.ByRule && a.Program == "" && a.Text == "" {
			return fmt.Errorf("that would leave the exception empty")
		}
		if span != "" {
			a.Until = until
		}
		return nil
	}
	for _, path := range []string{core.AllowFile(), core.UserAllowFile()} {
		got, found, err := rules.EditAllow(path, n, change)
		if !found && err == nil {
			continue
		}
		if err != nil {
			if os.IsPermission(err) || strings.Contains(strings.ToLower(err.Error()), "denied") {
				fmt.Printf("I could not change the allow list: %v\n%s\n", err, needAdmin)
			} else {
				fmt.Printf("Not changed: %v.\n", err)
			}
			return 1
		}
		fmt.Printf("Changed exception #%d (rule %s).\n  before: %s\n  now:    %s\n  lasts until: %s\n", got.N, got.Rule, before, got.Describe(), got.Lasts(now))
		note("An exception in the allow list was changed", fmt.Sprintf("#%d  %s  %s  (until: %s; before: %s)", got.N, got.Rule, got.Describe(), got.Lasts(now), before))
		return 0
	}
	fmt.Println("No exception has that number. See them with: pawlice allow list")
	return 1
}

func allowRemove(args []string) int {
	if len(args) != 1 {
		fmt.Println("Which one? pawlice allow remove <number>   (numbers: pawlice allow list)")
		return 1
	}
	all := args[0] == "all"
	n, err := strconv.Atoi(args[0])
	if !all && err != nil {
		fmt.Println("Give me the number shown by: pawlice allow list")
		return 1
	}
	pick := func(a *rules.Allow) bool { return all || a.N == n }
	var gone []rules.Allow
	failed := false
	for _, path := range []string{core.AllowFile(), core.UserAllowFile()} {
		g, err := rules.RemoveAllow(path, pick)
		if err != nil {
			if list, _ := rules.LoadAllow(path); len(list) > 0 { // only matters if something there was to be removed
				for i := range list {
					if pick(&list[i]) {
						failed = true
					}
				}
			}
			continue
		}
		gone = append(gone, g...)
	}
	for _, a := range gone {
		fmt.Printf("Removed #%d: %s warns again about %s (rule %s).\n", a.N, core.CatName, a.Describe(), a.Rule)
		note("An exception was removed from the allow list", fmt.Sprintf("#%d  %s  %s", a.N, a.Rule, a.Describe()))
	}
	switch {
	case failed:
		fmt.Println("I could not change the allow list. " + needAdmin)
		return 1
	case len(gone) == 0:
		fmt.Println("Nothing to remove: no exception has that number.")
		return 1
	}
	return 0
}

// Allow handles "pawlice allow ...".
func Allow(args []string) int {
	if len(args) == 0 {
		return allowList()
	}
	switch args[0] {
	case "list":
		return allowList()
	case "recent":
		return allowRecent()
	case "add":
		return allowAdd(args[1:])
	case "edit", "change":
		return allowEdit(args[1:])
	case "remove", "rm", "delete":
		return allowRemove(args[1:])
	}
	allowHelp()
	return 0
}

// ruleSwitch switches a whole rule off or back on.
func ruleSwitch(idArg string, on bool) int {
	id, ok := knownRule(idArg)
	if !ok {
		fmt.Printf("I don't know a rule called %q. See them all with: pawlice docs list\n", idArg)
		return 1
	}
	if on {
		gone, err := rules.RemoveAllow(core.AllowFile(), func(a *rules.Allow) bool { return a.By == rules.ByRule && strings.EqualFold(a.Rule, id) })
		switch {
		case err != nil:
			fmt.Printf("I could not switch it on: %v\n%s\n", err, needAdmin)
			return 1
		case len(gone) == 0:
			fmt.Println(id + " was not switched off.")
			return 0
		}
		fmt.Println(id + " is on again.")
		note("A rule was switched back on", id)
		return 0
	}
	if _, err := rules.AddAllow(core.AllowFile(), rules.Allow{Rule: id, By: rules.ByRule}); err != nil {
		fmt.Printf("I could not switch it off: %v\n%s\n", err, needAdmin)
		return 1
	}
	fmt.Printf("%s is switched off: %s no longer warns about it at all.\nSwitch it back on with: pawlice rules on %s\n", id, core.CatName, id)
	note("A rule was switched off", id)
	return 0
}

// ruleRemove deletes one of the user's own rules from rules.json.
func ruleRemove(idArg string) int {
	path := core.CustomRulesFile()
	b, err := os.ReadFile(path)
	if err != nil {
		fmt.Printf("I could not read %s: %v\n", path, err)
		return 1
	}
	var in []rules.CustomRule
	if err := json.Unmarshal(b, &in); err != nil {
		fmt.Printf("%s is not valid JSON (%v): fix it first, see pawlice rules check\n", path, err)
		return 1
	}
	want := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(idArg)), "MY-")
	var keep []rules.CustomRule
	for _, c := range in {
		if strings.TrimPrefix(strings.ToUpper(c.ID), "MY-") != want {
			keep = append(keep, c)
		}
	}
	if len(keep) == len(in) {
		fmt.Printf("None of your own rules is called %q. (Built-in rules cannot be deleted, only switched off: pawlice rules off <RULE>)\n", idArg)
		return 1
	}
	if keep == nil {
		keep = []rules.CustomRule{}
	}
	out, _ := json.MarshalIndent(keep, "", "  ")
	if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
		fmt.Printf("I could not change %s: %v\n%s\n", path, err, needAdmin)
		return 1
	}
	fmt.Printf("Removed your rule MY-%s. %d of your own rules are left.\n", want, len(keep))
	return 0
}

// switchedOff lists the rules that are switched off.
func switchedOff() map[string]bool {
	off := map[string]bool{}
	list, _ := rules.LoadAllow(core.AllowFile())
	for _, a := range list {
		if a.By == rules.ByRule {
			off[strings.ToUpper(a.Rule)] = true
		}
	}
	return off
}
