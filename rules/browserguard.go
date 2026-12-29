package rules

import (
	"regexp"
	"strings"
	"time"
)

// Rules against the ways password stealers get around the lock browsers put
// on saved logins and cookies ("app-bound encryption"): driving the browser
// from outside on a copy of the profile, posing as a part of the browser,
// or pushing code into the running browser.

const (
	// a browser's own program, by file name
	browserExe = `\\(chrome|msedge|brave|vivaldi|opera|opera_gx|chromium|msedgewebview2)\.exe$`
	// the folders browsers are installed in (for everybody or for one user)
	browserHome = `\\(google\\chrome( beta| dev| sxs)?|microsoft\\edge( beta| dev| sxs)?|microsoft\\edgecore|microsoft\\edgewebview|` +
		`bravesoftware\\brave-browser(-beta|-nightly)?|vivaldi|chromium)\\application\\`
	operaHome = `\\appdata\\local\\programs\\opera( gx)?\\`
	// a profile folder that is not the browser's real one: a copy made
	// somewhere a program can write without asking
	profileCopy = `--user-data-dir=["']?[^"'\n]{0,200}(\\temp\\|\\tmp\\|\\users\\public\\|\\programdata\\|\\downloads\\|\\appdata\\(local|roaming|locallow)\\)`
	profileReal = `\\appdata\\local\\(google\\chrome( beta| dev| sxs)?|microsoft\\edge( beta| dev| sxs)?|bravesoftware\\brave-browser(-beta|-nightly)?|vivaldi|chromium)\\user data|` +
		`\\appdata\\roaming\\opera software\\`
)

// The parts of Windows that do start threads in other programs as part of
// their job. Any other Windows program doing it to a browser is a program
// that was taken over (stealers hide inside MSBuild, RegAsm, grpconv... and
// push code into the browser from there).
const sysThreadOK = `^[a-z]:\\windows\\(system32|syswow64)\\(csrss|wininit|winlogon|services|svchost|lsass|smss|werfault|wermgr|dwm|ctfmon|sihost|taskhostw|conhost|dllhost|runtimebroker|wmiprvse|securityhealthservice|vmtoolsd)\.exe$`

// BrowserGuardRules are added to the Windows rule set.
var BrowserGuardRules = []Rule{
	tx("BROWSER-COPY", 64, "T1185",
		"Your browser was started on a copy of your profile, under remote control",
		"A program started your browser with the option that lets another program drive it, and pointed it at a profile folder in a temporary place instead of your real one. Recent browsers refuse remote control on the real profile, so password stealers copy it first and open the copy. Web developers' testing tools use throw-away profiles too.",
		advBrowser, browserSwitch).and(browserName, profileCopy).unless(browserTool+`|`+profileReal).
		only(KindProc, KindScript, KindRunMRU).dyn(byStarter(64, 88, reOddStarterWin)),

	// The collector checks the signature of every program started from a
	// browser's folder and says so in the "signed" field. The browser's own
	// helpers change names from one version to the next, but they are always
	// signed by its maker; a program dropped there by something else is not.
	{ID: "BROWSER-STRANGER", Score: 84, Mitre: "T1036.005", Kinds: []string{KindProc},
		Title:    "An unsigned program is running from inside your browser's own folder",
		Explain:  "A program that does not carry a valid signature was started from the folder where your browser is installed. Everything the browser puts there is signed by its maker. Browsers only unlock saved passwords and cookies for programs living in that folder, so password stealers copy themselves there to pass for the browser.",
		Advice:   "If you don't know it, say Yes so I stop it, then run a full scan with Windows Security and change your important passwords from another device.",
		Evidence: "{image}",
		When:     "a program without a valid signature starts from a web browser's install folder",
		Field:    map[string]*regexp.Regexp{"image": re(browserHome + `([^\\]+\\){0,4}[^\\]+\.exe$`), "signed": re(`^no$`)}},

	// No remote-control switch here: the browser is started where nobody can
	// see it so that code can be pushed into it. Only reported when the
	// starter is a program from an unusual folder or a Windows program that
	// has no business starting a browser; a terminal, a script of yours or
	// an installed program printing a page to PDF stay silent.
	{ID: "BROWSER-GHOST", Score: 80, Mitre: "T1185", Kinds: []string{KindProc}, IsText: false,
		Title:    "A program started your browser where you cannot see it",
		Explain:  "A program that normally has nothing to do with your browser started it without a window, or far off the screen. Password stealers do this to get a browser of their own that they can then take the saved passwords and cookies from.",
		Advice:   advBrowser,
		Evidence: "{parent} -> {cmdline}",
		When:     "a browser is started without a window, or off the screen, by a program from an unusual folder or by a Windows program that never starts browsers",
		Text:     re(`--headless\b|--window-position=-\d{4,}`),
		And:      []*regexp.Regexp{re(browserName)},
		Unless:   re(browserSwitch + `|` + browserTool + `|--print-to-pdf|--screenshot|--dump-dom`),
		Custom:   func(e *Event) bool { return browserStarterOdd(e.F("parent")) }},

	ev("SYS-THREAD-BROWSER", 86, "T1055", "sysmon", []int{8},
		"A program pushed its own code into your browser",
		"A program from outside the usual program folders forced its code to run inside your web browser. From in there it can ask for your saved passwords and login cookies as if it were the browser. Password stealers do exactly this.",
		advPw).
		field("targetimage", browserExe).
		field("sourceimage", `.`).
		fieldUnless("sourceimage", `^[a-z]:\\program files( \(x86\))?\\|^[a-z]:\\programdata\\microsoft\\windows defender\\|`+sysThreadOK+`|`+browserHome+`|`+operaHome).
		show("{sourceimage} -> {targetimage}").fix("kill-source"),
}

var (
	reBrowserExe  = re(browserExe)
	reBrowserHome = re(browserHome)
	// a command that force-closes a browser
	reBrowserKill = re(`\b(taskkill(\.exe)?\s[^\n]{0,80}|stop-process\s[^\n]{0,60}|wmic(\.exe)?\s+process\s[^\n]{0,60}(delete|terminate)[^\n]{0,40}|` +
		`pkill\s[^\n]{0,30}|killall\s[^\n]{0,30})(chrome|msedge|brave|vivaldi|opera|chromium|firefox)`)
	// the alerts about a browser put under remote control
	browserDriven = map[string]bool{"BROWSER-DEBUG": true, "BROWSER-HIDDEN": true, "BROWSER-COPY": true, "BROWSER-GHOST": true}
	reWinDir      = re(`^[a-z]:\\windows\\`)
)

// How long after a browser was force-closed a remote-controlled restart still
// counts as the same move.
const browserKillWindow = 2 * time.Minute

// browserStarter names the program that started a browser, when it runs from
// an unusual folder (not the desktop, a terminal, an editor or the browser).
func browserStarter(e *Event) (image, pid string) {
	chain := strings.Split(e.F("ancestors"), AncestorSep)
	pids := strings.Split(e.F("ancestorpids"), AncestorSep)
	if len(chain) == 0 || len(pids) == 0 {
		return "", ""
	}
	a, p := strings.TrimSpace(chain[0]), strings.TrimSpace(pids[0])
	if a == "" || !pidOK(p) {
		return "", ""
	}
	odd, never := reOddStarterWin, reNeverWin
	if strings.HasPrefix(a, "/") {
		odd, never = reOddStarterNix, reNeverNix
	}
	if strings.HasPrefix(a, "/") {
		if !odd.MatchString(a) || never.MatchString(baseName(a)) {
			return "", ""
		}
	} else if !browserStarterOdd(a) {
		return "", ""
	}
	return a, p
}

// InBrowserHome reports whether a program lives in a browser's install folder.
func InBrowserHome(image string) bool { return reBrowserHome.MatchString(image) }

// BrowserFromOddStarter reports whether a browser was just started by a
// program from an unusual folder: worth a look inside its memory, because
// that is how code gets pushed into a browser.
func BrowserFromOddStarter(image, parent string) bool {
	return reBrowserExe.MatchString(image) && browserStarterOdd(parent)
}

// browserStarterOdd reports whether the program that started a browser is
// one that should not: it runs from an unusual folder, or it is a Windows
// program other than the desktop, the shells and the service hosts (a
// stealer hiding inside MSBuild, RegAsm, grpconv...).
func browserStarterOdd(parent string) bool {
	if parent == "" || reBrowserHome.MatchString(parent) || reBrowserExe.MatchString(parent) {
		return false
	}
	base := baseName(parent)
	if reNeverWin.MatchString(base) {
		return false
	}
	if reOddStarterWin.MatchString(parent) {
		return true
	}
	return reWinDir.MatchString(parent) && !reShellWin.MatchString(base) && !reSysStarterOK.MatchString(base)
}

// Windows programs that do open the browser for the user.
var reSysStarterOK = re(`^(rundll32|openwith|dllhost|msiexec|control|mmc|hh|helppane|taskmgr|notepad|mspaint|write|wordpad|snippingtool|backgroundtaskhost|applicationframehost|shellexperiencehost|searchapp|searchui|ctfmon|osk|magnify|narrator|consent|wermgr|werfault|compattelrunner|pickerhost|launchwinapp|ie4uinit|systemsettings|systemsettingsadminflows|fodhelper|credentialuibroker|wwahost|lockapp|textinputhost|widgets|gamebar|msedge_proxy)\.exe$`)
