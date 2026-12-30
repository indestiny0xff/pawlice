package fix

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"pawlice/core"
)

// Frozen is one program put on pause.
type Frozen struct {
	PID  int    `json:"pid"`
	Name string `json:"name"`
}

// Held is what was put on pause for one alert, waiting for the user's answer.
// Nothing resumes it except that answer (or removing Pawlice).
type Held struct {
	Alert string    `json:"alert"`
	Rule  string    `json:"rule"`
	Title string    `json:"title"`
	Name  string    `json:"name"`
	Since time.Time `json:"since"`
	Procs []Frozen  `json:"procs"`
}

var heldMu sync.Mutex

// PausedFile lists what is on pause. Only the service writes it.
func PausedFile() string { return filepath.Join(core.DataDir(), "paused.json") }

// LoadPaused reads the list of what is on pause.
func LoadPaused() []Held {
	var out []Held
	if b, err := os.ReadFile(PausedFile()); err == nil {
		_ = json.Unmarshal(b, &out)
	}
	return out
}

func savePaused(list []Held) {
	if list == nil {
		list = []Held{}
	}
	b, _ := json.MarshalIndent(list, "", "  ")
	tmp := PausedFile() + ".new"
	if os.WriteFile(tmp, append(b, '\n'), 0o644) == nil {
		_ = os.Chmod(tmp, 0o644)
		_ = os.Rename(tmp, PausedFile())
	}
}

// Hold puts a program and everything it started on pause and remembers it
// under the alert's number. It returns the program's name.
func Hold(alertID, rule, title, pid, image string) (string, error) {
	if alertID == "" {
		return "", errors.New("no alert to attach the pause to")
	}
	procs, name, err := pauseTree(pid, image)
	if err != nil {
		// It has already finished: what it started and left running is
		// paused in its place.
		left, n, lerr := pauseLeftBy(pid)
		if lerr != nil {
			return "", err
		}
		procs, name = left, n
	}
	heldMu.Lock()
	defer heldMu.Unlock()
	savePaused(append(LoadPaused(), Held{Alert: alertID, Rule: rule, Title: title, Name: name, Since: time.Now(), Procs: procs}))
	return name, nil
}

// HoldCommand pauses every program that is running the given command line
// (what was typed in the Run box), each with everything it started. pids are
// the process numbers of the programs known to have been started with that
// command: they are paused first, and if one has already finished, what it
// started is. Without them, or when none is left, the running programs are
// searched for that command line.
func HoldCommand(alertID, rule, title, cmd string, pids ...int) (string, error) {
	if alertID == "" {
		return "", errors.New("no alert to attach the pause to")
	}
	procs, name, err := pauseStarted(pids)
	if err != nil {
		procs, name, err = pauseByCommand(cmd)
	}
	if err != nil {
		return "", err
	}
	heldMu.Lock()
	defer heldMu.Unlock()
	savePaused(append(LoadPaused(), Held{Alert: alertID, Rule: rule, Title: title, Name: name, Since: time.Now(), Procs: procs}))
	return name, nil
}

// take removes one entry from the list and returns it.
func take(alertID string) (Held, bool) {
	heldMu.Lock()
	defer heldMu.Unlock()
	list := LoadPaused()
	for i, h := range list {
		if h.Alert == alertID {
			savePaused(append(list[:i:i], list[i+1:]...))
			return h, true
		}
	}
	return Held{}, false
}

// IsHeld reports whether something is on pause for this alert.
func IsHeld(alertID string) bool {
	for _, h := range LoadPaused() {
		if h.Alert == alertID {
			return true
		}
	}
	return false
}

// Release lets what was paused for an alert continue. ok is false when
// nothing was on pause for it; n is how many programs were set going again.
func Release(alertID string) (name string, n int, ok bool) {
	h, ok := take(alertID)
	if !ok {
		return "", 0, false
	}
	procs := h.Procs
	if runtime.GOOS != "windows" {
		// Windows counts pauses per program; elsewhere one "continue" undoes
		// them all, so leave alone what another unanswered alert still holds.
		still := map[int]bool{}
		for _, o := range LoadPaused() {
			for _, f := range o.Procs {
				still[f.PID] = true
			}
		}
		procs = nil
		for _, f := range h.Procs {
			if !still[f.PID] {
				procs = append(procs, f)
			}
		}
	}
	return h.Name, resumeProcs(procs), true
}

// Forget drops the entry of an alert without resuming anything (the program
// was stopped for good).
func Forget(alertID string) { take(alertID) }

// ReleaseAll lets everything continue. Used when Pawlice is removed, so that
// nothing stays frozen with nobody left to answer.
func ReleaseAll() int {
	heldMu.Lock()
	list := LoadPaused()
	if len(list) > 0 {
		savePaused(nil)
	}
	heldMu.Unlock()
	n := 0
	for _, h := range list {
		n += resumeProcs(h.Procs)
	}
	return n
}

// Prune forgets entries whose programs no longer exist (after a restart of
// the computer, for example).
func Prune() {
	heldMu.Lock()
	defer heldMu.Unlock()
	list := LoadPaused()
	var keep []Held
	for _, h := range list {
		for _, p := range h.Procs {
			if alive(p) {
				keep = append(keep, h)
				break
			}
		}
	}
	if len(keep) != len(list) {
		savePaused(keep)
	}
}
