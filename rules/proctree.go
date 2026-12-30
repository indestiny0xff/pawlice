package rules

import (
	"strconv"
	"strings"
	"sync"
	"time"
)

// ProcTree remembers which program started which, so that a rule can ask
// "was this started by Python, directly or through a shell?". A record of a
// program start only names its direct parent; the grandparents are found by
// walking back through the starts seen earlier.
type ProcTree struct {
	mu    sync.Mutex
	procs map[int]procNode
	seen  int
}

type procNode struct {
	image  string
	parent string // what its own record said about its parent
	ppid   int
	at     time.Time
}

const (
	procTreeMax  = 6000
	procTreeKeep = 24 * time.Hour
	// AncestorSep separates the programs in the "ancestors" field, nearest first.
	AncestorSep = " < "
)

// Add records one program start. parentImage is the parent's name as the
// record gives it (may be empty).
func (t *ProcTree) Add(pid, ppid int, image, parentImage string, now time.Time) {
	if pid <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.procs == nil {
		t.procs = map[int]procNode{}
	}
	t.procs[pid] = procNode{image, parentImage, ppid, now}
	t.seen++
	if len(t.procs) > procTreeMax || t.seen%2000 == 0 {
		for k, n := range t.procs {
			if now.Sub(n.at) > procTreeKeep {
				delete(t.procs, k)
			}
		}
		for k := range t.procs { // still too many: drop any, the table only helps recent starts
			if len(t.procs) <= procTreeMax {
				break
			}
			delete(t.procs, k)
		}
	}
}

// StartedBy reports whether the program pid was started by the program ppid.
func (t *ProcTree) StartedBy(pid, ppid int) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	n, ok := t.procs[pid]
	return ok && pid > 0 && n.ppid == ppid
}

// Ancestors returns the chain above a program that was just started: its
// parent first, then the parent's parent, and so on (at most depth programs).
// parentImage is what the record itself says about the direct parent; it is
// used when the parent started before we were watching.
//
// Process numbers are reused by the system, so a link is only followed when
// the older program was seen before the younger one.
func (t *ProcTree) Ancestors(ppid int, parentImage string, now time.Time, depth int) []string {
	out, _ := t.Chain(ppid, parentImage, now, depth)
	return out
}

// Chain is Ancestors together with the process number of each program.
func (t *ProcTree) Chain(ppid int, parentImage string, now time.Time, depth int) (out []string, pids []int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if parentImage != "" {
		out, pids = append(out, parentImage), append(pids, ppid)
	}
	n, ok := t.procs[ppid]
	if !ok || now.Sub(n.at) > procTreeKeep {
		return
	}
	if parentImage == "" && n.image != "" {
		out, pids = append(out, n.image), append(pids, ppid)
	} else if parentImage != "" && n.image != "" && !strings.EqualFold(baseName(n.image), baseName(parentImage)) {
		return // that number now belongs to another program
	}
	child := n
	for len(out) < depth {
		p, ok := t.procs[child.ppid]
		if !ok || child.ppid == 0 || p.image == "" || p.at.After(child.at) ||
			(child.parent != "" && !strings.EqualFold(baseName(p.image), baseName(child.parent))) {
			// its parent started before we were watching (or the number was
			// reused): the child's own record still names it
			if child.parent != "" {
				out, pids = append(out, child.parent), append(pids, child.ppid)
			}
			break
		}
		out, pids = append(out, p.image), append(pids, child.ppid)
		child = p
	}
	return
}

// JoinPids formats the process numbers of a chain for the "ancestorpids"
// field, in the same order as "ancestors".
func JoinPids(pids []int) string {
	s := make([]string, len(pids))
	for i, p := range pids {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, AncestorSep)
}

// starterOf finds, for a rule that looks at the chain of ancestors, the
// program in that chain the rule is about (the script, not the shell it went
// through): its path and, when known, its process number.
func starterOf(r *Rule, ev *Event) (image, pid string) {
	if r == nil || ev == nil || r.Field == nil || r.Field["ancestors"] == nil {
		return "", ""
	}
	want := r.Field["ancestors"]
	chain := strings.Split(ev.F("ancestors"), AncestorSep)
	pids := strings.Split(ev.F("ancestorpids"), AncestorSep)
	for i, a := range chain {
		if a = strings.TrimSpace(a); a != "" && want.MatchString(a) {
			if i < len(pids) {
				pid = strings.TrimSpace(pids[i])
			}
			return a, pid
		}
	}
	return "", ""
}

// JoinAncestors formats a chain for the "ancestors" field of an event.
func JoinAncestors(chain []string) string { return strings.Join(chain, AncestorSep) }
