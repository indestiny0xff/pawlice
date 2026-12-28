package rules

import (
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

// Ancestors returns the chain above a program that was just started: its
// parent first, then the parent's parent, and so on (at most depth programs).
// parentImage is what the record itself says about the direct parent; it is
// used when the parent started before we were watching.
//
// Process numbers are reused by the system, so a link is only followed when
// the older program was seen before the younger one.
func (t *ProcTree) Ancestors(ppid int, parentImage string, now time.Time, depth int) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []string
	if parentImage != "" {
		out = append(out, parentImage)
	}
	n, ok := t.procs[ppid]
	if !ok || now.Sub(n.at) > procTreeKeep {
		return out
	}
	if parentImage == "" && n.image != "" {
		out = append(out, n.image)
	} else if parentImage != "" && n.image != "" && !strings.EqualFold(baseName(n.image), baseName(parentImage)) {
		return out // that number now belongs to another program
	}
	child := n
	for len(out) < depth {
		p, ok := t.procs[child.ppid]
		if !ok || child.ppid == 0 || p.image == "" || p.at.After(child.at) ||
			(child.parent != "" && !strings.EqualFold(baseName(p.image), baseName(child.parent))) {
			// its parent started before we were watching (or the number was
			// reused): the child's own record still names it
			if child.parent != "" {
				out = append(out, child.parent)
			}
			break
		}
		out = append(out, p.image)
		child = p
	}
	return out
}

// JoinAncestors formats a chain for the "ancestors" field of an event.
func JoinAncestors(chain []string) string { return strings.Join(chain, AncestorSep) }
