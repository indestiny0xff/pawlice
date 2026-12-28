//go:build darwin

package sources

import (
	"encoding/binary"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"pawlice/rules"
)

// On macOS there is no simple live feed of program starts without special
// Apple permissions, so we look at the process list several times a second.
// Programs that live for less than that can be missed.

type macProc struct {
	pid, ppid, pgid, uid int
	image, cmdline       string
}

func procArgs(pid int) (image, cmdline string) {
	raw, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(raw) < 8 {
		return "", ""
	}
	argc := int(binary.LittleEndian.Uint32(raw))
	rest := raw[4:]
	end := 0
	for end < len(rest) && rest[end] != 0 {
		end++
	}
	image = string(rest[:end])
	for end < len(rest) && rest[end] == 0 {
		end++
	}
	var args []string
	for i := 0; i < argc && end < len(rest); i++ {
		start := end
		for end < len(rest) && rest[end] != 0 {
			end++
		}
		args = append(args, string(rest[start:end]))
		end++
	}
	cmdline = strings.Join(args, " ")
	if len(cmdline) > 8192 {
		cmdline = cmdline[:8192]
	}
	return image, cmdline
}

func listProcs() map[int]macProc {
	out := map[int]macProc{}
	ks, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return out
	}
	for i := range ks {
		k := &ks[i]
		out[int(k.Proc.P_pid)] = macProc{pid: int(k.Proc.P_pid), ppid: int(k.Eproc.Ppid), pgid: int(k.Eproc.Pgid), uid: int(k.Eproc.Ucred.Uid)}
	}
	return out
}

var macShells = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "fish": true, "osascript": true,
	"perl": true, "ruby": true, "node": true, "sudo": true}

// ProcWatch reports the programs that start.
func ProcWatch(stop <-chan struct{}, emit func(*rules.Event), logf func(string, ...any)) {
	known := listProcs()
	self := unix.Getpid()
	logf("program watch on (process list checked 4 times a second)")
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		cur := listProcs()
		var fresh []macProc
		for pid, p := range cur {
			if _, had := known[pid]; had || pid == self {
				continue
			}
			p.image, p.cmdline = procArgs(pid)
			if p.cmdline == "" {
				continue
			}
			cur[pid] = p
			fresh = append(fresh, p)
		}
		for pid, p := range known { // keep what we already learned
			if c, ok := cur[pid]; ok && c.cmdline == "" {
				cur[pid] = p
			}
		}
		known = cur
		for _, p := range fresh {
			text := p.cmdline
			// "curl ... | bash": the shell puts both programs in one group.
			base := filepath.Base(p.image)
			if macShells[base] || strings.HasPrefix(base, "python") {
				for _, q := range fresh {
					qb := filepath.Base(q.image)
					if q.pid != p.pid && q.pgid == p.pgid && (qb == "curl" || qb == "wget" || qb == "base64" || qb == "echo" || qb == "printf") {
						text = q.cmdline + " | " + p.cmdline
						break
					}
				}
			}
			parent := known[p.ppid]
			// who started the program that started this one, and so on upwards
			var chain []string
			var pids []int
			for up, hops := parent, 0; up.pid > 1 && hops < 6; hops++ {
				chain, pids = append(chain, up.image), append(pids, up.pid)
				next, ok := known[up.ppid]
				if !ok {
					break
				}
				up = next
			}
			emit(&rules.Event{Kind: rules.KindProc, Source: "Programs", Channel: "proc", Text: text, Time: time.Now(),
				Fields: map[string]string{"cmdline": text, "image": p.image, "pid": strconv.Itoa(p.pid), "ppid": strconv.Itoa(p.ppid),
					"parent": parent.cmdline, "ancestors": rules.JoinAncestors(chain), "ancestorpids": rules.JoinPids(pids), "uid": strconv.Itoa(p.uid)}})
		}
	}
}
