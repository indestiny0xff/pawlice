//go:build linux

package sources

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"pawlice/rules"
)

// ProcInfo is what we know about a program that started.
type ProcInfo struct {
	PID, PPID int
	Image     string
	Cmdline   string
	UID       int
	seen      time.Time
}

// recent remembers programs that started lately, so that a program that has
// already exited can still be named when one of its file accesses shows up.
var recent = struct {
	sync.Mutex
	m map[int]ProcInfo
}{m: map[int]ProcInfo{}}

func remember(p ProcInfo) {
	recent.Lock()
	defer recent.Unlock()
	p.seen = time.Now()
	recent.m[p.PID] = p
	if len(recent.m) > 4000 {
		cut := time.Now().Add(-2 * time.Minute)
		for k, v := range recent.m {
			if v.seen.Before(cut) {
				delete(recent.m, k)
			}
		}
	}
}

// Lookup describes a process: live from /proc when it still runs, from memory
// when it has just exited.
func Lookup(pid int) (ProcInfo, bool) {
	if p, ok := readProc(pid); ok {
		return p, true
	}
	recent.Lock()
	defer recent.Unlock()
	p, ok := recent.m[pid]
	return p, ok && time.Since(p.seen) < 2*time.Minute
}

func readProc(pid int) (ProcInfo, bool) {
	dir := "/proc/" + strconv.Itoa(pid)
	raw, err := os.ReadFile(dir + "/cmdline")
	if err != nil || len(raw) == 0 {
		return ProcInfo{}, false // gone, or a kernel thread
	}
	if len(raw) > 8192 {
		raw = raw[:8192]
	}
	p := ProcInfo{PID: pid, Cmdline: strings.TrimSpace(strings.ReplaceAll(string(raw), "\x00", " "))}
	p.Image, _ = os.Readlink(dir + "/exe")
	p.Image = strings.TrimSuffix(p.Image, " (deleted)")
	if st, err := os.ReadFile(dir + "/stat"); err == nil {
		if i := strings.LastIndexByte(string(st), ')'); i > 0 {
			f := strings.Fields(string(st[i+1:]))
			if len(f) > 1 {
				p.PPID, _ = strconv.Atoi(f[1])
			}
		}
	}
	p.UID, _ = ownerOf(dir)
	return p, true
}

var interpreters = map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "fish": true, "ash": true,
	"perl": true, "ruby": true, "node": true, "php": true, "osascript": true, "sudo": true}

func isInterpreter(image string) bool {
	b := filepath.Base(image)
	return interpreters[b] || strings.HasPrefix(b, "python")
}

func pipeOf(pid, fd int) string {
	t, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/fd/" + strconv.Itoa(fd))
	if err != nil || !strings.HasPrefix(t, "pipe:") {
		return ""
	}
	return t
}

func writerOf(pipe string, not int) int {
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == not {
			continue
		}
		if pipeOf(pid, 1) == pipe {
			return pid
		}
	}
	return 0
}

// pipeline rebuilds "curl ... | bash" for a program that reads its orders
// from a pipe. It returns "" when there is nothing to rebuild.
func pipeline(p ProcInfo) string {
	parent, _ := readProc(p.PPID)
	parts := []string{p.Cmdline}
	cur := p.PID
	for depth := 0; depth < 4; depth++ {
		pipe := pipeOf(cur, 0)
		if pipe == "" {
			break
		}
		var w ProcInfo
		for try := 0; try < 5; try++ {
			pid := writerOf(pipe, cur)
			if pid == 0 {
				break
			}
			var ok bool
			if w, ok = readProc(pid); !ok {
				break
			}
			// A child of the shell that has not become its program yet still
			// looks like the shell itself: give it a moment.
			if w.Cmdline != parent.Cmdline || w.PID == parent.PID {
				break
			}
			w = ProcInfo{}
			time.Sleep(50 * time.Millisecond)
		}
		if w.PID == 0 {
			break
		}
		parts = append([]string{w.Cmdline}, parts...)
		cur = w.PID
	}
	if len(parts) < 2 {
		return ""
	}
	return strings.Join(parts, " | ")
}

// readerOf finds the program that reads the other end of a pipe.
func readerOf(pipe string, not int) int {
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == not {
			continue
		}
		if pipeOf(pid, 0) == pipe {
			return pid
		}
	}
	return 0
}

var feeders = map[string]bool{"curl": true, "wget": true, "base64": true, "xxd": true, "fetch": true}

// fedShell handles the other side: a downloader whose output goes into a
// pipe. Downloads can finish in a blink, so we look for the reader at once.
func fedShell(p ProcInfo, emit func(*rules.Event)) {
	pipe := pipeOf(p.PID, 1)
	if pipe == "" {
		return
	}
	for try := 0; try < 6; try++ {
		if pid := readerOf(pipe, p.PID); pid != 0 {
			if r, ok := readProc(pid); ok && isInterpreter(r.Image) && r.Cmdline != p.Cmdline {
				parent, _ := readProc(r.PPID)
				if r.Cmdline != parent.Cmdline || try == 5 {
					emit(procEvent(r, p.Cmdline+" | "+r.Cmdline))
					return
				}
			}
		}
		time.Sleep(40 * time.Millisecond)
	}
}

func procEvent(p ProcInfo, text string) *rules.Event {
	parent, _ := readProc(p.PPID)
	// who started the program that started this one, and so on upwards
	var chain []string
	var pids []int
	for up, hops := parent, 0; up.PID > 1 && hops < 6; hops++ {
		chain, pids = append(chain, up.Image), append(pids, up.PID)
		next, ok := readProc(up.PPID)
		if !ok {
			break
		}
		up = next
	}
	return &rules.Event{Kind: rules.KindProc, Source: "Programs", Channel: "proc", Text: text, Time: time.Now(),
		Fields: map[string]string{"cmdline": text, "image": p.Image, "pid": strconv.Itoa(p.PID), "ppid": strconv.Itoa(p.PPID),
			"parent": parent.Cmdline, "ancestors": rules.JoinAncestors(chain), "ancestorpids": rules.JoinPids(pids), "uid": strconv.Itoa(p.UID)}}
}

func report(p ProcInfo, emit func(*rules.Event)) {
	pid := p.PID
	remember(p)
	emit(procEvent(p, p.Cmdline))
	if feeders[filepath.Base(p.Image)] {
		pipe := pipeOf(pid, 1)
		if pipe != "" {
			go fedShell(p, emit)
		}
	}
	if isInterpreter(p.Image) && pipeOf(pid, 0) != "" {
		go func() {
			time.Sleep(40 * time.Millisecond)
			if text := pipeline(p); text != "" {
				emit(procEvent(p, text))
			}
		}()
	}
}

// ProcWatch reports every program that starts. It asks the kernel directly
// (no extra software needed); if the kernel refuses, it falls back to looking
// at the process list several times a second.
func ProcWatch(stop <-chan struct{}, emit func(*rules.Event), logf func(string, ...any)) {
	if err := procConnector(stop, emit); err != nil {
		logf("live program feed not available (%v): checking the program list 5 times a second instead", err)
		procPoll(stop, emit)
	}
}

// scanner finds new programs by listing /proc. A child first looks like a
// copy of its parent and becomes its own program a moment later, so a young
// process whose command line changed is reported again.
type scanner struct {
	seen map[int]string    // pid -> command line last reported
	born map[int]time.Time // pid -> first time we saw it
	last time.Time
}

func newScanner() *scanner {
	s := &scanner{seen: map[int]string{}, born: map[int]time.Time{}}
	s.scan(nil)
	return s
}

func (s *scanner) scan(emit func(*rules.Event)) {
	s.last = time.Now()
	ents, _ := os.ReadDir("/proc")
	alive := make(map[int]bool, len(ents))
	self := os.Getpid()
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == self {
			continue
		}
		alive[pid] = true
		old, had := s.seen[pid]
		if had && time.Since(s.born[pid]) > 3*time.Second {
			continue // settled: it will not turn into another program without a new start
		}
		if emit == nil {
			s.seen[pid], s.born[pid] = "-", time.Time{}
			continue
		}
		p, ok := readProc(pid)
		if !ok || (had && p.Cmdline == old) {
			if !had {
				s.seen[pid], s.born[pid] = "", time.Now()
			}
			continue
		}
		if !had {
			s.born[pid] = time.Now()
		}
		s.seen[pid] = p.Cmdline
		report(p, emit)
	}
	for pid := range s.seen {
		if !alive[pid] {
			delete(s.seen, pid)
			delete(s.born, pid)
		}
	}
}

func procPoll(stop <-chan struct{}, emit func(*rules.Event)) {
	s := newScanner()
	t := time.NewTicker(200 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			s.scan(emit)
		}
	}
}

func procConnector(stop <-chan struct{}, emit func(*rules.Event)) error {
	const cnIdxProc, cnValProc, mcastListen, evExec = 1, 1, 1, 0x00000002
	sock, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM, unix.NETLINK_CONNECTOR)
	if err != nil {
		return err
	}
	defer unix.Close(sock)
	if err := unix.Bind(sock, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: cnIdxProc, Pid: uint32(os.Getpid())}); err != nil {
		return err
	}
	_ = unix.SetsockoptInt(sock, unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<20)
	_ = unix.SetsockoptTimeval(sock, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1})
	msg := make([]byte, 16+20+4)
	le := binary.LittleEndian
	le.PutUint32(msg[0:], uint32(len(msg)))
	le.PutUint16(msg[4:], unix.NLMSG_DONE)
	le.PutUint32(msg[12:], uint32(os.Getpid()))
	le.PutUint32(msg[16:], cnIdxProc)
	le.PutUint32(msg[20:], cnValProc)
	le.PutUint16(msg[32:], 4)
	le.PutUint32(msg[36:], mcastListen)
	if err := unix.Sendto(sock, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 64<<10)
	// Inside a container or WSL the kernel announces programs with numbers from
	// outside, which mean nothing here. When that shows, each announcement is
	// used as a signal to look at the program list right away instead.
	hitN, missN, foreign := 0, 0, false
	sc := newScanner()
	// The kernel answers a subscription at once. Some sandboxes accept the
	// request but never deliver anything: no answer within 3 seconds = no feed.
	got := false
	deadline := time.Now().Add(3 * time.Second)
	for {
		select {
		case <-stop:
			return nil
		default:
		}
		n, _, err := unix.Recvfrom(sock, buf, 0)
		if err != nil {
			if err == unix.EAGAIN || err == unix.EINTR || err == unix.ENOBUFS {
				if foreign {
					sc.scan(emit) // quiet second: catch up on anything still young
				}
				if !got && time.Now().After(deadline) {
					return unix.ENOTSUP
				}
				continue
			}
			return err
		}
		for b := buf[:n]; len(b) >= 16; {
			l := int(le.Uint32(b))
			if l < 16 || l > len(b) {
				break
			}
			if l >= 60 && le.Uint32(b[36:]) == evExec {
				got = true
				switch {
				case foreign:
					if time.Since(sc.last) > 10*time.Millisecond {
						sc.scan(emit)
					}
				default:
					pid := int(le.Uint32(b[56:]))
					if p, ok := readProc(pid); ok {
						hitN++
						if pid != os.Getpid() && sc.seen[pid] != p.Cmdline {
							sc.seen[pid], sc.born[pid] = p.Cmdline, time.Now()
							report(p, emit)
						}
					} else {
						sc.scan(emit) // nothing lost while we find out which case we are in
						if missN++; missN >= 4 && hitN == 0 {
							foreign = true
						}
					}
				}
			} else if l >= 40 {
				got = true
			}
			b = b[(l+3)&^3:]
		}
	}
}
