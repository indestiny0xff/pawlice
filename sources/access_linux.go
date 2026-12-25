//go:build linux

package sources

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"pawlice/rules"
)

// Folders (inside a home) whose files hold secrets, and what kind.
var secretDirs = []struct{ glob, what string }{
	{".mozilla/firefox/*", "browser"}, {"snap/firefox/common/.mozilla/firefox/*", "browser"},
	{".var/app/org.mozilla.firefox/.mozilla/firefox/*", "browser"}, {".librewolf/*", "browser"}, {".zen/*", "browser"},
	{".config/google-chrome/*", "browser"}, {".config/google-chrome/*/Network", "browser"},
	{".config/chromium/*", "browser"}, {".config/chromium/*/Network", "browser"},
	{".config/BraveSoftware/Brave-Browser/*", "browser"}, {".config/BraveSoftware/Brave-Browser/*/Network", "browser"},
	{".config/microsoft-edge/*", "browser"}, {".config/microsoft-edge/*/Network", "browser"},
	{".config/vivaldi/*", "browser"}, {".config/vivaldi/*/Network", "browser"}, {".config/opera", "browser"},
	{"snap/chromium/common/chromium/*", "browser"}, {"snap/chromium/common/chromium/*/Network", "browser"},
	{".var/app/com.google.Chrome/config/google-chrome/*", "browser"}, {".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser/*", "browser"},
	{".local/share/keyrings", "keyring"}, {".local/share/kwalletd", "keyring"},
	{".ssh", "ssh"},
	{".electrum/wallets", "wallet"}, {".bitcoin", "wallet"}, {".bitcoin/wallets", "wallet"}, {".config/Exodus/exodus.wallet", "wallet"},
	{".config/atomic/Local Storage/leveldb", "wallet"}, {".ethereum/keystore", "wallet"}, {"Monero/wallets", "wallet"},
	{".config/Electrum/wallets", "wallet"}, {".sparrow/wallets", "wallet"}, {".walletwasabi/client/Wallets", "wallet"},
}

var secretFile = map[string]*regexp.Regexp{
	"browser": regexp.MustCompile(`^(logins\.json|key[34]\.db|cookies\.sqlite|Login Data.*|Cookies|Web Data)$`),
	"keyring": regexp.MustCompile(`\.(keyring|kwl)$`),
	"ssh":     regexp.MustCompile(`^(id_[^.]+|[^.]*_(rsa|dsa|ecdsa|ed25519))$`),
	"wallet":  regexp.MustCompile(`^(wallet\.dat|[^.].*)$`),
}

type touch struct {
	pid   int
	image string
	at    time.Time
}

// Access watches who opens the files that hold secrets. It uses the kernel's
// own file-access notifications, so it sees every program, even one that
// lives for a split second.
type Access struct {
	mu     sync.Mutex
	fd     int
	marks  map[string]string // marked folder -> kind ("browser", ..., "docs")
	baits  map[string]bool
	last   map[string]touch // bait file -> who opened it last
	writes map[int][]time.Time
	quiet  map[string]time.Time
	perm   bool // the kernel makes a program wait until we have looked at it
}

// NewAccess starts the notifications. It needs administrator rights.
func NewAccess() (*Access, error) {
	// First choice: the kernel holds a program for an instant while it opens a
	// secret file, so we can always tell which program it is, even one that
	// lives for a few milliseconds. We always answer "go ahead": Pawlice warns,
	// it does not block.
	perm := true
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_CONTENT|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK, unix.O_RDONLY|unix.O_LARGEFILE|unix.O_CLOEXEC)
	if err != nil {
		perm = false
		fd, err = unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK, unix.O_RDONLY|unix.O_LARGEFILE|unix.O_CLOEXEC)
	}
	if err != nil {
		return nil, err
	}
	return &Access{perm: perm, fd: fd, marks: map[string]string{}, baits: map[string]bool{}, last: map[string]touch{},
		writes: map[int][]time.Time{}, quiet: map[string]time.Time{}}, nil
}

// mark (re)registers every folder to watch. New browser profiles and new
// users appear over time, so this runs again every half minute.
func (a *Access) mark(secrets, docs bool) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	open := uint64(unix.FAN_OPEN)
	if a.perm {
		open = unix.FAN_OPEN_PERM
	}
	add := func(path, what string, mask uint64) {
		if err := unix.FanotifyMark(a.fd, unix.FAN_MARK_ADD, mask, unix.AT_FDCWD, path); err == nil {
			a.marks[path] = what
			n++
		}
	}
	for _, h := range Homes() {
		if secrets {
			for _, s := range secretDirs {
				m, _ := filepath.Glob(filepath.Join(h.Dir, s.glob))
				for _, dir := range m {
					if st, err := os.Stat(dir); err == nil && st.IsDir() {
						add(dir, s.what, open|unix.FAN_EVENT_ON_CHILD)
					}
				}
			}
		}
		if docs {
			for _, d := range docDirs {
				dir := filepath.Join(h.Dir, d)
				if st, err := os.Stat(dir); err == nil && st.IsDir() {
					add(dir, "docs", unix.FAN_MODIFY|unix.FAN_EVENT_ON_CHILD)
				}
			}
		}
	}
	if docs {
		for _, p := range BaitPaths() {
			if unix.FanotifyMark(a.fd, unix.FAN_MARK_ADD, open|unix.FAN_MODIFY, unix.AT_FDCWD, p) == nil {
				a.baits[p] = true
			}
		}
	}
	return n
}

// Who tells which program last touched a bait file, or which program has been
// rewriting the most files in a documents folder during the last seconds.
func (a *Access) Who(path string) (pid, image string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if t, ok := a.last[path]; ok && time.Since(t.at) < 20*time.Second {
		return strconv.Itoa(t.pid), t.image
	}
	type pc struct{ pid, n int }
	var top []pc
	for p, ts := range a.writes {
		n := 0
		for _, t := range ts {
			if time.Since(t) < 12*time.Second {
				n++
			}
		}
		if n >= 5 {
			top = append(top, pc{p, n})
		}
	}
	if len(top) == 0 {
		return "", ""
	}
	sort.Slice(top, func(i, j int) bool { return top[i].n > top[j].n })
	if info, ok := Lookup(top[0].pid); ok {
		return strconv.Itoa(top[0].pid), info.Image
	}
	return "", ""
}

// Run reads notifications until stop is closed.
func (a *Access) Run(stop <-chan struct{}, secrets, docs bool, emit func(*rules.Event), logf func(string, ...any)) {
	defer unix.Close(a.fd)
	logf("secret-file watch on (%d folders)", a.mark(secrets, docs))
	self := os.Getpid()
	buf := make([]byte, 16<<10)
	nextMark := time.Now().Add(30 * time.Second)
	for {
		select {
		case <-stop:
			return
		default:
		}
		if time.Now().After(nextMark) {
			a.mark(secrets, docs)
			nextMark = time.Now().Add(30 * time.Second)
		}
		fds := []unix.PollFd{{Fd: int32(a.fd), Events: unix.POLLIN}}
		if n, err := unix.Poll(fds, 1000); err != nil || n == 0 {
			continue
		}
		n, err := unix.Read(a.fd, buf)
		if err != nil || n < 24 {
			continue
		}
		for b := buf[:n]; len(b) >= 24; {
			l := int(binary.LittleEndian.Uint32(b))
			if l < 24 || l > len(b) {
				break
			}
			mask := binary.LittleEndian.Uint64(b[8:])
			fd := int(int32(binary.LittleEndian.Uint32(b[16:])))
			pid := int(int32(binary.LittleEndian.Uint32(b[20:])))
			b = b[l:]
			if fd < 0 {
				continue
			}
			path, _ := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
			if pid != self && path != "" {
				a.handle(path, pid, mask, emit) // the program is still held here: we can read who it is
			}
			if mask&unix.FAN_OPEN_PERM != 0 {
				var resp [8]byte
				binary.LittleEndian.PutUint32(resp[0:], uint32(fd))
				binary.LittleEndian.PutUint32(resp[4:], unix.FAN_ALLOW)
				_, _ = unix.Write(a.fd, resp[:])
			}
			unix.Close(fd)
		}
	}
}

func (a *Access) handle(path string, pid int, mask uint64, emit func(*rules.Event)) {
	a.mu.Lock()
	what := a.marks[filepath.Dir(path)]
	bait := a.baits[path] || filepath.Base(path) == BaitName
	a.mu.Unlock()
	info, known := Lookup(pid)
	if bait {
		a.mu.Lock()
		a.last[path] = touch{pid, info.Image, time.Now()}
		a.mu.Unlock()
		return // the documents watch raises the alarm when the bait really changes
	}
	if what == "docs" {
		if mask&unix.FAN_MODIFY != 0 {
			a.mu.Lock()
			ts := append(a.writes[pid], time.Now())
			if len(ts) > 400 {
				ts = ts[len(ts)-400:]
			}
			a.writes[pid] = ts
			if len(a.writes) > 500 {
				for k, v := range a.writes {
					if len(v) == 0 || time.Since(v[len(v)-1]) > time.Minute {
						delete(a.writes, k)
					}
				}
			}
			a.mu.Unlock()
		}
		return
	}
	rx := secretFile[what]
	if rx == nil || mask&(unix.FAN_OPEN|unix.FAN_OPEN_PERM) == 0 || !rx.MatchString(filepath.Base(path)) || !known {
		return
	}
	if what == "ssh" && strings.HasSuffix(path, ".pub") {
		return
	}
	key := what + "|" + info.Image
	a.mu.Lock()
	if time.Now().Before(a.quiet[key]) {
		a.mu.Unlock()
		return
	}
	a.quiet[key] = time.Now().Add(20 * time.Second)
	a.mu.Unlock()
	emit(&rules.Event{Kind: rules.KindAccess, Channel: "access", Source: "Secret files", Text: path, Time: time.Now(),
		Fields: map[string]string{"what": what, "path": path, "image": info.Image, "cmdline": info.Cmdline, "processid": strconv.Itoa(pid)}})
}
