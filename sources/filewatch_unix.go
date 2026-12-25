//go:build !windows

package sources

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"pawlice/rules"
)

// Home is one person's home folder on this computer.
type Home struct {
	User     string
	Dir      string
	UID, GID int
}

// Homes lists the home folders of real people (not technical accounts).
func Homes() []Home {
	var out []Home
	seen := map[string]bool{}
	add := func(user, dir string, uid, gid int) {
		if dir == "" || dir == "/" || seen[dir] {
			return
		}
		if st, err := os.Stat(dir); err != nil || !st.IsDir() {
			return
		}
		seen[dir] = true
		out = append(out, Home{user, dir, uid, gid})
	}
	if runtime.GOOS == "darwin" {
		ents, _ := os.ReadDir("/Users")
		for _, e := range ents {
			n := e.Name()
			if !e.IsDir() || n == "Shared" || n == "Guest" || strings.HasPrefix(n, ".") {
				continue
			}
			dir := filepath.Join("/Users", n)
			uid, gid := ownerOf(dir)
			add(n, dir, uid, gid)
		}
		return out
	}
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.Split(sc.Text(), ":")
		if len(p) < 7 {
			continue
		}
		uid, _ := strconv.Atoi(p[2])
		gid, _ := strconv.Atoi(p[3])
		if uid < 1000 || uid >= 60000 || strings.Contains(p[6], "nologin") || strings.HasSuffix(p[6], "/false") {
			continue
		}
		add(p[0], p[5], uid, gid)
	}
	return out
}

// FilePoller remembers the state of the watched files and folders and
// reports what is new. It is the Linux/Mac counterpart of the registry poller.
type FilePoller struct {
	watches []*rules.Watch
	path    string
	state   map[string]map[string]string // scope -> item -> signature
	seen    map[string]bool              // patterns already expanded once
	next    map[string]time.Time
}

type fileState struct {
	State map[string]map[string]string `json:"state"`
	Seen  map[string]bool              `json:"seen"`
}

// NewFilePoller prepares a poller for the watch groups that are switched on.
func NewFilePoller(osName string, groups map[string]bool, statePath string) *FilePoller {
	p := &FilePoller{path: statePath, state: map[string]map[string]string{}, seen: map[string]bool{}, next: map[string]time.Time{}}
	ws := rules.WatchesFor(osName)
	for i := range ws {
		if groups[ws[i].Group] {
			p.watches = append(p.watches, &ws[i])
		}
	}
	if b, err := os.ReadFile(statePath); err == nil {
		var s fileState
		if json.Unmarshal(b, &s) == nil && s.State != nil {
			p.state = s.State
			if s.Seen != nil {
				p.seen = s.Seen
			}
		}
	}
	return p
}

// Count is the number of active watches.
func (p *FilePoller) Count() int { return len(p.watches) }

func (p *FilePoller) save() {
	b, _ := json.Marshal(fileState{p.state, p.seen})
	tmp := p.path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, p.path)
	}
}

// Run polls until stop is closed.
func (p *FilePoller) Run(stop <-chan struct{}, emit func(*rules.Change)) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	p.pass(emit) // first pass: learn what is already there
	p.save()
	for {
		select {
		case <-stop:
			p.save()
			return
		case <-t.C:
			if p.pass(emit) {
				p.save()
			}
		}
	}
}

func (p *FilePoller) pass(emit func(*rules.Change)) bool {
	now := time.Now()
	dirty := false
	var homes []Home
	for _, w := range p.watches {
		if now.Before(p.next[w.ID]) {
			continue
		}
		every := w.Every
		if every <= 0 {
			every = 15
		}
		p.next[w.ID] = now.Add(time.Duration(every) * time.Second)
		if homes == nil {
			homes = Homes()
		}
		for _, raw := range w.Paths {
			for _, pat := range expandHome(raw, homes) {
				known := p.seen[w.ID+"|"+pat]
				p.seen[w.ID+"|"+pat] = true
				if !known {
					dirty = true
				}
				for _, scope := range expandGlob(pat) {
					cur, ok := items(w, scope)
					if !ok {
						continue // cannot read it: say nothing rather than guess
					}
					key := w.ID + "|" + scope
					old, had := p.state[key]
					if !had {
						p.state[key] = cur
						dirty = true
						// A brand new file matched by a pattern we already knew
						// (a new file in /etc/cron.d) is news; anything else is
						// simply the first time we look, so we only learn it.
						if !(known && strings.Contains(pat, "*")) {
							continue
						}
						old = map[string]string{}
					}
					for _, c := range diff(w, scope, old, cur) {
						dirty = true
						c := c
						emit(&c)
					}
					p.state[key] = cur
				}
			}
		}
	}
	return dirty
}

func expandHome(raw string, homes []Home) []string {
	if !strings.Contains(raw, "{home}") {
		return []string{raw}
	}
	var out []string
	for _, h := range homes {
		out = append(out, strings.ReplaceAll(raw, "{home}", h.Dir))
	}
	return out
}

func expandGlob(pat string) []string {
	if !strings.Contains(pat, "*") {
		return []string{pat}
	}
	m, _ := filepath.Glob(pat)
	var out []string
	for _, f := range m {
		if st, err := os.Stat(f); err == nil && st.Mode().IsRegular() {
			out = append(out, f)
		}
	}
	return out
}

// items reads the current state of one scope. ok is false when the scope
// cannot be read (no permission): that is different from "empty".
func items(w *rules.Watch, scope string) (map[string]string, bool) {
	out := map[string]string{}
	switch w.Type {
	case rules.WFile:
		b, err := readSmall(scope, 512<<10)
		if errors.Is(err, fs.ErrNotExist) {
			return out, true
		}
		if err != nil {
			return nil, false
		}
		for _, l := range strings.Split(string(b), "\n") {
			l = strings.TrimSpace(l)
			if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			out[l] = "1"
		}
		return out, true
	case rules.WDir:
		ents, err := os.ReadDir(scope)
		if errors.Is(err, fs.ErrNotExist) {
			return out, true
		}
		if err != nil {
			return nil, false
		}
		for i, e := range ents {
			if i > 1500 {
				break
			}
			n := e.Name()
			if e.IsDir() || !wanted(w.Names, n) {
				continue
			}
			sum := sha1.Sum([]byte(FileDetail(filepath.Join(scope, n))))
			out[n] = hex.EncodeToString(sum[:8])
		}
		return out, true
	}
	return nil, false
}

func wanted(suffixes []string, name string) bool {
	if len(suffixes) == 0 {
		return true
	}
	for _, s := range suffixes {
		if strings.HasSuffix(strings.ToLower(name), s) {
			return true
		}
	}
	return false
}

func diff(w *rules.Watch, scope string, old, cur map[string]string) []rules.Change {
	var out []rules.Change
	names := make([]string, 0, len(cur))
	for n := range cur {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		ov, had := old[n]
		if had && ov == cur[n] {
			continue
		}
		c := rules.Change{Watch: w, Scope: scope, Name: n, Created: !had}
		if w.Type == rules.WFile {
			c.New, c.Detail = n, n
		} else {
			c.Old, c.New = ov, cur[n]
			c.Detail = FileDetail(filepath.Join(scope, n))
		}
		out = append(out, c)
	}
	if w.OnDelete {
		for n, ov := range old {
			if _, still := cur[n]; !still {
				out = append(out, rules.Change{Watch: w, Scope: scope, Name: n, Old: ov, Deleted: true})
			}
		}
	}
	return out
}

func readSmall(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	b := make([]byte, max)
	n, _ := f.Read(b)
	return b[:n], nil
}

var (
	rePlistStr = regexp.MustCompile(`<string>([^<]*)</string>`)
	rePrint    = regexp.MustCompile(`[\x20-\x7e]{4,}`)
)

// FileDetail says, in one line, what a start-up file would run: the Exec line
// of a .desktop file, the ExecStart of a service, the program of a launch
// agent, or the first commands of a script.
func FileDetail(path string) string {
	link := ""
	if t, err := os.Readlink(path); err == nil {
		link = t
		if t == "/dev/null" {
			return "" // a masked unit: switched off on purpose
		}
	}
	b, err := readSmall(path, 64<<10)
	if err != nil {
		return link
	}
	low := strings.ToLower(path)
	var parts []string
	switch {
	case bytes.HasPrefix(b, []byte("bplist")):
		for _, m := range rePrint.FindAll(b, 60) {
			parts = append(parts, string(m))
		}
	case strings.HasSuffix(low, ".plist"):
		s := string(b)
		if i := strings.Index(s, "ProgramArguments"); i >= 0 {
			if j := strings.Index(s[i:], "</array>"); j > 0 {
				s = s[i : i+j]
			}
		} else if i := strings.Index(s, "<key>Program</key>"); i >= 0 {
			s = s[i:min(len(s), i+600)]
		}
		for _, m := range rePlistStr.FindAllStringSubmatch(s, 40) {
			parts = append(parts, m[1])
		}
	default:
		keys := []string{}
		switch {
		case strings.HasSuffix(low, ".desktop"):
			keys = []string{"exec=", "tryexec="}
		case strings.HasSuffix(low, ".service"), strings.HasSuffix(low, ".timer"), strings.HasSuffix(low, ".socket"), strings.HasSuffix(low, ".path"):
			keys = []string{"execstart=", "execstartpre=", "execstartpost=", "execstop=", "unit="}
		}
		for _, l := range strings.Split(string(b), "\n") {
			l = strings.TrimSpace(l)
			if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, ";") {
				continue
			}
			if len(keys) == 0 {
				parts = append(parts, l)
				continue
			}
			for _, k := range keys {
				if strings.HasPrefix(strings.ToLower(l), k) {
					parts = append(parts, strings.TrimLeft(l[len(k):], "-@!+: "))
				}
			}
		}
	}
	s := strings.Join(parts, " ")
	s = strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", `"`).Replace(s)
	if len(s) > 900 {
		s = s[:900]
	}
	return strings.TrimSpace(s)
}
