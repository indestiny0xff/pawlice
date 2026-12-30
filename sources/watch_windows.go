//go:build windows

package sources

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows/registry"

	"pawlice/rules"
)

type snapshot map[string]map[string]string // scope -> name -> value

// Poller remembers the state of every watch and reports differences.
type Poller struct {
	watches   []*rules.Watch
	state     map[string]snapshot
	statePath string
	next      map[string]time.Time
	dirty     bool
	lastSave  time.Time
	kick      chan string
}

// NewPoller creates a poller for the given watch groups. State is persisted in
// statePath so that changes made while Pawlice was not running are still seen.
func NewPoller(groups map[string]bool, statePath string) *Poller {
	p := &Poller{state: map[string]snapshot{}, statePath: statePath, next: map[string]time.Time{}, kick: make(chan string, 16)}
	for i := range rules.Watches {
		if groups[rules.Watches[i].Group] {
			p.watches = append(p.watches, &rules.Watches[i])
		}
	}
	if b, err := os.ReadFile(statePath); err == nil {
		_ = json.Unmarshal(b, &p.state)
	}
	return p
}

// Run polls until stop is closed.
func (p *Poller) Run(stop <-chan struct{}, emit func(*rules.Change)) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		for _, c := range p.Tick(time.Now()) {
			c := c
			emit(&c)
		}
		select {
		case <-stop:
			p.save(true)
			return
		case <-t.C:
		case id := <-p.kick:
			delete(p.next, id) // due now
		}
	}
}

// Kick has one watch checked right away, and again a moment later, instead
// of at its next turn. Used for the Run box history when Explorer has just
// started a program: the typed command is then judged at once, not up to a
// second later.
func (p *Poller) Kick(id string) {
	send := func() {
		select {
		case p.kick <- id:
		default:
		}
	}
	send()
	for _, d := range []time.Duration{150 * time.Millisecond, 450 * time.Millisecond} {
		time.AfterFunc(d, send)
	}
}

// Tick checks every watch that is due.
func (p *Poller) Tick(now time.Time) []rules.Change {
	var out []rules.Change
	for _, w := range p.watches {
		if now.Before(p.next[w.ID]) {
			continue
		}
		every := w.Every
		if every <= 0 {
			every = 10
		}
		p.next[w.ID] = now.Add(time.Duration(every) * time.Second)
		cur := collect(w)
		old, known := p.state[w.ID]
		if !known {
			p.state[w.ID] = cur
			p.dirty = true
			continue
		}
		for scope, items := range cur {
			prev, seen := old[scope]
			if seen {
				out = append(out, diff(w, scope, prev, items)...)
			}
			if !seen || !sameMap(prev, items) {
				old[scope] = items
				p.dirty = true
			}
		}
	}
	p.save(false)
	return out
}

func sameMap(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if x, ok := b[k]; !ok || x != v {
			return false
		}
	}
	return true
}

func (p *Poller) save(force bool) {
	if !p.dirty || p.statePath == "" || (!force && time.Since(p.lastSave) < 5*time.Second) {
		return
	}
	b, err := json.Marshal(p.state)
	if err != nil {
		return
	}
	tmp := p.statePath + ".tmp"
	if os.WriteFile(tmp, b, 0o644) == nil && os.Rename(tmp, p.statePath) == nil {
		p.dirty, p.lastSave = false, time.Now()
	}
}

func diff(w *rules.Watch, scope string, old, cur map[string]string) []rules.Change {
	var out []rules.Change
	for name, v := range cur {
		ov, had := old[name]
		if had && ov == v {
			continue
		}
		c := rules.Change{Watch: w, Scope: scope, Name: name, Old: ov, New: v, Created: !had}
		switch w.Type {
		case rules.WDir:
			c.Detail = fileStrings(filepath.Join(scope, name))
		case rules.WTasks:
			c.Detail = taskActions(filepath.Join(scope, name))
		case rules.WFile:
			c.Detail = addedLines(ov, v)
			if c.Detail == "" {
				continue
			}
		}
		out = append(out, c)
	}
	for name, ov := range old {
		if _, still := cur[name]; !still {
			out = append(out, rules.Change{Watch: w, Scope: scope, Name: name, Old: ov, Deleted: true})
		}
	}
	return out
}

func addedLines(old, cur string) string {
	had := map[string]bool{}
	for _, l := range strings.Split(old, "\n") {
		had[l] = true
	}
	var add []string
	for _, l := range strings.Split(cur, "\n") {
		if l != "" && !had[l] {
			add = append(add, l)
		}
	}
	return strings.Join(add, " ; ")
}

// ------------------------------------------------------------- collection

var reUserSID = regexp.MustCompile(`^S-1-5-21-[\d-]+$`)

func userSIDs() []string {
	k, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, _ := k.ReadSubKeyNames(-1)
	var out []string
	for _, n := range names {
		if reUserSID.MatchString(n) {
			out = append(out, n)
		}
	}
	return out
}

func profileDirs() []string {
	const pl = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, pl, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, _ := k.ReadSubKeyNames(-1)
	var out []string
	for _, n := range names {
		if !reUserSID.MatchString(n) {
			continue
		}
		sk, err := registry.OpenKey(registry.LOCAL_MACHINE, pl+`\`+n, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		if s, _, err := sk.GetStringValue("ProfileImagePath"); err == nil && s != "" {
			if x, err := registry.ExpandString(s); err == nil {
				s = x
			}
			out = append(out, s)
		}
		sk.Close()
	}
	return out
}

func collect(w *rules.Watch) snapshot {
	snap := snapshot{}
	switch w.Type {
	case rules.WDir, rules.WFile, rules.WTasks:
		for _, raw := range w.Paths {
			for _, p := range expandPath(raw) {
				var items map[string]string
				var ok bool
				switch w.Type {
				case rules.WDir:
					items, ok = dirItems(p)
				case rules.WFile:
					items, ok = fileItems(p)
				default:
					items, ok = taskItems(p)
				}
				if ok {
					snap[p] = items
				}
			}
		}
		return snap
	}
	for _, hive := range w.Hives {
		type root struct {
			key    registry.Key
			prefix string
			sub    string
		}
		var roots []root
		if hive == "HKLM" {
			roots = append(roots, root{registry.LOCAL_MACHINE, "HKLM", ""})
		} else {
			for _, sid := range userSIDs() {
				roots = append(roots, root{registry.USERS, `HKU\` + sid, sid + `\`})
			}
		}
		for _, r := range roots {
			for _, path := range w.Paths {
				items, ok := regItems(w, r.key, r.sub+path)
				if ok {
					snap[r.prefix+`\`+path] = items
				}
			}
		}
	}
	return snap
}

// regItems reads one key. ok=false means "could not look" (access denied),
// which is different from "the key does not exist" (ok=true, no items).
func regItems(w *rules.Watch, root registry.Key, path string) (map[string]string, bool) {
	items := map[string]string{}
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return items, errors.Is(err, registry.ErrNotExist)
	}
	defer k.Close()
	switch w.Type {
	case rules.WRegValues:
		names, _ := k.ReadValueNames(-1)
		for _, n := range names {
			if v, ok := regValue(k, n); ok {
				items[n] = v
			}
		}
	case rules.WRegNamed:
		for _, n := range w.Names {
			if v, ok := regValue(k, n); ok {
				items[n] = v
			}
		}
	case rules.WRegSubkeys:
		subs, _ := k.ReadSubKeyNames(-1)
		for _, s := range subs {
			items[s] = "1"
		}
	case rules.WRegSubVal:
		subs, _ := k.ReadSubKeyNames(-1)
		for _, s := range subs {
			sk, err := registry.OpenKey(k, s, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			if v, ok := regValue(sk, w.Names[0]); ok && v != "" {
				items[s] = v
			}
			sk.Close()
		}
	}
	return items, true
}

func regValue(k registry.Key, name string) (string, bool) {
	n, typ, err := k.GetValue(name, nil)
	if err != nil {
		return "", false
	}
	switch typ {
	case registry.SZ, registry.EXPAND_SZ:
		s, _, err := k.GetStringValue(name)
		return s, err == nil
	case registry.MULTI_SZ:
		ss, _, err := k.GetStringsValue(name)
		return strings.Join(ss, "; "), err == nil
	case registry.DWORD, registry.QWORD:
		v, _, err := k.GetIntegerValue(name)
		return fmt.Sprint(v), err == nil
	}
	buf := make([]byte, n)
	n, _, err = k.GetValue(name, buf)
	if err != nil {
		return "", false
	}
	if n > 64 {
		n = 64
	}
	return hex.EncodeToString(buf[:n]), true
}

func expandPath(p string) []string {
	p = strings.ReplaceAll(p, "{windir}", envOr("SystemRoot", `C:\Windows`))
	p = strings.ReplaceAll(p, "{programdata}", envOr("ProgramData", `C:\ProgramData`))
	if !strings.Contains(p, "{profile}") {
		return []string{p}
	}
	var out []string
	for _, d := range profileDirs() {
		out = append(out, strings.ReplaceAll(p, "{profile}", d))
	}
	return out
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func notFound(err error) bool { return errors.Is(err, fs.ErrNotExist) }

func dirItems(dir string) (map[string]string, bool) {
	items := map[string]string{}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return items, notFound(err)
	}
	for _, e := range ents {
		if info, err := e.Info(); err == nil {
			items[e.Name()] = fmt.Sprintf("%d|%d", info.Size(), info.ModTime().Unix())
		}
	}
	return items, true
}

func fileItems(path string) (map[string]string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return map[string]string{}, notFound(err)
	}
	var lines []string
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if i := strings.IndexByte(l, '#'); i >= 0 {
			l = strings.TrimSpace(l[:i])
		}
		if l != "" {
			lines = append(lines, strings.Join(strings.Fields(l), " "))
		}
	}
	s := strings.Join(lines, "\n")
	if len(s) > 16<<10 {
		s = s[:16<<10]
	}
	return map[string]string{"content": s}, true
}

func taskItems(root string) (map[string]string, bool) {
	items := map[string]string{}
	if _, err := os.ReadDir(root); err != nil {
		return items, notFound(err)
	}
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		items[rel] = fmt.Sprintf("%d|%d", info.Size(), info.ModTime().Unix())
		return nil
	})
	return items, true
}

func decodeText(b []byte) string {
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		u := make([]uint16, (len(b)-2)/2)
		for i := range u {
			u[i] = binary.LittleEndian.Uint16(b[2+2*i:])
		}
		return string(utf16.Decode(u))
	}
	return string(b)
}

var (
	reExec = regexp.MustCompile(`(?is)<Exec>(.*?)</Exec>`)
	reCmd  = regexp.MustCompile(`(?is)<Command>(.*?)</Command>`)
	reArgs = regexp.MustCompile(`(?is)<Arguments>(.*?)</Arguments>`)
)

// taskActions returns what a scheduled task runs.
func taskActions(path string) string {
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 1<<20 {
		return ""
	}
	x := decodeText(b)
	var out []string
	for _, m := range reExec.FindAllStringSubmatch(x, 8) {
		s := ""
		if c := reCmd.FindStringSubmatch(m[1]); c != nil {
			s = strings.TrimSpace(c[1])
		}
		if a := reArgs.FindStringSubmatch(m[1]); a != nil {
			s += " " + strings.TrimSpace(a[1])
		}
		if s = strings.TrimSpace(unescape.Replace(s)); s != "" {
			out = append(out, s)
		}
	}
	return strings.Join(out, " ; ")
}

// fileStrings pulls the readable text out of a file (for a shortcut, that
// reveals what it launches).
func fileStrings(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	b := make([]byte, 64<<10)
	n, _ := f.Read(b)
	b = b[:n]
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".bat" || ext == ".cmd" || ext == ".vbs" || ext == ".js" || ext == ".ps1" || ext == ".url" {
		s := strings.Join(strings.Fields(decodeText(b)), " ")
		if len(s) > 600 {
			s = s[:600]
		}
		return s
	}
	if ext != ".lnk" {
		return ""
	}
	seen := map[string]bool{}
	var parts []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if len(s) >= 5 && !seen[s] {
			seen[s] = true
			parts = append(parts, s)
		}
	}
	var run []byte
	for _, c := range b { // ASCII runs
		if c >= 32 && c < 127 {
			run = append(run, c)
			continue
		}
		add(string(run))
		run = run[:0]
	}
	add(string(run))
	var wrun []rune
	for i := 0; i+1 < len(b); i += 2 { // UTF-16 runs
		c := rune(binary.LittleEndian.Uint16(b[i:]))
		if c >= 32 && c < 0x250 && c != 127 {
			wrun = append(wrun, c)
			continue
		}
		add(string(wrun))
		wrun = wrun[:0]
	}
	add(string(wrun))
	s := strings.Join(parts, " ")
	if len(s) > 600 {
		s = s[:600]
	}
	return s
}
