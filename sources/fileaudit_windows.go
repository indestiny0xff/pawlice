//go:build windows

package sources

import (
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"pawlice/core"
	"pawlice/rules"
)

// Windows can write down which program opens a file, but only for files and
// folders that carry an "audit" mark, and only when the "File System" audit
// setting is on (setup switches it on). This file puts that mark on the
// folders where browsers keep saved passwords, cookies and their key, and on
// crypto-wallet folders, and it keeps a few bait wallets that no honest
// program ever opens. The records come back as event 4663 (see parse).

// The mark: write down every successful "read data" by anybody.
//   - on a folder whose direct files matter (a browser profile): the files in
//     it, not its sub-folders (the cache would flood the journal)
//   - on a wallet folder: everything below it
const (
	auditFilesOnly = "S:AI(AU;OIIONPSA;CC;;;WD)"
	auditTree      = "S:AI(AU;OICISA;CC;;;WD)"
)

// AuditState is what was marked and created, so that removing Pawlice can
// undo it.
type AuditState struct {
	Marked []string `json:"marked"` // folders given the audit mark
	Decoys []string `json:"decoys"` // bait files created
}

func auditStateFile() string { return filepath.Join(core.DataDir(), "fileaudit.json") }

func loadAuditState() AuditState {
	var s AuditState
	if b, err := os.ReadFile(auditStateFile()); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

func saveAuditState(s AuditState) {
	b, _ := json.MarshalIndent(s, "", "  ")
	_ = os.WriteFile(auditStateFile(), b, 0o644)
}

var decoys = struct {
	sync.RWMutex
	set map[string]bool // lower-case paths of the bait files and their folders
}{set: map[string]bool{}}

// isDecoy reports whether a path is one of the bait wallets.
func isDecoy(path string) bool {
	p := strings.ToLower(strings.TrimSpace(path))
	decoys.RLock()
	defer decoys.RUnlock()
	return decoys.set[p]
}

func setDecoys(files []string) {
	m := map[string]bool{}
	for _, f := range files {
		m[strings.ToLower(f)] = true
		m[strings.ToLower(filepath.Dir(f))] = true
	}
	decoys.Lock()
	decoys.set = m
	decoys.Unlock()
}

// enablePrivilege switches on one of the rights this process holds but does
// not use by default.
func enablePrivilege(name string) error {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return err
	}
	defer tok.Close()
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, n, &luid); err != nil {
		return err
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	if err := windows.AdjustTokenPrivileges(tok, false, &tp, uint32(unsafe.Sizeof(tp)), nil, nil); err != nil {
		return err
	}
	if e := windows.GetLastError(); e == windows.ERROR_NOT_ALL_ASSIGNED {
		return e
	}
	return nil
}

// markAudit puts the audit mark on a folder. It reports false when the
// folder already carries audit marks (ours from before, or somebody else's,
// which are left alone).
func markAudit(dir, sddl string) (bool, error) {
	old, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.SACL_SECURITY_INFORMATION)
	if err != nil {
		return false, err
	}
	if s := old.String(); strings.Contains(s, "(AU;") || strings.Contains(s, "(OU;") {
		return false, nil
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return false, err
	}
	sacl, _, err := sd.SACL()
	if err != nil {
		return false, err
	}
	return true, windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.SACL_SECURITY_INFORMATION, nil, nil, nil, sacl)
}

// unmarkAudit removes the audit mark from a folder (and from what inherited it).
func unmarkAudit(dir string) error {
	var sacl *windows.ACL // nil = no audit marks at all
	if sd, err := windows.SecurityDescriptorFromString("S:AI"); err == nil {
		sacl, _, _ = sd.SACL()
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.SACL_SECURITY_INFORMATION, nil, nil, nil, sacl)
}

func isDir(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

func userProfiles() []string {
	root := filepath.Join(os.Getenv("SystemDrive")+`\`, "Users")
	ents, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		switch strings.ToLower(e.Name()) {
		case "public", "default", "default user", "all users", "defaultapppool":
			continue
		}
		p := filepath.Join(root, e.Name())
		if e.IsDir() && isDir(filepath.Join(p, "AppData")) {
			out = append(out, p)
		}
	}
	return out
}

// Chromium browsers: where each keeps its "User Data".
var chromiumBases = []string{
	`AppData\Local\Google\Chrome\User Data`, `AppData\Local\Google\Chrome Beta\User Data`,
	`AppData\Local\Microsoft\Edge\User Data`, `AppData\Local\BraveSoftware\Brave-Browser\User Data`,
	`AppData\Local\Vivaldi\User Data`, `AppData\Local\Chromium\User Data`,
	`AppData\Roaming\Opera Software\Opera Stable`, `AppData\Roaming\Opera Software\Opera GX Stable`,
}

// auditTargets lists, for one user, the folders to mark: those whose direct
// files matter, and those to mark as a whole.
func auditTargets(profile string) (filesOnly, trees []string) {
	for _, b := range chromiumBases {
		base := filepath.Join(profile, b)
		if !isDir(base) {
			continue
		}
		filesOnly = append(filesOnly, base) // Local State (the key)
		ents, _ := os.ReadDir(base)
		for _, e := range ents {
			n := e.Name()
			if !e.IsDir() || (n != "Default" && !strings.HasPrefix(n, "Profile ") && n != "Guest Profile") {
				continue
			}
			p := filepath.Join(base, n)
			filesOnly = append(filesOnly, p) // Login Data, Web Data
			if isDir(filepath.Join(p, "Network")) {
				filesOnly = append(filesOnly, filepath.Join(p, "Network")) // Cookies
			}
			// wallet add-ons: the rules know which ones
			ext := filepath.Join(p, "Local Extension Settings")
			if xs, err := os.ReadDir(ext); err == nil {
				for _, x := range xs {
					if d := filepath.Join(ext, x.Name()); x.IsDir() && rules.WinAccessWhat(d) == "wallet" {
						trees = append(trees, d)
					}
				}
			}
		}
	}
	if ents, err := os.ReadDir(filepath.Join(profile, `AppData\Roaming\Mozilla\Firefox\Profiles`)); err == nil {
		for _, e := range ents {
			if e.IsDir() {
				filesOnly = append(filesOnly, filepath.Join(profile, `AppData\Roaming\Mozilla\Firefox\Profiles`, e.Name()))
			}
		}
	}
	// wallet programs: the rules know their folders; look for them where
	// such programs keep their data, a few levels deep
	for _, top := range []struct {
		dir   string
		depth int
	}{{`AppData\Roaming`, 3}, {`AppData\Local`, 3}, {`Documents`, 2}} {
		trees = append(trees, walletFolders(filepath.Join(profile, top.dir), top.depth)...)
	}
	return
}

// walletFolders returns the folders below dir, at most depth levels down,
// that the rules know as a wallet's own.
func walletFolders(dir string, depth int) (out []string) {
	if depth == 0 {
		return nil
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	for _, e := range ents {
		if !e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		switch strings.ToLower(e.Name()) {
		case "temp", "packages", "microsoft", "google", "programs", "npm-cache", "node_modules", "cache":
			continue // large, and never a wallet's home
		}
		d := filepath.Join(dir, e.Name())
		if rules.WinAccessWhat(d) == "wallet" {
			out = append(out, d)
			continue
		}
		out = append(out, walletFolders(d, depth-1)...)
	}
	return
}

// Bait wallets: programs that are no longer made or that very few people
// use, but that every stealer's shopping list still names. A bait is only
// placed where the folder does not exist, and is taken back as soon as
// anything else appears next to it (a real installation).
var decoySpecs = []struct{ dir, file string }{
	{`AppData\Roaming\Armory`, `armory_2QwYjd8K_.wallet`},
	{`AppData\Roaming\bytecoin`, `main.wallet`},
	{`AppData\Roaming\com.liberty.jaxx\IndexedDB\file__0.indexeddb.leveldb`, `000003.log`},
}

const decoyMark = ".pawlice-bait"

func placeDecoys(profile string, have map[string]bool) (made []string) {
	for _, d := range decoySpecs {
		dir := filepath.Join(profile, d.dir)
		file := filepath.Join(dir, d.file)
		mark := filepath.Join(dir, decoyMark)
		if have[strings.ToLower(file)] {
			// ours from before: still alone in its folder?
			if ents, err := os.ReadDir(dir); err == nil && len(ents) > 2 {
				os.Remove(file)
				os.Remove(mark)
				continue // a real program moved in: the bait is gone, the folder is theirs
			}
			if _, err := os.Stat(file); err == nil {
				made = append(made, file)
				continue
			}
		}
		// the top folder of the program must not exist yet
		top := filepath.Join(profile, strings.Join(strings.Split(d.dir, `\`)[:3], `\`))
		if _, err := os.Stat(top); err == nil {
			continue
		}
		if os.MkdirAll(dir, 0o755) != nil {
			continue
		}
		b := make([]byte, 3072)
		_, _ = rand.Read(b)
		if os.WriteFile(file, b, 0o644) != nil {
			continue
		}
		_ = os.WriteFile(mark, []byte("A bait file placed by "+core.Name+": nothing honest opens it. Removing "+core.Name+" removes it.\r\n"), 0o644)
		made = append(made, file)
	}
	return
}

// MarkSecrets puts the audit mark on every user's password and wallet
// folders and keeps the bait wallets in place. It returns how many folders
// it newly marked.
func MarkSecrets(logf func(string, ...any)) int {
	if err := enablePrivilege("SeSecurityPrivilege"); err != nil {
		logf("file watch: cannot manage audit marks (%v)", err)
		return 0
	}
	st := loadAuditState()
	marked := map[string]bool{}
	for _, m := range st.Marked {
		marked[strings.ToLower(m)] = true
	}
	have := map[string]bool{}
	for _, d := range st.Decoys {
		have[strings.ToLower(d)] = true
	}
	var allDecoys []string
	n := 0
	mark := func(dir, sddl string) {
		if marked[strings.ToLower(dir)] {
			return
		}
		ok, err := markAudit(dir, sddl)
		if err != nil {
			logf("file watch: %s: %v", dir, err)
			return
		}
		if ok {
			marked[strings.ToLower(dir)] = true
			st.Marked = append(st.Marked, dir)
			n++
		}
	}
	for _, p := range userProfiles() {
		made := placeDecoys(p, have)
		allDecoys = append(allDecoys, made...)
		files, trees := auditTargets(p)
		for _, d := range files {
			mark(d, auditFilesOnly)
		}
		for _, d := range trees {
			mark(d, auditTree)
		}
		for _, f := range made {
			mark(filepath.Dir(f), auditTree)
		}
	}
	st.Decoys = allDecoys
	setDecoys(allDecoys)
	saveAuditState(st)
	return n
}

// FollowSecrets marks now and then again every quarter of an hour (a new
// browser profile, a wallet installed since), until stop is closed.
func FollowSecrets(stop <-chan struct{}, logf func(string, ...any)) {
	if n := MarkSecrets(logf); n > 0 {
		logf("file watch: %d folder(s) of saved passwords and wallets are now watched", n)
	}
	t := time.NewTicker(15 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			MarkSecrets(logf)
		}
	}
}

// UnmarkSecrets undoes MarkSecrets: the audit marks and the bait files go.
// It returns how many folders it cleaned.
func UnmarkSecrets() int {
	_ = enablePrivilege("SeSecurityPrivilege")
	st := loadAuditState()
	n := 0
	for _, d := range st.Marked {
		if unmarkAudit(d) == nil {
			n++
		}
	}
	for _, f := range st.Decoys {
		dir := filepath.Dir(f)
		os.Remove(f)
		os.Remove(filepath.Join(dir, decoyMark))
		// remove the folders made for the bait, as long as they are empty
		for i := 0; i < 4; i++ {
			if os.Remove(dir) != nil {
				break
			}
			dir = filepath.Dir(dir)
		}
	}
	os.Remove(auditStateFile())
	return n
}
