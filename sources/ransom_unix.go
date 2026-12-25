//go:build !windows

package sources

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"pawlice/rules"
)

// BaitName is the hidden bait file planted in each documents folder. Nothing
// honest ever changes it, so a change means something is rewriting files.
const BaitName = ".pawlice-bait.docx"

var baitDirs = []string{"", "Documents", "Desktop", "Pictures"}
var docDirs = []string{"Documents", "Desktop", "Pictures", "Videos", "Music", "Movies"}

var reNote = regexp.MustCompile(`(?i)(how[_ -]?to[_ -]?(decrypt|restore|recover|unlock)|decrypt[_ -]?(instructions?|files|my)|restore[_ -]?(my[_ -]?)?files|readme[_ -]?(for[_ -]?)?(decrypt|unlock|restore)|recover[_ -]?(your|my)[_ -]?files|your[_ -]?files[_ -]?are|files[_ -]?encrypted|ransom[_ -]?note|!+readme!+|_readme_\.txt$|read[_ -]?me[_ -]?now|unlock[_ -]?instructions)`)

// Endings that ordinary programs produce: a batch of these is not ransomware.
var commonExt = map[string]bool{}

func init() {
	for _, e := range strings.Fields(`.txt .md .pdf .doc .docx .odt .rtf .xls .xlsx .ods .csv .ppt .pptx .odp .jpg .jpeg .png .gif .webp .heic .tif .tiff .bmp .svg .raw .cr2 .nef .dng .mp3 .flac .wav .ogg .m4a .aac .opus .mp4 .mkv .mov .avi .webm .zip .tar .gz .tgz .bz2 .xz .7z .rar .iso .html .htm .json .xml .yaml .yml .py .js .ts .go .c .h .cpp .rs .java .sh .log .bak .old .orig .tmp .part .crdownload .download .swp .lock .gpg .asc .epub .mobi .psd .ai .xcf .kra .blend .srt .ics .vcf .eml .db .sqlite .o .a .so .pyc .class .torrent`) {
		commonExt[e] = true
	}
}

// BaitPaths lists where the bait files live.
func BaitPaths() []string {
	var out []string
	for _, h := range Homes() {
		for _, d := range baitDirs {
			dir := filepath.Join(h.Dir, d)
			if st, err := os.Stat(dir); err == nil && st.IsDir() {
				out = append(out, filepath.Join(dir, BaitName))
			}
		}
	}
	return out
}

// RemoveBait deletes every bait file (used by uninstall).
func RemoveBait() {
	for _, p := range BaitPaths() {
		_ = os.Remove(p)
	}
}

const baitText = "Quarterly planning notes\n\nThis document is a harmless bait file created by Pawlice.\nIt lets the police cat notice when something starts rewriting your files.\nYou can ignore it. If you delete it, Pawlice simply puts it back.\n\n"

func plantBait(path string) (size int64, mod time.Time, ok bool) {
	body := strings.Repeat(baitText, 24)
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		return 0, time.Time{}, false
	}
	if uid, gid := ownerOf(filepath.Dir(path)); uid >= 0 {
		_ = os.Chown(path, uid, gid)
	}
	st, err := os.Stat(path)
	if err != nil {
		return 0, time.Time{}, false
	}
	return st.Size(), st.ModTime(), true
}

type baitInfo struct {
	size  int64
	mod   time.Time
	quiet time.Time // do not re-alert before this
}

// Toucher tells who last opened a file (pid, program), when known.
type Toucher func(path string) (pid, image string)

// RansomWatch plants bait files and watches the documents folders for the
// tell-tale signs of ransomware: bait rewritten, ransom notes, mass renames.
func RansomWatch(stop <-chan struct{}, who Toucher, emit func(*rules.Event), logf func(string, ...any)) {
	baits := map[string]*baitInfo{}
	var snaps map[string]map[string]bool
	fire := func(what, path string, extra map[string]string) {
		f := map[string]string{"what": what, "path": path}
		for k, v := range extra {
			f[k] = v
		}
		if who != nil {
			if pid, image := who(path); pid != "" {
				f["processid"], f["image"] = pid, image
			}
		}
		emit(&rules.Event{Kind: rules.KindFiles, Channel: "files", Source: "Documents watch", Text: path, Fields: f, Time: time.Now()})
	}
	check := func(n int) {
		// bait files, every 2 seconds
		for _, p := range BaitPaths() {
			b := baits[p]
			st, err := os.Stat(p)
			switch {
			case b == nil:
				if err == nil && st.Size() == int64(len(baitText)*24) {
					baits[p] = &baitInfo{size: st.Size(), mod: st.ModTime()}
				} else if size, mod, ok := plantBait(p); ok {
					baits[p] = &baitInfo{size: size, mod: mod}
				}
			case err != nil || st.Size() != b.size || !st.ModTime().Equal(b.mod):
				if time.Now().After(b.quiet) {
					why := "changed"
					if err != nil {
						why = "destroyed"
					}
					fire("canary", p, map[string]string{"why": why})
				}
				if size, mod, ok := plantBait(p); ok {
					b.size, b.mod = size, mod
				}
				b.quiet = time.Now().Add(90 * time.Second)
			}
		}
		if n%2 != 0 {
			return
		}
		// documents folders, every 4 seconds
		cur := map[string]map[string]bool{}
		for _, h := range Homes() {
			for _, d := range docDirs {
				root := filepath.Join(h.Dir, d)
				if set := listTree(root, 3, 6000); set != nil {
					cur[root] = set
				}
			}
		}
		for root, now := range cur {
			old, had := snaps[root]
			if !had {
				continue
			}
			byExt := map[string]int{}
			for name := range now {
				if old[name] {
					continue
				}
				base := filepath.Base(name)
				if base == BaitName {
					continue
				}
				if reNote.MatchString(base) {
					fire("note", name, nil)
				}
				ext := strings.ToLower(filepath.Ext(base))
				if ext == "" || commonExt[ext] {
					continue
				}
				// "photo.jpg" gone and "photo.jpg.locked" (or "photo.locked") here instead
				orig := strings.TrimSuffix(name, filepath.Ext(name))
				if (old[orig] && !now[orig]) || goneWithStem(old, now, orig) {
					byExt[ext]++
				}
			}
			for ext, n := range byExt {
				if n >= 10 {
					fire("burst", root, map[string]string{"count": strconv.Itoa(n), "ext": ext})
				}
			}
		}
		snaps = cur
	}
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	check(0)
	logf("documents watch on (%d bait files)", len(baits))
	for n := 1; ; n++ {
		select {
		case <-stop:
			return
		case <-t.C:
			check(n)
		}
	}
}

// goneWithStem: a file "stem.<something>" existed before and is gone now.
func goneWithStem(old, now map[string]bool, stem string) bool {
	for _, e := range []string{".jpg", ".png", ".pdf", ".docx", ".doc", ".xlsx", ".txt", ".odt", ".jpeg", ".mp4", ".zip", ".pptx", ".csv"} {
		if old[stem+e] && !now[stem+e] {
			return true
		}
	}
	return false
}

func listTree(root string, depth, max int) map[string]bool {
	if st, err := os.Stat(root); err != nil || !st.IsDir() {
		return nil
	}
	set := map[string]bool{}
	var walk func(dir string, d int)
	walk = func(dir string, d int) {
		ents, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range ents {
			if len(set) >= max {
				return
			}
			n := e.Name()
			p := filepath.Join(dir, n)
			if e.IsDir() {
				if d < depth && !strings.HasPrefix(n, ".") && n != "node_modules" {
					walk(p, d+1)
				}
				continue
			}
			set[p] = true
		}
	}
	walk(root, 1)
	return set
}
