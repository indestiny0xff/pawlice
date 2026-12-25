package rules

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
)

// CustomRule is a rule written by the user, in the rules.json file of the
// data folder. Only an administrator can write there, so a program without
// that power cannot plant or silence rules.
type CustomRule struct {
	ID      string   `json:"id"`      // letters, digits and dashes; "MY-" is put in front
	Title   string   `json:"title"`   // what the cat says, one short sentence
	Explain string   `json:"explain"` // why it matters, in plain words
	Advice  string   `json:"advice"`  // what to do
	Score   int      `json:"score"`   // 0-100: under 30 notebook only, 30/50/70/90 = the four moods
	Mitre   string   `json:"mitre"`   // optional ATT&CK technique, e.g. "T1059"
	Match   string   `json:"match"`   // regular expression the text must match (case-insensitive)
	And     []string `json:"and"`     // every one of these must match too
	Unless  string   `json:"unless"`  // if this matches, the rule stays quiet
	On      []string `json:"on"`      // "command" (default), "clipboard", "download"
	Fix     string   `json:"fix"`     // "stop" (default: offer to stop the program) or "none"
	Minutes int      `json:"quiet"`   // minutes of silence after it fired (default: 45 seconds)
}

var reCustomID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{1,30}$`)

// CustomExample is what "pawlice rules new" writes: a starting point.
const CustomExample = `[
  {
    "id": "torrent-client",
    "title": "A torrent program was started",
    "explain": "A program used to share files with strangers was started on this computer.",
    "advice": "Fine if it was you. If not, find out who installed it.",
    "score": 40,
    "mitre": "T1105",
    "match": "\\b(qbittorrent|transmission|utorrent|deluge)\\b",
    "unless": "--version",
    "on": ["command"],
    "fix": "stop"
  }
]
`

func compile(p string) (*regexp.Regexp, error) {
	if len(p) > 2000 {
		return nil, fmt.Errorf("pattern longer than 2000 characters")
	}
	return regexp.Compile("(?is)" + p)
}

// Build turns a user rule into an engine rule, or says what is wrong with it.
func (c CustomRule) Build() (Rule, error) {
	var r Rule
	if !reCustomID.MatchString(c.ID) {
		return r, fmt.Errorf("id %q: use 2 to 31 letters, digits or dashes", c.ID)
	}
	id := strings.ToUpper(c.ID)
	if !strings.HasPrefix(id, "MY-") {
		id = "MY-" + id
	}
	if strings.TrimSpace(c.Title) == "" || strings.TrimSpace(c.Explain) == "" {
		return r, fmt.Errorf("%s: title and explain are required (the cat needs something to say)", id)
	}
	if c.Score < 0 || c.Score > 100 {
		return r, fmt.Errorf("%s: score must be between 0 and 100", id)
	}
	if strings.TrimSpace(c.Match) == "" {
		return r, fmt.Errorf("%s: match is required", id)
	}
	text, err := compile(c.Match)
	if err != nil {
		return r, fmt.Errorf("%s: match: %v", id, err)
	}
	if text.MatchString("") {
		return r, fmt.Errorf("%s: match also matches empty text, it would fire on everything", id)
	}
	r = Rule{ID: id, Title: c.Title, Explain: c.Explain, Advice: c.Advice, Mitre: c.Mitre, Score: c.Score, Text: text, Custom2: true}
	if r.Advice == "" {
		r.Advice = "This is one of your own rules: you know best what to do."
	}
	for _, a := range c.And {
		x, err := compile(a)
		if err != nil {
			return r, fmt.Errorf("%s: and: %v", id, err)
		}
		r.And = append(r.And, x)
	}
	if c.Unless != "" {
		if r.Unless, err = compile(c.Unless); err != nil {
			return r, fmt.Errorf("%s: unless: %v", id, err)
		}
	}
	if len(c.On) == 0 {
		c.On = []string{"command"}
	}
	for _, o := range c.On {
		switch strings.ToLower(o) {
		case "command":
			r.Kinds = append(r.Kinds, KindProc, KindScript, KindRunMRU)
		case "clipboard":
			r.Kinds = append(r.Kinds, KindClipboard)
		case "download":
			r.Kinds = append(r.Kinds, KindDownload)
		default:
			return r, fmt.Errorf("%s: on: %q is not one of command, clipboard, download", id, o)
		}
	}
	switch strings.ToLower(c.Fix) {
	case "", "stop":
	case "none":
		r.Fix = "none"
	default:
		return r, fmt.Errorf("%s: fix must be \"stop\" or \"none\"", id)
	}
	if c.Minutes > 0 {
		r.Cooldown = time.Duration(c.Minutes) * time.Minute
	}
	return r, nil
}

// ParseCustom reads a rules.json document. It returns the good rules and one
// error per bad rule, so that a single mistake does not switch everything off.
func ParseCustom(data []byte) ([]Rule, []error) {
	var in []CustomRule
	if err := json.Unmarshal(data, &in); err != nil {
		return nil, []error{fmt.Errorf("the file is not valid JSON: %v", err)}
	}
	var out []Rule
	var errs []error
	seen := map[string]bool{}
	for _, c := range in {
		r, err := c.Build()
		switch {
		case err != nil:
			errs = append(errs, err)
		case seen[r.ID]:
			errs = append(errs, fmt.Errorf("%s: this id is used twice", r.ID))
		default:
			seen[r.ID] = true
			out = append(out, r)
		}
	}
	return out, errs
}

// LoadCustom reads the user's rules from a file. A missing file is not an error.
func LoadCustom(path string) ([]Rule, []error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, []error{err}
	}
	return ParseCustom(b)
}

// SetCustom replaces the user's rules in a running engine.
func (e *Engine) SetCustom(rs []Rule) {
	e.mu.Lock()
	base := e.rules[:len(e.rules)-e.ncustom]
	e.rules = append(append([]Rule{}, base...), rs...)
	e.ncustom = len(rs)
	e.mu.Unlock()
}

// FollowCustom loads the user's rules now and again whenever the file
// changes, until stop is closed.
func (e *Engine) FollowCustom(path string, stop <-chan struct{}, logf func(string, ...any)) {
	var last time.Time
	var size int64 = -1
	for {
		st, err := os.Stat(path)
		switch {
		case err != nil && size != -2:
			size = -2
			if e.ncustom > 0 {
				e.SetCustom(nil)
				logf("your own rules were removed")
			}
		case err == nil && (!st.ModTime().Equal(last) || st.Size() != size):
			last, size = st.ModTime(), st.Size()
			rs, errs := LoadCustom(path)
			e.SetCustom(rs)
			logf("loaded %d of your own rules from %s", len(rs), path)
			for _, x := range errs {
				logf("rule skipped: %v", x)
			}
		}
		select {
		case <-stop:
			return
		case <-time.After(5 * time.Second):
		}
	}
}
