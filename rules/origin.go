package rules

import (
	"net"
	"net/url"
	"regexp"
	"strings"
)

// Where a downloaded file came from. Browsers write the address next to the
// file (Windows: the Zone.Identifier stream; Linux and Mac: an extended
// attribute); the cat reads it and hands it over in the "url" and "referrer"
// fields. This file judges that address together with the kind of file.

// DownloadSourceID is the rule that looks at the site a download came from.
const DownloadSourceID = "DL-SOURCE"

// DownloadEvent builds the event for a new file in the Downloads folder.
// link is the address the file was fetched from and page the address of the
// page that offered it; both may be empty when the browser did not say.
func DownloadEvent(name, path, link, page string) *Event {
	f := map[string]string{"path": path, "file": name}
	if h := hostOf(link); h != "" {
		f["url"] = link
	}
	if h := hostOf(page); h != "" {
		f["referrer"] = page
	}
	ev := &Event{Kind: KindDownload, Source: "Downloads folder", Text: name, Fields: f}
	if _, site, viaPage := originHit(ev); site != "" {
		f["origin"] = name + "  downloaded from  " + site
		if viaPage {
			f["origin"] = name + "  offered by the page  " + site
		}
	}
	return ev
}

func hostOf(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "ftp") {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
}

var (
	// files that run something when opened, on any of the three systems
	reRunnable = regexp.MustCompile(`(?i)\.(exe|scr|com|pif|msi|msix|appx|appinstaller|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta|lnk|dll|cpl|jar|iso|img|vhdx?|chm|xll|one|sh|run|appimage|deb|rpm|desktop|elf|bin|dmg|pkg|command|scpt|scptd|terminal|workflow|apk)$`)
	// what malware is usually wrapped in: archives, and documents that carry macros
	reWrapped = regexp.MustCompile(`(?i)\.(zip|rar|7z|gz|tgz|xz|bz2|tar|cab|ace|docm|xlsm|pptm|xlam|dotm)$`)

	// free hosting, tunnels to someone's own computer, free dynamic names,
	// paste sites and anonymous file drops: anybody can publish there in a
	// minute, without giving a name
	reFreeHost = regexp.MustCompile(`(^|\.)(pages\.dev|workers\.dev|r2\.dev|trycloudflare\.com|web\.app|firebaseapp\.com|netlify\.app|vercel\.app|github\.io|gitlab\.io|glitch\.me|repl\.co|replit\.app|replit\.dev|onrender\.com|herokuapp\.com|surge\.sh|weebly\.com|wixsite\.com|blogspot\.com|godaddysites\.com|webflow\.io|000webhostapp\.com|infinityfreeapp\.com|ngrok\.io|ngrok\.app|ngrok\.dev|ngrok-free\.app|ngrok-free\.dev|loca\.lt|serveo\.net|localhost\.run|duckdns\.org|ddns\.net|hopto\.org|zapto\.org|sytes\.net|myftp\.org|no-ip\.(com|org|biz)|portmap\.io|pastebin\.com|paste\.ee|rentry\.co|transfer\.sh|catbox\.moe|gofile\.io|file\.io|0x0\.st|temp\.sh|bashupload\.com|oshi\.at|anonfiles\.com|pixeldrain\.com)$`)
	// endings that cost next to nothing and are full of throwaway sites
	reCheapEnding = regexp.MustCompile(`\.(top|xyz|icu|tk|ml|ga|cf|gq|shop|cfd|sbs|click|lol|cyou|quest|rest|bond|monster|buzz|live|zip|mov)$`)
	// chat apps: files passed around there come from strangers as often as from friends
	reChatHost = regexp.MustCompile(`(^|\.)(cdn\.discordapp\.com|media\.discordapp\.net|discordapp\.net|api\.telegram\.org|cdn\d*\.telegram-cdn\.org|telesco\.pe)$`)
	// well-known names that fake download pages like to wear
	reBrand = regexp.MustCompile(`whatsapp|telegram|discord|zoom|skype|msteams|microsoft|office365|outlook|onedrive|google|chrome|gmail|firefox|adobe|acrobat|netflix|spotify|paypal|amazon|icloud|steam|epicgames|roblox|minecraft|metamask|ledger|trezor|binance|coinbase|tiktok|instagram|facebook|winrar|7zip|anydesk|teamviewer|dropbox|nvidia|capcut|canva|chatgpt|openai|notion|obsproject|vlc|putty|filezilla|docusign|booking`)
)

const (
	siteNone = iota
	siteChat
	siteCheap
	siteFree
	siteNumber
)

func siteClass(host string) int {
	switch {
	case host == "":
		return siteNone
	case net.ParseIP(host) != nil:
		if ip := net.ParseIP(host); ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
			return siteNone // your own network: a NAS, a router, another PC of yours
		}
		return siteNumber
	case reFreeHost.MatchString(host):
		return siteFree
	case reChatHost.MatchString(host):
		return siteChat
	case reCheapEnding.MatchString(host):
		return siteCheap
	}
	return siteNone
}

// score by kind of site (row) and kind of file (column: runs when opened,
// archive or macro document)
var originTable = map[int][2]int{
	siteNumber: {70, 50},
	siteFree:   {65, 50},
	siteCheap:  {58, 42},
	siteChat:   {50, 32},
}

func scoreSite(host, name string) int {
	c := siteClass(host)
	if c == siteNone {
		return 0
	}
	s := 0
	switch {
	case reRunnable.MatchString(name):
		s = originTable[c][0]
	case reWrapped.MatchString(name):
		s = originTable[c][1]
	default:
		return 0 // a picture, a PDF, a song: the address alone is not worth a warning
	}
	if c != siteChat && reBrand.MatchString(host) {
		s += 17 // a famous name on an address that is not the famous company's
	}
	if strings.Contains(host, "xn--") {
		s += 8 // look-alike letters
	}
	return min(s, 88)
}

// originHit judges where a download came from. It returns the score, the
// site that earned it and whether that site was the page (not the file's
// own address).
func originHit(e *Event) (score int, site string, viaPage bool) {
	if e.Kind != KindDownload {
		return 0, "", false
	}
	link, page := hostOf(e.F("url")), hostOf(e.F("referrer"))
	score, site = scoreSite(link, e.Text), link
	// The page only counts when it wears a famous name: an honest project
	// page on free hosting that links to its real download must stay quiet.
	if page != "" && page != link && siteClass(page) != siteChat && reBrand.MatchString(page) {
		if s := scoreSite(page, e.Text); s > score {
			return s, page, true
		}
	}
	if score == 0 {
		site = ""
	}
	return score, site, false
}

func originScore(e *Event) int { s, _, _ := originHit(e); return s }

const originWhen = `The browser notes next to each download where it came from. The rule needs BOTH:
  1. a file that can run something: a program, installer, script, disk image
     (.exe .msi .bat .ps1 .js .lnk .iso .sh .deb .appimage .dmg .pkg ...), or
     an archive or macro document (.zip .rar .7z .docm .xlsm ...)
  2. coming from one of these kinds of site (score: program / archive):
       a bare number instead of a name (203.0.113.7)                70 / 50
       free hosting, tunnels, paste and anonymous file-drop sites   65 / 50
         (pages.dev, workers.dev, trycloudflare.com, netlify.app,
          github.io, ngrok, duckdns.org, transfer.sh, ...)
       cheap throwaway endings (.top .xyz .icu .shop .click ...)    58 / 42
       chat attachments (Discord, Telegram)                         50 / 32
  +17 when the site name wears a famous name (whatsapp, chrome, paypal ...);
      then the page that offered the file counts too, wherever the file is.
  +8  when the name uses look-alike letters.
Stays quiet for pictures, PDFs and other plain documents, for your own home
network, and when the browser noted no address (private window; Firefox on
Linux). The full lists are in rules/origin.go.`

func downloadSourceRule(computer string) Rule {
	return Rule{ID: DownloadSourceID, Score: 65, Mitre: "T1204.002", Kinds: []string{KindDownload},
		Title: "You downloaded a file from a site attackers like",
		Explain: "This file came from a free, throwaway or nameless web address, the kind anybody can set up in a minute without saying who they are. " +
			"Real software makers publish their programs on their own site. Fake installers and password stealers are very often handed out from addresses like this one.",
		Advice:   "If you were not expecting this exact file from this exact site, don't open it. Delete it and get the program from its official site instead. Opened it already? Scan your " + computer + " and change your important passwords from another device.",
		DynScore: originScore, Evidence: "{origin}", When: originWhen}
}
