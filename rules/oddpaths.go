package rules

// Windows folders that programs do not normally run from, and that attackers
// like because anyone can write there or because nobody looks.
//
// Two strengths are used:
//   - a wide one for the memory check, which only reads and can afford to
//     look too often (winOddAnywhere);
//   - a narrower one for rules that raise an alert because a program in the
//     chain of ancestors runs from such a place (winOddExe). There the
//     personal folders only count for a program directly inside them or one
//     folder down, so that a developer's own project tree stays quiet.
const (
	// The folders of a user's profile where documents live, not programs.
	// OneDrive copies have the same names (...\OneDrive\Documents\).
	winPersonal = `(desktop|documents|pictures|music|videos|favorites|contacts|links|saved games|3d objects)`

	// Corners of the Windows folder that ordinary users can write to.
	winWritableSys = `\\windows\\(tasks|tracing|debug|registration\\crmlog|system32\\(fxstmp|com\\dmp|tasks|spool\\(printers|servers|drivers\\color)|microsoft\\crypto\\rsa\\machinekeys)|syswow64\\(fxstmp|com\\dmp|tasks))\\`

	// Other out-of-the-way places: the recycle bin, PerfLogs, left-over
	// vendor folders in the root of the disk.
	winCorners = `\\(\$recycle\.bin|perflogs|msocache|intel\\logs)\\`

	// For a single program path (the memory check).
	winOddAnywhere = `\\(downloads|temp|tmp|appdata)\\` +
		`|\\users\\(public|default|all users)\\` +
		`|\\programdata\\([^\\]+\\)?[^\\]+\.exe$` +
		`|\\` + winPersonal + `\\` +
		`|\\users\\[^\\]+\\[^\\]+\.exe$` + // loose in the profile folder
		`|^[a-z]:\\[^\\]+\.exe$` + // loose in the root of a disk
		`|^\\\\` + // run straight from another computer or a web share
		`|` + winWritableSys + `|` + winCorners

	// For a path inside a longer text (a command line, a chain of ancestors).
	winOddExe = `\\(temp|tmp|downloads)\\[^<"]*\.exe` +
		`|\\users\\(public|default|all users)\\[^<"]*\.exe` +
		`|\\programdata\\[^\\<"]+\.exe` +
		`|\\appdata\\roaming\\[^\\<"]+\.exe` +
		`|\\` + winPersonal + `\\([^\\<"]+\\)?[^\\<"]+\.exe` +
		`|\\users\\[^\\<"]+\\[^\\<"]+\.exe` +
		`|(^|["\s<])[a-z]:\\[^\\<"]+\.exe` +
		`|(^|["\s<])\\\\[^\\<"]+\\[^<"]*\.exe` +
		`|` + winWritableSys + `[^<"]*\.exe|` + winCorners + `[^<"]*\.exe`

	// For command-line rules about Windows tools loading something from an
	// odd place. The personal folders are left out on purpose: people do keep
	// and run their own scripts in Documents.
	winOddCmd = winWritableSys + `|\\perflogs\\|\\\$recycle\.bin\\|\\users\\default\\`
)

// Linux and macOS. Matched against lower-cased text.
const (
	// Folders anyone can write to, meant for throw-away or shared files.
	// (/dev/shm, /run/shm and /dev/mqueue only exist in memory; /run/user/N
	// is a user's private scratch space; /Users/Shared is the Mac's shared
	// folder.)
	nixWritableDirs = `/tmp/|/var/tmp/|/dev/shm/|/run/shm/|/dev/mqueue/|/run/lock/|/var/lock/|/var/crash/|/run/user/\d+/|/private/tmp/|/private/var/tmp/|/users/shared/`

	// macOS keeps each user's temporary files here. Not used for "a program
	// was started from a temporary folder": every freshly downloaded Mac app
	// is first run from a copy in this place by the system itself.
	macUserTmp = `/private/var/folders/|/var/folders/`

	// The trash.
	nixTrash = `/(home|users)/[^/]+/(\.trash|\.local/share/trash)/`

	// Folders meant for documents, not programs, and removable or shared disks.
	nixPersonal = `/(home|users)/[^/]+/(downloads|desktop|documents|pictures|music|videos|movies|public|templates)/`
	nixMounted  = `/media/|/run/media/|/volumes/`
)
