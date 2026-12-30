package rules

import "testing"

func TestRunBoxMatch(t *testing.T) {
	const typed = `cmd /c echo hello world > "%temp%\note.txt" && "%temp%\note.txt"`
	for _, c := range []struct {
		typed, running string
		want           bool
	}{
		// Windows wrote the program in full and replaced the variable
		{typed, `"C:\WINDOWS\system32\cmd.exe" /c echo hello world > "C:\Users\bob\AppData\Local\Temp\note.txt" && "C:\Users\bob\AppData\Local\Temp\note.txt"`, true},
		// ... or left it as typed
		{typed, `"C:\WINDOWS\system32\cmd.exe" /c echo hello world > "%temp%\note.txt" && "%temp%\note.txt"`, true},
		// another command of the same program
		{typed, `"C:\WINDOWS\system32\cmd.exe" /c echo goodbye > "C:\Users\bob\AppData\Local\Temp\note.txt"`, false},
		// the pieces must come in the same order
		{typed, `cmd.exe \note.txt" && " /c echo hello world > "`, false},
		// what it started is another command line
		{typed, `"C:\Windows\System32\notepad.exe" "C:\Users\bob\AppData\Local\Temp\note.txt"`, false},
		{`ping -n 3 127.0.0.1 -w 4242`, `ping  -n 3 127.0.0.1 -w 4242`, true},
		{`ping -n 3 127.0.0.1 -w 4242`, `ping  -n 3 127.0.0.1 -w 94242`, false},
		// too short to be sure
		{`calc`, `C:\Windows\System32\calc.exe`, false},
		{`%comspec% /c x`, `C:\Windows\System32\cmd.exe /c x`, false},
	} {
		if got := RunBoxMatch(c.typed, c.running); got != c.want {
			t.Errorf("RunBoxMatch(%q, %q) = %v, want %v", c.typed, c.running, got, c.want)
		}
	}
}
