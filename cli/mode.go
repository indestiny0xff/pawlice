package cli

import (
	"fmt"

	"pawlice/core"
	"pawlice/rules"
)

// Mode shows or changes how much the cat tells.
func Mode(args []string) int {
	cfg := core.LoadConfig()
	show := func() {
		fmt.Println("Three levels decide when " + core.CatName + " pops up. The rules, the notebook and the pausing of")
		fmt.Println("very dangerous programs are the same at every level.")
		fmt.Println()
		for _, m := range rules.Modes {
			mark := "  "
			if m == rules.NormMode(cfg.Mode) {
				mark = "> "
			}
			fmt.Printf("%s%-13s %s\n", mark, m, rules.ModeWords(m))
		}
		fmt.Println("\nChange it:  pawlice mode beginner | intermediate | expert")
	}
	if len(args) == 0 {
		show()
		return 0
	}
	want := ""
	for _, m := range rules.Modes {
		if args[0] == m {
			want = m
		}
	}
	if want == "" {
		fmt.Printf("I don't know the level %q.\n\n", args[0])
		show()
		return 1
	}
	if !core.IsInstalled() {
		fmt.Println(core.Name + " is not installed here, so there is nothing to change yet.")
		return 1
	}
	cfg.Mode = want
	if err := core.SaveConfig(cfg); err != nil {
		fmt.Printf("I could not save it: %v\n%s\n", err, needAdmin)
		return 1
	}
	fmt.Printf("Done. Level: %s. %s now shows %s.\nEverything else is still written in the notebook.\n", want, core.CatName, rules.ModeWords(want))
	return 0
}
