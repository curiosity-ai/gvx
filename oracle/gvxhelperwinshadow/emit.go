//go:build ignore

package main

// Emitter of the gvxhost golden step for the pure parts of
// pkg/gvx/helper_proc_windows.go: buildUTF16EnvBlock, the job and token
// constants, and the command line that x/sys/windows.ComposeCommandLine
// composes (copied into the shadow as fwin_ComposeCommandLine).
//
//	envblock <q entries joined by |> <hex of the UTF-16 units>
//	cmdline <q args joined by |> <q command line>
//	const <name> <value>

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	astral := string(rune(0x1f600))
	for _, env := range [][]string{
		nil,
		{},
		{""},
		{"A=1"},
		{"A=1", "", "B=two words", "C=" + string(rune(0xe9)) + astral},
		{"", ""},
	} {
		var hex strings.Builder
		for _, u := range buildUTF16EnvBlock(env) {
			fmt.Fprintf(&hex, "%04x", u)
		}
		fmt.Fprintf(w, "envblock %q %s\n", strings.Join(env, "|"), hex.String())
	}
	for _, args := range [][]string{
		{},
		{`C:\bin\helper.exe`},
		{`C:\Program Files\gvx\helper.exe`, "--flag", "two words", ""},
		{`"quoted".exe`, `a"b`, `back\slash`, `trail\`, `sp ace\`, `x\"y`, "tab\there"},
		{"", "a"},
		{"pro\"g", `c:\x\\"`},
		{"ctl\x01", "plain"},
	} {
		fmt.Fprintf(w, "cmdline %q %q\n", strings.Join(args, "|"), fwin_ComposeCommandLine(args))
	}
	fmt.Fprintf(w, "const helperDisableMaxPrivilege %d\n", helperDisableMaxPrivilege)
	fmt.Fprintf(w, "const helperLowIntegritySID %q\n", helperLowIntegritySID)
	fmt.Fprintf(w, "const helperJobLimitFlags %d\n", helperJobLimitFlags)
	fmt.Fprintf(w, "const helperJobUILimits %d\n", helperJobUILimits)
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
