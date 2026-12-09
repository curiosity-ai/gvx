package main

// Golden data for the output handling of "runsc statefile --output"
// (runsc/cmd/sentry/forwardcmd/statefile.go: writeOutputFile): a copy of the
// package (oracle/statefileoutshadow) writes through regular files, symbolic
// links, directories, sticky directories, and /dev/null, and lists what each
// case leaves behind.

import "path/filepath"

func init() { registerGolden("statefileout", goldenStatefileOut) }

func goldenStatefileOut(dir string) error {
	return runschostShadow(runschostShadowSpec{
		src:     "runsc/cmd/sentry/forwardcmd",
		pkg:     "forwardcmd",
		emitDir: "statefileoutshadow",
		env:     []string{"CGO_ENABLED=0"},
	}, filepath.Join(dir, "statefileout.txt"))
}
