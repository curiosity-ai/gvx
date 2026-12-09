package main

// Golden data for the bubblewrap personality of runsc
// (runsc/cmd/alias/bwrap): a copy of the package (oracle/bwrapshadow)
// parses bwrap command lines, prepares the sandbox options up to the launch
// (including the host directories --dir makes), and applies capability
// operations.

import "path/filepath"

func init() { registerGolden("bwrap", goldenBwrap) }

func goldenBwrap(dir string) error {
	return runschostShadow(runschostShadowSpec{
		src:     "runsc/cmd/alias/bwrap",
		pkg:     "bwrap",
		emitDir: "bwrapshadow",
		env:     []string{"CGO_ENABLED=0"},
	}, filepath.Join(dir, "bwrap.txt"))
}
