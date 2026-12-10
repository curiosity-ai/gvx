package main

// Golden data for the bubblewrap personality of runsc
// (runsc/cmd/alias/bwrap): a copy of the package (oracle/bwrapshadow)
// parses bwrap command lines, prepares the sandbox options up to the launch
// (including the host directories --dir makes), and applies capability
// operations.

import (
	"fmt"
	"os"
	"path/filepath"
)

func init() { registerGolden("bwrap", goldenBwrap) }

func goldenBwrap(dir string) error {
	// prepareSandbox makes directories owned by the caller, and the specs
	// follow its uid; the golden data was recorded as root.
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "bwrap: skipped, keeping the committed data: needs root")
		return copyDir(filepath.Join("..", "tests", "golden", "bwrap"), dir)
	}
	return runschostShadow(runschostShadowSpec{
		src:     "runsc/cmd/alias/bwrap",
		pkg:     "bwrap",
		emitDir: "bwrapshadow",
		env:     []string{"CGO_ENABLED=0"},
	}, filepath.Join(dir, "bwrap.txt"))
}
