package main

// Golden data for runsc/specutils/seccomp. The emitter runs inside a copy of
// the package (oracle/ociseccompshadow), with its build constraints kept, so
// it reaches the unexported converters. The package imports the tree's
// internal packages, so the copy is a temporary module under z.gfire.dev/gvx.

import "path/filepath"

func init() { registerGolden("ociseccomp", goldenOCISeccomp) }

func goldenOCISeccomp(dir string) error {
	return runschostShadow(runschostShadowSpec{
		src:     "runsc/specutils/seccomp",
		pkg:     "seccomp",
		emitDir: "ociseccompshadow",
	}, filepath.Join(dir, "ociseccomp.txt"))
}
