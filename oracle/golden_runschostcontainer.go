package main

// Golden data for the state files of runsc/container and the sandbox state
// they embed (runsc/sandbox), runsc/boot/sentryapi mount hints, and the
// unexported helpers of runsc/sandbox. The work runs in nested-module
// package copies (oracle/containershadow, oracle/sandboxshadow), since the
// oracle module does not carry those packages' dependencies.

import "path/filepath"

func init() {
	registerGolden("runschostcontainer", func(dir string) error {
		if err := runschostShadow(runschostShadowSpec{
			src:     "runsc/container",
			pkg:     "container",
			emitDir: "containershadow",
		}, dir); err != nil {
			return err
		}
		return runschostShadow(runschostShadowSpec{
			src:     "runsc/sandbox",
			pkg:     "sandbox",
			emitDir: "sandboxshadow",
		}, filepath.Join(dir, "sandbox.txt"))
	})
}
