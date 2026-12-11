package main

// Golden data for the state files of runsc/container and the sandbox state
// they embed (runsc/sandbox), runsc/boot/sentryapi mount hints, and the
// unexported helpers of runsc/sandbox and its process creation, which
// stops where the sandbox process would start. The work runs in nested-module
// package copies (oracle/containershadow, oracle/sandboxshadow,
// oracle/sandboxprocshadow), since the
// oracle module does not carry those packages' dependencies.

import (
	"fmt"
	"os"
	"path/filepath"
)

func init() {
	registerGolden("runschostcontainer", func(dir string) error {
		// Creating containers chowns and mounts as root; without root the
		// shadow's containers are never made.
		if os.Geteuid() != 0 {
			fmt.Fprintln(os.Stderr, "runschostcontainer: skipped, keeping the committed data: needs root")
			return copyDir(filepath.Join("..", "tests", "golden", "runschostcontainer"), dir)
		}
		if err := runschostShadow(runschostShadowSpec{
			src:     "runsc/container",
			pkg:     "container",
			emitDir: "containershadow",
		}, dir); err != nil {
			return err
		}
		if err := runschostShadow(runschostShadowSpec{
			src:     "runsc/sandbox",
			pkg:     "sandbox",
			emitDir: "sandboxshadow",
		}, filepath.Join(dir, "sandbox.txt")); err != nil {
			return err
		}
		if err := runschostShadow(runschostShadowSpec{
			src:     "runsc/sandbox",
			pkg:     "sandbox",
			emitDir: "sandboxprocshadow",
			// The C# port has no cgo; match config.CgoEnabled.
			env: []string{"CGO_ENABLED=0"},
			rewrite: map[string][][2]string{"sandbox.go": {
				{"if err := specutils.StartInNS(cmd, nss); err != nil {", "if err := sbRecordStart(cmd, nss); err != nil {"},
			}},
		}, filepath.Join(dir, "sandboxproc.txt")); err != nil {
			return err
		}
		if err := runschostShadow(runschostShadowSpec{
			src:     "runsc/container",
			pkg:     "container",
			emitDir: "containerlifeshadow",
			env:     []string{"CGO_ENABLED=0"},
			rewrite: map[string][][2]string{"container.go": {
				{"if err := specutils.StartInNS(cmd, nss); err != nil {", "if err := ctrStartGofer(cmd, nss); err != nil {"},
				{"sand, err := sandbox.New(conf, sandArgs)", "sand, err := ctrSandboxNew(conf, sandArgs)"},
			}},
		}, filepath.Join(dir, "containerlife.txt")); err != nil {
			return err
		}
		return runschostShadow(runschostShadowSpec{
			src:     "runsc/sandbox",
			pkg:     "sandbox",
			emitDir: "sandboxrpcshadow",
			env:     []string{"CGO_ENABLED=0"},
			rewrite: map[string][][2]string{"sandbox.go": {
				{"_, err := gvisorbinaries.CheckpointGofer.ForkExec(gvisorbinaries.Options{", "_, err := rpcForkExec(gvisorbinaries.Options{"},
			}},
		}, filepath.Join(dir, "sandboxrpc.txt"))
	})
}
