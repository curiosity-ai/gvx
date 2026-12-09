package main

// Golden data for the ID-mapped mounts of the gofer to host RPC
// (runsc/container/gofer_to_host_rpc.go, openIDMappedMount): a copy of
// package container (oracle/idmapshadow) opens ID-mapped mounts of a
// directory with fixed file owners and records the owners seen through
// them. It needs root, for chown and for the helper user namespace.

import (
	"fmt"
	"os"
	"path/filepath"
)

func init() { registerGolden("idmapmount", goldenIDMapMount) }

func goldenIDMapMount(dir string) error {
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "idmapmount: skipped, keeping the committed data: needs root")
		return copyDir(filepath.Join("..", "tests", "golden", "idmapmount"), dir)
	}
	return runschostShadow(runschostShadowSpec{
		src:     "runsc/container",
		pkg:     "container",
		emitDir: "idmapshadow",
		env:     []string{"CGO_ENABLED=0"},
	}, filepath.Join(dir, "idmap.txt"))
}
