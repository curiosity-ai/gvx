package main

// Golden data for pkg/shim/v1/runsc (tests/golden/shimrunsc). The package
// imports internal/xsys/unix, so oracle/shimrunscshadow/emit.go runs in a
// nested module shadow next to the runsc sources. It drives the real task
// service through scripted scenarios: requests in prototext, runsc calls
// answered by fake-runsc.sh (the shimproc script), events through a
// recording publisher, and the cgroup v2 OOM watcher with a fake counter.
// tests/Gvx.Tests/ShimRunscGoldenTests.cs replays the same steps.

import (
	"fmt"
	"os"
	"path/filepath"
)

func init() { registerGolden("shimrunsc", goldenShimRunsc) }

func goldenShimRunsc(dir string) error {
	// The shim mounts and unmounts the container rootfs, which needs root.
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "shimrunsc: skipped, keeping the committed data: needs root")
		return copyDir(filepath.Join("..", "tests", "golden", "shimrunsc"), dir)
	}
	return runInternalShadow("pkg/shim/v1/runsc", "runsc", "shimrunscshadow", "z.gfire.dev/gvx/shimrunscshadow", filepath.Join(dir, "scenarios.jsonl"))
}
