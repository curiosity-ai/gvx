package main

// Golden data for pkg/shim/v1/proc (tests/golden/shimproc). The package
// imports internal/xsys/unix, so oracle/shimprocshadow/emit.go runs in a
// nested module shadow next to the proc sources. It drives the real Init and
// exec processes through scripted scenarios against fake-runsc.sh, a shell
// script that records each runsc call and replies from response files the
// scenario writes. tests/Gvx.Tests/ShimProcGoldenTests.cs replays the same
// steps with the same script.

import "path/filepath"

func init() { registerGolden("shimproc", goldenShimProc) }

func goldenShimProc(dir string) error {
	return runInternalShadow("pkg/shim/v1/proc", "proc", "shimprocshadow", "z.gfire.dev/gvx/shimprocshadow", filepath.Join(dir, "scenarios.jsonl"))
}
