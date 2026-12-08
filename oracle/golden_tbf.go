package main

// Golden data for pkg/tcpip/link/qdisc/tbf. TestGoldenTbf
// (tbf_golden_test.go) drives the discipline inside testing/synctest
// bubbles, so its clock is the bubble's fake clock and synctest.Wait is a
// barrier after each operation. tests/Gvx.Tests/TbfGoldenTests.cs replays it
// with a manual clock that fires timers in time order.

import (
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func init() { registerGolden("tbf", goldenTbf) }

func goldenTbf(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenTbf$", ".")
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_TBF="+abs)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}
