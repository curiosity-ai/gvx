package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func init() { registerGolden("nvabiinfo", goldenNvabiinfo) }

// goldenNvabiinfo writes nvabiinfo/abiinfo.txt: a digest of the
// DriverABIInfo tables of every nvproxy driver version and the latest
// version's tables in full. oracle/nvabiinfo runs in its own process, so the
// oracle does not register nvproxy's state types.
func goldenNvabiinfo(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "run", "./nvabiinfo", "golden", abs)
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}
