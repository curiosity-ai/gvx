package main

// Golden data for pkg/sentry/fsimpl/gofer, the sentry's lisafs client
// filesystem. The scripts run in goferclient_golden_test.go, in a fresh go
// test process, because the lisafs server they mount serves the memfs
// fixture of lisafs_memfs_test.go.

import (
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func init() { registerGolden("goferclient", goldenGoferClient) }

func goldenGoferClient(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenGoferClient$", ".")
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_GOFERCLIENT="+abs)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}
