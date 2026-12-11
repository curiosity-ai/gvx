package main

// Golden data for pkg/tcpip/adapters/gonet. TestGoldenGonet
// (gonet_golden_test.go) drives gonet over two real netstacks inside a
// testing/synctest bubble, so deadlines and TCP timers run on the bubble's
// fake clock. This step runs that test with GOMAXPROCS=1, so each stack has
// one TCP processor.

import (
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func init() { registerGolden("gonet", goldenGonet) }

func goldenGonet(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenGonet$", ".")
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_GONET="+abs, "GOMAXPROCS=1")
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}
