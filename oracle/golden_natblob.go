package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func init() { registerGolden("natblob", goldenNATBlob) }

// goldenNATBlob runs natgolden's test, which records the NAT table blobs of
// runsc/sandbox in fresh network namespaces. It needs root and the iptables
// tools, as gen.sh does for the hostfs and sandbox steps.
func goldenNATBlob(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenNAT$", "./natgolden")
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_NATBLOB="+abs)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}
