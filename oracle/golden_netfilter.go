package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func init() { registerGolden("netfilter", goldenNetfilter) }

// goldenNetfilter runs kernelgolden's netfilter tests, which drive the
// iptables socket options and NETLINK_NETFILTER sockets in a real kernel.
func goldenNetfilter(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenNetfilter$|^TestGoldenNfnetlink$", "./kernelgolden")
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_NETFILTER="+abs)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}
