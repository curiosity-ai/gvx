package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func init() { registerGolden("wgnetlink", goldenWgNetlink) }

// goldenWgNetlink runs kernelgolden's wireguard netlink test: guest
// wireguard links through NETLINK_ROUTE and the WireGuard generic netlink
// family in a real kernel.
func goldenWgNetlink(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenWgNetlink$", "./kernelgolden")
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_WGNETLINK="+abs)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}
