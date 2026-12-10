package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
)

func init() { register("wgpeer", wgpeerStep) }

// wgpeerStep builds oracle/wgpeer, the wireguard-go peer that
// tests/Gvx.Tests/WireguardInteropTests.cs runs, into the output directory.
func wgpeerStep(w *bufio.Writer) error {
	dir := os.Getenv("GVX_HOST_GOLDEN")
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	name := "wgpeer"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", filepath.Join(abs, name), "./wgpeer")
	cmd.WaitDelay = time.Minute
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("build wgpeer: %v: %s", err, out)
	}
	fmt.Fprintf(w, "built %s\n", name)
	return nil
}
