package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func init() { registerGolden("kernfeat", goldenKernfeat) }

// goldenKernfeat runs syscallsgolden's kernfeat test: vsyscall emulation,
// kcov, mount promises, seccomp without user notification, and procfs fields
// (syscallsgolden/kernfeat_golden_test.go). It needs the real syscall table,
// which kernelgolden's binary must not register.
func goldenKernfeat(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenKernfeat$", "./syscallsgolden")
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_KERNFEAT="+abs)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}
