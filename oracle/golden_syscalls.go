package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func init() { registerGolden("syscalls", goldenSyscalls) }

// goldenSyscalls runs syscallsgolden's test. Its binary imports
// pkg/sentry/syscalls/linux, whose init registers the real syscall tables;
// kernelgolden registers its own amd64 table, so the two cannot share a
// binary.
func goldenSyscalls(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenSyscalls$", "./syscallsgolden")
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_SYSCALLS="+abs)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}
