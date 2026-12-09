package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func init() { registerGolden("restartsave", goldenRestartSave) }

// goldenRestartSave runs syscallsgolden's restart block save test, which
// checkpoints kernels whose tasks sleep in restartable syscalls (see
// syscallsgolden/restart_save_golden_test.go). It needs the real syscall
// table, which kernelgolden's binary must not register.
func goldenRestartSave(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenRestartSave$", "./syscallsgolden")
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_RESTARTSAVE="+abs)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}
