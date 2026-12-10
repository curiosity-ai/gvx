package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func init() { registerGolden("kernelsave", goldenKernelSave) }

// goldenKernelSave runs kernelgolden's save test, which checkpoints fixture
// kernels with Kernel.SaveTo (see kernelgolden/kernel_save_test.go).
func goldenKernelSave(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenKernelSave(Errors|Opts|FSCkpt|FSSplit|Extract)?$", "./kernelgolden")
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	// GOMAXPROCS sets the number of TCP processors, which a netstack saves.
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_KERNELSAVE="+abs, "GOMAXPROCS=1")
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}
