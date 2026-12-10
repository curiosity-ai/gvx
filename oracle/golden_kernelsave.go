package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func init() { registerGolden("kernelsave", goldenKernelSave) }

// goldenKernelSave runs kernelgolden's save test, which checkpoints fixture
// kernels with Kernel.SaveTo (see kernelgolden/kernel_save_test.go).
func goldenKernelSave(dir string) error {
	// The goferdirect and hostfs scenarios record host files that root
	// made and chowned; another user gets other owners and errors.
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "kernelsave: skipped, keeping the committed data: needs root")
		return copyDir(filepath.Join("..", "tests", "golden", "kernelsave"), dir)
	}
	ok, why, err := fpuHostMatches("kernelsave")
	if err != nil {
		return err
	}
	if !ok {
		fmt.Fprintf(os.Stderr, "kernelsave: skipped, keeping the committed data: %s\n", why)
		return copyDir(filepath.Join("..", "tests", "golden", "kernelsave"), dir)
	}
	if err := writeFPUHost(dir); err != nil {
		return err
	}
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
