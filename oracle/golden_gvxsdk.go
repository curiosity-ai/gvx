package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func init() { registerGolden("gvxsdk", goldenGvxSdk) }

// goldenGvxSdk runs gvxsdkgolden's tests, whose binary imports pkg/gvx and
// with it the syscall tables and runtime state that pkg/gvx sets up in init.
func goldenGvxSdk(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGolden", "./gvxsdkgolden")
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	// CGO_ENABLED=0 builds pkg/gvx as gvx ships it without cgo, so the
	// seccomp rules of the embedding process leave out the cgo thread rules.
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_GVXSDK="+abs, "CGO_ENABLED=0")
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}
