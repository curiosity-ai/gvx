package main

import (
	"os"
	"os/exec"
	"path/filepath"
)

func init() { registerGolden("fsmetric", goldenFsmetric) }

// goldenFsmetric runs fsmetricgolden's test, whose binary registers only the
// metrics of pkg/metric and pkg/sentry/fsmetric.
func goldenFsmetric(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenFsmetric$", "./fsmetricgolden")
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_FSMETRIC="+abs)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
