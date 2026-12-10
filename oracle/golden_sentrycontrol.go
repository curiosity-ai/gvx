package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func init() { registerGolden("sentrycontrol", goldenSentryControl) }

// goldenSentryControl writes control.txt. It copies the kernel fixture of
// kernelgolden/kernel_golden_test.go and controlgolden/control_golden_test.go
// into a temporary package and runs its test there: pkg/sentry/control
// imports pkg/sentry/strace, which registers the real syscall table, so the
// kernelgolden binary must not import it.
func goldenSentryControl(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(".", "controlgolden_tmp_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	// The kernel fixture spans kernel_golden_test.go and the kernel_*_test.go
	// files it calls (stage 2 syscalls, bubble clocks, extra dumps).
	srcs, err := filepath.Glob("kernelgolden/kernel_*_test.go")
	if err != nil {
		return err
	}
	// kernel_save_test.go uses the socket and procfs fixtures too, and
	// kernel_savegofer_test.go the lisafs memfs fixture.
	srcs = append(srcs, "kernelgolden/sock_golden_test.go", "kernelgolden/procfs_golden_test.go", "kernelgolden/lisafs_memfs_copy_test.go", "controlgolden/control_golden_test.go")
	for _, src := range srcs {
		b, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		s := buildLine.ReplaceAllString(string(b), "")
		s = strings.Replace(s, "package kernelgolden\n", "package controlgolden\n", 1)
		if err := os.WriteFile(filepath.Join(tmp, filepath.Base(src)), []byte(s), 0o644); err != nil {
			return err
		}
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenSentryControl$", "./"+filepath.Base(tmp))
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_SENTRYCONTROL="+abs)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}
