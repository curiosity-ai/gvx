package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func init() { registerGolden("strace", goldenStrace) }

// goldenStrace writes the golden data of pkg/sentry/strace:
//
//   - table.txt lists the strace format entry of every syscall for amd64
//     and arm64. Go builds only one architecture's table, so the files run
//     in an OS shadow build (oracle/stracetableshadow).
//   - strace.txt drives real syscalls through the strace hooks. It runs in
//     syscallsgolden's test binary, which imports the real syscall tables
//     (strace_golden_test.go).
func goldenStrace(dir string) error {
	if err := runOSShadow(osShadow{
		src:     "pkg/sentry/strace",
		pkg:     "strace",
		files:   []string{"syscalls.go", "linux64_amd64.go", "linux64_arm64.go"},
		drop:    []string{"_"},
		emitDir: "stracetableshadow",
	}, filepath.Join(dir, "table.txt")); err != nil {
		return err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenStrace$", "./syscallsgolden")
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_STRACE="+abs)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}
