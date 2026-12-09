package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func init() { registerGolden("cgroupenforce", goldenCgroupEnforce) }

// goldenCgroupEnforce writes cgroupenforce.txt: scripts that set cpu.max and
// memory.max through real syscalls in a synctest bubble and record the
// throttling, the OOM kills, and the cgroup files. It runs in
// syscallsgolden's test binary, which imports the real syscall tables
// (cgroup_enforce_golden_test.go).
func goldenCgroupEnforce(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenCgroupEnforce$", "./syscallsgolden")
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_CGROUPENFORCE="+abs)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}
