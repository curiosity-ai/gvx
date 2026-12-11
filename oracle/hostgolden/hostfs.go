package main

import (
	"bufio"
	"os"
	"path/filepath"
)

func init() { register("hostfs", hostfsStep) }

// hostfsStep runs oracle/hostfsnativeshadow/driver.go over a copy of
// pkg/sentry/fsimpl/hostfs that keeps its build constraints, so the
// workspace uses this host's backend and probed capabilities.
// tests/Gvx.Tests/HostfsNativeTests.cs replays the script on the same host.
func hostfsStep(w *bufio.Writer) error {
	tmp, err := os.MkdirTemp("", "hostgolden_hostfs_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	out := filepath.Join(tmp, "out.txt")
	if err := runModuleShadow("pkg/sentry/fsimpl/hostfs", "hostfs", "hostfsnativeshadow", "driver.go", "z.gfire.dev/gvx/hostgoldenhostfs", out); err != nil {
		return err
	}
	return copyFileTo(w, out)
}
