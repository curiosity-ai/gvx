package main

import (
	"bufio"
	"os"
	"path/filepath"
)

func init() { register("ext4lite", ext4liteStep) }

// ext4liteStep runs oracle/ext4litehostshadow/driver.go over a copy of
// pkg/sentry/fsimpl/ext4lite that keeps its build constraints, so the
// storage layer uses this host's backend (storage_linux.go,
// storage_darwin.go, or storage_windows.go) on a temporary volume file.
// tests/Gvx.Tests/Ext4liteHostStorageTests.cs replays it on the same host.
func ext4liteStep(w *bufio.Writer) error {
	tmp, err := os.MkdirTemp("", "hostgolden_ext4lite_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	out := filepath.Join(tmp, "out.txt")
	if err := runModuleShadow("pkg/sentry/fsimpl/ext4lite", "ext4lite", "ext4litehostshadow", "driver.go", "z.gfire.dev/gvx/hostgoldenext4lite", out); err != nil {
		return err
	}
	return copyFileTo(w, out)
}
