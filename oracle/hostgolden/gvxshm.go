package main

import (
	"bufio"
	"os"
	"path/filepath"
	"runtime"
)

func init() { register("gvxshm", gvxshmStep) }

// gvxshmStep runs oracle/gvxshmshadow/driver.go over pkg/gvx/shm with this
// host's backing file (import_darwin.go over temporary files, or
// import_windows.go). Linux writes an empty file: the oracle's gvxshm step
// already runs the Linux backing there.
func gvxshmStep(w *bufio.Writer) error {
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		return nil
	}
	tmp, err := os.MkdirTemp("", "hostgolden_gvxshm_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	out := filepath.Join(tmp, "out.txt")
	if err := runModuleShadow("pkg/gvx/shm", "shm", "gvxshmshadow", "driver.go", "z.gfire.dev/gvx/hostgoldengvxshm", out); err != nil {
		return err
	}
	return copyFileTo(w, out)
}
