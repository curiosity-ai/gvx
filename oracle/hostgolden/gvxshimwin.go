package main

import (
	"bufio"
	"os"
	"path/filepath"
	"runtime"
)

func init() { register("gvxshimwin", gvxshimwinStep) }

// gvxshimwinStep runs oracle/gvxshimwinhostshadow/emit.go over a copy of
// internal/gvxshim that keeps its build constraints, so platform_windows.go,
// lifecycle_io_windows.go, and go-winio run on the host. Other hosts write
// nothing: their platform layer has its own goldens.
// tests/Gvx.Tests/GvxshimWinHostGoldenTests.cs replays it on the same host.
func gvxshimwinStep(w *bufio.Writer) error {
	if runtime.GOOS != "windows" {
		return nil
	}
	tmp, err := os.MkdirTemp("", "hostgolden_gvxshimwin_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	out := filepath.Join(tmp, "out.txt")
	if err := runModuleShadow("internal/gvxshim", "gvxshim", "gvxshimwinhostshadow", "emit.go", "z.gfire.dev/gvx/hostgoldengvxshim", out); err != nil {
		return err
	}
	return copyFileTo(w, out)
}
