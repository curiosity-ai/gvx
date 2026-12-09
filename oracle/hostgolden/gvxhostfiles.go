package main

import (
	"bufio"
	"os"
	"path/filepath"
)

func init() { register("gvxhostfiles", gvxhostfilesStep) }

// gvxhostfilesStep runs the host files of pkg/gvx on this host: the terminal
// calls of tty_GOOS.go over a pseudo-terminal (Unix), the legacy volume link
// of volume_dir_link_GOOS.go, fileAllocatedBytes of volumes_GOOS.go, and the
// ephemeral image files of ephemeral_volume_GOOS.go, and the helper processes
// of helper_proc_GOOS.go. The copy keeps the build
// constraints, so each host builds its own files; the emitters
// (oracle/gvxhostfileshost) supply the constants and helpers of the portable
// files. tests/Gvx.Tests/GvxHostFilesHostGoldenTests.cs replays it.
func gvxhostfilesStep(w *bufio.Writer) error {
	tmp, err := os.MkdirTemp("", "hostgolden_gvxhostfiles_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	out := filepath.Join(tmp, "gvxhostfiles.txt")
	pick := map[string]bool{}
	for _, f := range []string{
		"tty_linux.go", "tty_darwin.go", "tty_windows.go",
		"volume_dir_link_other.go", "volume_dir_link_windows.go",
		"volumes_unix.go", "volumes_windows.go", "volumes_other.go",
		"ephemeral_volume_unix.go", "ephemeral_volume_linux.go", "ephemeral_volume_darwin.go", "ephemeral_volume_windows.go",
		"helper_proc_unix.go", "helper_proc_windows.go",
	} {
		pick[f] = true
	}
	var emitters []string
	for _, f := range []string{"emit.go", "pty_linux.go", "pty_darwin.go", "pty_windows.go", "stage_linux.go", "stage_darwin.go", "stage_windows.go"} {
		emitters = append(emitters, filepath.Join("gvxhostfileshost", f))
	}
	if err := runModuleShadowPick("pkg/gvx", "gvx", pick, emitters, "z.gfire.dev/gvx/hostgoldengvxhostfiles", out); err != nil {
		return err
	}
	return copyFileTo(w, out)
}
