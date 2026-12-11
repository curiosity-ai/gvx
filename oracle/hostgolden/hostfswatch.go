package main

import (
	"bufio"
	"os"
	"path/filepath"
)

func init() { register("hostfswatch", hostfsWatchStep) }

// hostfsWatchStep runs oracle/hostfswatchshadow/driver.go, with the vtfs of
// oracle/golden_vfs_fs.go, over a copy of pkg/sentry/fsimpl/hostfs that keeps
// its build constraints, so the host watcher uses this host's backend (poll on
// Linux, kqueue on macOS, ReadDirectoryChangesW on Windows). The script is the
// inotify script of oracle/golden_hostfs.go over a tree that every host can
// build. tests/Gvx.Tests/HostfsWatchHostTests.cs replays it on the same host.
func hostfsWatchStep(w *bufio.Writer) error {
	tmp, err := os.MkdirTemp("", "hostgolden_hostfswatch_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	out := filepath.Join(tmp, "out.txt")
	files := []string{filepath.Join("hostfswatchshadow", "driver.go"), "golden_vfs_fs.go"}
	// The driver counts the passes of each poll backend (hostgoldenPollPass),
	// as the C# PollBackend.PassesForTest does, so hevents can wait for
	// passes instead of trusting a fixed sleep on a loaded host.
	rewrite := map[string]map[string]string{"watcher_poll.go": {
		"\t\tb.hw.rescanEntries(list, stop)\n": "\t\tb.hw.rescanEntries(list, stop)\n\t\thostgoldenPollPass(b)\n",
	}}
	if err := runModuleShadowRewrite("pkg/sentry/fsimpl/hostfs", "hostfs", nil, rewrite, files, "z.gfire.dev/gvx/hostgoldenhostfswatch", out); err != nil {
		return err
	}
	return copyFileTo(w, out)
}
