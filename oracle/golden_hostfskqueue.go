package main

import "path/filepath"

func init() { registerGolden("hostfskqueue", goldenHostfsKqueue) }

// goldenHostfsKqueue writes synced.txt: the bookkeeping of the macOS kqueue
// watcher backend of pkg/sentry/fsimpl/hostfs (watcher_darwin.go). A shadow
// build copies the file with watcher_diff.go and points its unix import at
// the scripted kernel of oracle/kqfakeunix; emitter
// oracle/hostfskqueueshadow/emit.go supplies the watch entries and drives
// add, synced, remove, and close. tests/Gvx.Tests/HostfsKqueueGoldenTests.cs
// replays the scenarios against Gvx's KqBackend with an identical fake.
func goldenHostfsKqueue(dir string) error {
	return runOSShadow(osShadow{
		src:     "pkg/sentry/fsimpl/hostfs",
		pkg:     "hostfs",
		files:   []string{"watcher_darwin.go", "watcher_diff.go"},
		emitDir: "hostfskqueueshadow",
		rewrite: map[string][][2]string{
			"watcher_darwin.go": {
				{`"z.gfire.dev/gvx/internal/xsys/unix"`, `unix "gvx.oracle/kqfakeunix"`},
				{`fd, err := openatRetry(int(e.pin.h), ".",`, `fd, err := unix.OpenatRetry(int(e.pin.h), ".",`},
				{`fd, err := openatRetry(int(e.pin.h), name,`, `fd, err := unix.OpenatRetry(int(e.pin.h), name,`},
			},
		},
	}, filepath.Join(dir, "synced.txt"))
}
