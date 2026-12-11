package main

// Golden data for the Windows storage backend of pkg/sentry/fsimpl/ext4lite
// (storage_windows.go). The file runs on Linux inside a copy of the package
// (oracle/ext4litewinshadow) in which every windows.X name becomes e4w_X, a
// scripted fake of the Win32 and ntdll calls: file information, allocation
// and end-of-file changes, sparse control codes, byte-range locks, delete
// dispositions, and the volume query. Host behavior on a real Windows runner
// is checked by oracle/hostgolden (ext4lite step).

import (
	"path/filepath"
)

func init() { registerGolden("ext4litewin", goldenExt4liteWin) }

func goldenExt4liteWin(dir string) error {
	return runOSShadow(osShadow{
		src:   "pkg/sentry/fsimpl/ext4lite",
		pkg:   "ext4lite",
		files: []string{"storage_windows.go"},
		replaceAll: [][2]string{
			{"windows.", "e4w_"},
			{"f.WriteAt(", "e4wWriteAt(f, "},
		},
		emitDir: "ext4litewinshadow",
	}, filepath.Join(dir, "windows.txt"))
}
