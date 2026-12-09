package main

// Golden data for the macOS storage backend of pkg/sentry/fsimpl/ext4lite
// (storage_darwin.go). The file runs on Linux inside a copy of the package
// (oracle/ext4litedarwinshadow) whose host calls go to a scripted fake:
// fstat, fcntl(F_PREALLOCATE), ftruncate, fallocate, the page size, writes,
// and the free space. Darwin constants and errno values replace the unix
// names, so the classification of host errors keeps Darwin numbers. Host
// behavior on a real Mac is checked by oracle/hostgolden (ext4lite step).

import (
	"path/filepath"
)

func init() { registerGolden("ext4litedarwin", goldenExt4liteDarwin) }

func goldenExt4liteDarwin(dir string) error {
	return runOSShadow(osShadow{
		src:   "pkg/sentry/fsimpl/ext4lite",
		pkg:   "ext4lite",
		files: []string{"storage_darwin.go"},
		replaceAll: [][2]string{
			{"unix.Fstat(", "e4dFstat("},
			{"unix.Ftruncate(", "e4dFtruncate("},
			{"unix.Fallocate(", "e4dFallocate("},
			{"unix.Getpagesize()", "e4dPagesize()"},
			{"f.WriteAt(", "e4dWriteAt(f, "},
			{"syscall.Syscall(syscall.SYS_FCNTL, ", "e4dFcntl("},
			{"unix.Fstore_t", "e4dFstore"},
			{"unix.F_PREALLOCATE", "e4dFPreallocate"},
			{"unix.F_ALLOCATECONTIG", "e4dFAllocateContig"},
			{"unix.F_ALLOCATEALL", "e4dFAllocateAll"},
			{"unix.F_PEOFPOSMODE", "e4dFPeofPosmode"},
			{"unix.ENOTSUP", "syscall.Errno(45)"},
			{"unix.EOPNOTSUPP", "syscall.Errno(102)"},
			{"unix.EINVAL", "syscall.Errno(22)"},
			{"unix.ENOSYS", "syscall.Errno(78)"},
			{"unix.ENOSPC", "syscall.Errno(28)"},
			{"unix.EINTR", "syscall.Errno(4)"},
			{"syscall.EINTR", "syscall.Errno(4)"},
		},
		emitDir: "ext4litedarwinshadow",
		module:  "z.gfire.dev/gvx/ext4litedarwinshadow",
	}, filepath.Join(dir, "darwin.txt"))
}
