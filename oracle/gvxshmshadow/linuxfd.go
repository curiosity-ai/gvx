//go:build ignore

// The Linux backing of driver.go: a memfd, as pkg/gvx/shm's Linux tests
// create one. oracle/golden_gvxshm.go copies this file only into the Linux
// shadow build.

package main

import "z.gfire.dev/gvx/internal/xsys/unix"

func init() {
	gvxshmLinuxFD = func(size int64, seal bool) (int, func()) {
		fd, err := unix.MemfdCreate("gvx-shm-test", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
		if err != nil {
			panic(err)
		}
		if err := unix.Ftruncate(fd, size); err != nil {
			panic(err)
		}
		if seal {
			if _, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, unix.F_SEAL_SHRINK); err != nil {
				panic(err)
			}
		}
		return fd, func() { _ = unix.Close(fd) }
	}
}
