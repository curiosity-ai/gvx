//go:build ignore

// This file is not part of the oracle build. oracle/hostgolden/ext4lite.go
// copies it next to the sources of pkg/sentry/fsimpl/ext4lite (renamed to
// package main, build constraints kept) and runs it on the host, so the
// storage layer uses the host's own backend: flock and fallocate on Linux,
// flock, F_PREALLOCATE, and F_PUNCHHOLE on macOS, LockFileEx and NTFS
// allocation calls on Windows. The output depends on the host volume, and
// tests/Gvx.Tests/Ext4liteHostStorageTests.cs replays it on the same machine.
// Errors print as classes, because host error texts name the volume path.

package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const hgMiB = 1 << 20

func hgErr(err error) string {
	switch {
	case err == nil:
		return "nil"
	case errors.Is(err, errVolumeInUse):
		return "inuse"
	case errors.Is(err, os.ErrNotExist):
		return "notexist"
	default:
		return "other"
	}
}

func hgOpen(path string) *os.File {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		panic(err)
	}
	return f
}

func hgSize(h hostFile) string {
	n, err := h.Size()
	return fmt.Sprintf("%d %s", n, hgErr(err))
}

func main() {
	out, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(out)
	dir, err := os.MkdirTemp("", "hostgolden_ext4lite_")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "volume.ext4")

	f := hgOpen(path)
	h, err := newHostFile(f)
	fmt.Fprintf(w, "open %s tier=%s\n", hgErr(err), h.Tier())
	f2 := hgOpen(path)
	_, err = newHostFile(f2)
	fmt.Fprintf(w, "second-writer %s\n", hgErr(err))
	_, err = newHostFileMode(f2, true)
	fmt.Fprintf(w, "second-reader %s\n", hgErr(err))
	f2.Close()
	mode, err := probeVolumeLock(path)
	fmt.Fprintf(w, "probe-locked %d %s\n", mode, hgErr(err))
	fmt.Fprintf(w, "remove-locked %s\n", hgErr(removeVolumeFile(path)))

	fmt.Fprintf(w, "ensure-16m %s tier=%s size=%s\n", hgErr(h.EnsureSize(16*hgMiB)), h.Tier(), hgSize(h))
	data := make([]byte, 3*blockSize)
	for i := range data {
		data[i] = 0x5a
	}
	n, err := h.WriteAt(data, 0)
	fmt.Fprintf(w, "write %d %s\n", n, hgErr(err))
	pi := h.(*osHostFile)
	fmt.Fprintf(w, "granularity %d disabled=%t\n", pi.PunchGranularity(), pi.PunchDisabled())
	fmt.Fprintf(w, "punch-block %s disabled=%t\n", hgErr(h.PunchHole(blockSize, blockSize)), pi.PunchDisabled())
	g := pi.PunchGranularity()
	fmt.Fprintf(w, "punch-granule %s disabled=%t\n", hgErr(h.PunchHole(4*g, 2*g)), pi.PunchDisabled())
	back := make([]byte, 6*g)
	n, err = h.ReadAt(back, 0)
	fmt.Fprintf(w, "read %d %s %x %x %x %x %x\n", n, hgErr(err), back[0], back[blockSize], back[2*blockSize], back[3*blockSize], back[4*g])
	n, err = h.ReadAt(back[:3*blockSize], 16*hgMiB-blockSize)
	fmt.Fprintf(w, "read-past-end %d %s %x\n", n, hgErr(err), back[2*blockSize])
	fmt.Fprintf(w, "ensure-range %s tier=%s size=%s\n", hgErr(h.EnsureRange(4*g, 2*g)), h.Tier(), hgSize(h))
	fmt.Fprintf(w, "ensure-range-grow %s tier=%s size=%s\n", hgErr(h.EnsureRange(16*hgMiB, hgMiB)), h.Tier(), hgSize(h))
	avail, err := h.AvailBytes()
	fmt.Fprintf(w, "avail %t %s\n", avail > 0, hgErr(err))
	fmt.Fprintf(w, "ensure-smaller %s size=%s\n", hgErr(h.EnsureSize(hgMiB)), hgSize(h))
	fmt.Fprintf(w, "truncate %s size=%s\n", hgErr(h.Truncate(blockSize)), hgSize(h))
	fmt.Fprintf(w, "ensure-odd %s size=%s\n", hgErr(h.EnsureSize(5*hgMiB+1)), hgSize(h))
	fmt.Fprintf(w, "sync %s\n", hgErr(h.Sync()))
	fmt.Fprintf(w, "close %s %s\n", hgErr(h.Close()), hgErr(h.Close()))

	mode, err = probeVolumeLock(path)
	fmt.Fprintf(w, "probe-free %d %s\n", mode, hgErr(err))
	r1, err1 := newHostFileMode(hgOpen(path), true)
	r2, err2 := newHostFileMode(hgOpen(path), true)
	fmt.Fprintf(w, "readers %s %s\n", hgErr(err1), hgErr(err2))
	f3 := hgOpen(path)
	_, err = newHostFile(f3)
	fmt.Fprintf(w, "writer-vs-readers %s\n", hgErr(err))
	f3.Close()
	mode, err = probeVolumeLock(path)
	fmt.Fprintf(w, "probe-shared %d %s\n", mode, hgErr(err))
	fmt.Fprintf(w, "close-readers %s %s\n", hgErr(r1.Close()), hgErr(r2.Close()))
	fmt.Fprintf(w, "remove %s\n", hgErr(removeVolumeFile(path)))
	_, err = os.Stat(path)
	fmt.Fprintf(w, "exists %t\n", err == nil)
	fmt.Fprintf(w, "remove-missing %s\n", hgErr(removeVolumeFile(path)))
	_, err = probeVolumeLock(path)
	fmt.Fprintf(w, "probe-missing %s\n", hgErr(err))

	fb, err := newHostFileForTier(hgOpen(path), tierFallback)
	fmt.Fprintf(w, "fallback %s tier=%s\n", hgErr(err), fb.Tier())
	fmt.Fprintf(w, "fallback-ensure %s size=%s\n", hgErr(fb.EnsureSize(1)), hgSize(fb))
	fmt.Fprintf(w, "fallback-punch %s disabled=%t\n", hgErr(fb.PunchHole(0, blockSize)), isPunchDisabled(fb))
	fmt.Fprintf(w, "fallback-range %s size=%s\n", hgErr(fb.EnsureRange(4*hgMiB, blockSize)), hgSize(fb))
	fmt.Fprintf(w, "fallback-close %s\n", hgErr(fb.Close()))
	fmt.Fprintf(w, "remove-again %s\n", hgErr(removeVolumeFile(path)))
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := out.Close(); err != nil {
		panic(err)
	}
}
