package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"syscall"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/usage"
)

func init() { register("pgalloc", pgallocStep) }

// pgallocErr prints an error as its errno number when it has one.
func pgallocErr(err error) string {
	if err == nil {
		return "ok"
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return fmt.Sprintf("errno %d", uintptr(errno))
	}
	return "err " + err.Error()
}

// pgallocBytes returns the bytes of fr through MapInternal.
func pgallocBytes(f *pgalloc.MemoryFile, fr memmap.FileRange) ([]byte, error) {
	bs, err := f.MapInternal(fr, hostarch.ReadWrite)
	if err != nil {
		return nil, err
	}
	if bs.NumBlocks() != 1 {
		return nil, fmt.Errorf("%v spans %d blocks", fr, bs.NumBlocks())
	}
	return bs.Head().ToSlice(), nil
}

// pgallocStep drives the default memory file of the host: memfd on Linux,
// anonymous memory on macOS, VirtualAlloc or pagefile sections on Windows.
// It records what every host must agree on (ranges, zeroing, accounting),
// never addresses or host residency.
func pgallocStep(w *bufio.Writer) error {
	acct := usage.NewMemoryLocked()
	f, err := newHostMemoryFile(pgalloc.MemoryFileOpts{
		DelayedEviction: pgalloc.DelayedEvictionManual,
		Accounting:      acct,
	})
	if err != nil {
		return err
	}
	pg := uint64(hostarch.PageSize)
	var frs []memmap.FileRange
	modes := []pgalloc.AllocationMode{pgalloc.AllocateUncommitted, pgalloc.AllocateCallerIndirectCommit, pgalloc.AllocateAndCommit, pgalloc.AllocateAndWritePopulate}
	for i, mode := range modes {
		fr, err := f.Allocate(16*pg, pgalloc.AllocOpts{Kind: usage.Anonymous, Mode: mode})
		if err != nil {
			return err
		}
		frs = append(frs, fr)
		b, err := pgallocBytes(f, fr)
		if err != nil {
			return err
		}
		zero := true
		for _, c := range b {
			zero = zero && c == 0
		}
		for j := range b {
			b[j] = byte(j*13 + i + 1)
		}
		same := true
		for j := range b {
			same = same && b[j] == byte(j*13+i+1)
		}
		fmt.Fprintf(w, "alloc %d %v zero=%t written=%t\n", mode, fr, zero, same)
	}
	// Decommit four pages in the middle of the third range.
	dfr := memmap.FileRange{Start: frs[2].Start + 4*pg, End: frs[2].Start + 8*pg}
	f.Decommit(dfr)
	b, err := pgallocBytes(f, frs[2])
	if err != nil {
		return err
	}
	zeroMid, keptRest := true, true
	for j := range b {
		in := uint64(j) >= 4*pg && uint64(j) < 8*pg
		if in {
			zeroMid = zeroMid && b[j] == 0
		} else {
			keptRest = keptRest && b[j] == byte(j*13+3)
		}
	}
	fmt.Fprintf(w, "decommit %v zero=%t kept=%t\n", dfr, zeroMid, keptRest)
	// Release the first range and reuse its pages.
	f.DecRef(frs[0])
	if err := f.WaitReleaserIdle(context.Background()); err != nil {
		return err
	}
	st := f.AllocationStats()
	fmt.Fprintf(w, "decref %v stats=%d %d\n", frs[0], st.AllocatedBytes, st.PendingReleaseBytes)
	for _, mode := range []pgalloc.AllocationMode{pgalloc.AllocateAndCommit, pgalloc.AllocateUncommitted} {
		fr, err := f.Allocate(8*pg, pgalloc.AllocOpts{Kind: usage.Anonymous, Mode: mode})
		if err != nil {
			return err
		}
		b, err := pgallocBytes(f, fr)
		if err != nil {
			return err
		}
		zero := true
		for _, c := range b {
			zero = zero && c == 0
		}
		fmt.Fprintf(w, "realloc %d %v zero=%t\n", mode, fr, zero)
	}
	fmt.Fprintf(w, "update %s\n", pgallocErr(f.UpdateUsage(nil)))
	total, err := f.TotalUsage()
	fmt.Fprintf(w, "total %s nonzero=%t\n", pgallocErr(err), total != 0)
	st = f.AllocationStats()
	fmt.Fprintf(w, "stats %d %d size=%d\n", st.AllocatedBytes, st.PendingReleaseBytes, f.TotalSize())
	f.Destroy()
	if err := pgallocSharedPages(w); err != nil {
		return err
	}
	return pgallocChunkSection(w)
}
