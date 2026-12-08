//go:build windows

package main

import (
	"bufio"
	"fmt"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/usage"
)

// pgallocChunkSection drives a Windows memory file with pagefile-backed
// chunk sections.
func pgallocChunkSection(w *bufio.Writer) error {
	f, err := pgalloc.NewDefaultMemoryFile(pgalloc.MemoryFileOpts{
		DelayedEviction: pgalloc.DelayedEvictionManual,
		Accounting:      usage.NewMemoryLocked(),
		SharedSection:   true,
	})
	if err != nil {
		return err
	}
	defer f.Destroy()
	fr, err := f.Allocate(4*uint64(hostarch.PageSize), pgalloc.AllocOpts{Kind: usage.Anonymous, Mode: pgalloc.AllocateAndCommit})
	if err != nil {
		return err
	}
	b, err := pgallocBytes(f, fr)
	if err != nil {
		return err
	}
	for i := range b {
		b[i] = byte(i + 9)
	}
	sec, start, length, id, ok := f.ChunkSection(fr.Start)
	_, _, _, _, beyond := f.ChunkSection(1 << 40)
	fmt.Fprintf(w, "chunksection %v %t %t %d %d %t %t\n", fr, ok, sec != 0, start, length, id != 0, beyond)
	f.Decommit(fr)
	zero := true
	for _, c := range b {
		zero = zero && c == 0
	}
	fmt.Fprintf(w, "chunksection decommit zero=%t\n", zero)
	return nil
}
