//go:build darwin || windows

package main

import (
	"bufio"
	"fmt"

	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
)

// newHostMemoryFile returns the anonymous default memory file of macOS and
// Windows.
func newHostMemoryFile(opts pgalloc.MemoryFileOpts) (*pgalloc.MemoryFile, error) {
	return pgalloc.NewDefaultMemoryFile(opts)
}

// pgallocSharedPages drives the shared page helpers of macOS and Windows.
func pgallocSharedPages(w *bufio.Writer) error {
	_, err := pgalloc.AllocateSharedPages(0)
	fmt.Fprintf(w, "shared alloc0 %s\n", pgallocErr(err))
	region, err := pgalloc.AllocateSharedPages(3*4096 + 5)
	if err != nil {
		return err
	}
	for i := range region {
		region[i] = byte(i*7 + 1)
	}
	view, err := pgalloc.RemapSharedPages(region)
	if err != nil {
		return err
	}
	same := len(view) == len(region) && view[5000] == region[5000]
	fmt.Fprintf(w, "shared len=%d view=%t\n", len(region), same)
	fmt.Fprintf(w, "shared decommit %s\n", pgallocErr(pgalloc.DecommitSharedPages(region[4096:8192])))
	zero, kept := true, true
	for i := range region {
		if i >= 4096 && i < 8192 {
			zero = zero && region[i] == 0 && view[i] == 0
		} else {
			kept = kept && region[i] == byte(i*7+1)
		}
	}
	fmt.Fprintf(w, "shared zero=%t kept=%t\n", zero, kept)
	fmt.Fprintf(w, "shared decommit-empty %s\n", pgallocErr(pgalloc.DecommitSharedPages(nil)))
	fmt.Fprintf(w, "shared release %s\n", pgallocErr(pgalloc.ReleaseSharedPages(region)))
	return nil
}
