//go:build !(darwin || windows)

package main

import (
	"bufio"
	"fmt"
	"os"

	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
)

// newHostMemoryFile returns a memfd memory file, as the Linux loader creates.
func newHostMemoryFile(opts pgalloc.MemoryFileOpts) (*pgalloc.MemoryFile, error) {
	fd, err := memutil.CreateMemFD("hostgolden-pgalloc", 0)
	if err != nil {
		return nil, err
	}
	opts.DisableIMAWorkAround = true
	return pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "hostgolden-pgalloc"), opts)
}

// pgallocSharedPages records that the shared page helpers exist only on
// macOS and Windows.
func pgallocSharedPages(w *bufio.Writer) error {
	fmt.Fprintln(w, "shared none")
	return nil
}
