//go:build !windows

package main

import (
	"bufio"
	"fmt"
)

// pgallocChunkSection records that chunk sections exist only on Windows.
func pgallocChunkSection(w *bufio.Writer) error {
	fmt.Fprintln(w, "chunksection none")
	return nil
}
