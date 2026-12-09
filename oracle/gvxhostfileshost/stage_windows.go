//go:build ignore

package main

import (
	"bufio"
	"fmt"
	"path/filepath"
)

// stagingLines runs openEphemeralVolumeFile; Windows has no staging file.
//
//	eph staging none
//	eph volume err=<bool> open=<a,b> size=<n> closed=<a,b>
func stagingLines(w *bufio.Writer, tmp string) {
	fmt.Fprintln(w, "eph staging none")
	dir2 := filepath.Join(tmp, "eph2")
	g, err := openEphemeralVolumeFile(dir2)
	fmt.Fprintf(w, "eph volume err=%t open=%s", err != nil, entries(dir2))
	if err == nil {
		if _, err := g.Write(make([]byte, 8192)); err != nil {
			panic(err)
		}
		info, err := g.Stat()
		if err != nil {
			panic(err)
		}
		fmt.Fprintf(w, " size=%d", info.Size())
		g.Close()
	}
	fmt.Fprintf(w, " closed=%s\n", entries(dir2))
}
