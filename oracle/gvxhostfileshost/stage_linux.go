//go:build ignore

package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// stagingLines runs openEphemeralStagingFile over a directory that holds a
// stale staging file of this user, then openEphemeralVolumeFile.
//
//	eph staging err=<bool> entries=<a,b> size=<n> nlink=<n>
//	eph volume err=<bool> open=<a,b> size=<n> closed=<a,b>
func stagingLines(w *bufio.Writer, tmp string) {
	dir := filepath.Join(tmp, "eph")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		panic(err)
	}
	stale := filepath.Join(dir, ephemeralStagingPrefix+strings.Repeat("ab", 16)+ephemeralStagingSuffix)
	if err := os.WriteFile(stale, []byte("old"), 0o600); err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "keep.txt"), []byte("keep"), 0o600); err != nil {
		panic(err)
	}
	f, err := openEphemeralStagingFile(dir)
	fmt.Fprintf(w, "eph staging err=%t entries=%s", err != nil, entries(dir))
	if err == nil {
		if _, err := f.Write(make([]byte, 4096)); err != nil {
			panic(err)
		}
		info, err := f.Stat()
		if err != nil {
			panic(err)
		}
		fmt.Fprintf(w, " size=%d nlink=%d", info.Size(), info.Sys().(*syscall.Stat_t).Nlink)
		f.Close()
	}
	fmt.Fprintln(w)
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
