//go:build ignore

// This file is not part of the oracle build. oracle/golden_systrap_shadow.go
// copies it next to a copy of unmap_regions_xplat.go of
// pkg/sentry/platform/systrap without the subprocess methods.

package main

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func fmtRanges(rs []mapsRegion) string {
	var sb strings.Builder
	sb.WriteString("r")
	for _, r := range rs {
		fmt.Fprintf(&sb, ",%x-%x", r.start, r.end)
	}
	return sb.String()
}

func main() {
	dir := os.Args[1]
	f, err := os.Create(filepath.Join(dir, "unmap.txt"))
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	r := rand.New(rand.NewPCG(17, 18))
	const unit = 0x1000
	for i := 0; i < 200; i++ {
		// Sealed pages and the failure mode of the host.
		var sealed []uintptr
		for j := r.IntN(4); j > 0; j-- {
			sealed = append(sealed, uintptr(0x100000+unit*r.IntN(64)))
		}
		mode := r.IntN(10)
		start := uintptr(0x100000 + unit*r.IntN(40))
		end := start + uintptr(unit*(1+r.IntN(40)))
		fmt.Fprintf(w, "seg %x %x %d %x:", start, end, mode, sealed)
		func() {
			defer func() {
				if p := recover(); p != nil {
					fmt.Fprintf(w, " panic %q", p)
				}
			}()
			unmapSegmentWith(mapsRegion{start: start, end: end}, unit, func(s, l uintptr) error {
				fmt.Fprintf(w, " u%x+%x", s, l)
				if mode == 0 {
					return errDeadSubprocess
				}
				if mode == 1 && l < 4*unit {
					return unix.EINVAL
				}
				for _, p := range sealed {
					if p >= s && p < s+l {
						return unix.EPERM
					}
				}
				return nil
			}, func(h mapsRegion) {
				fmt.Fprintf(w, " h%x-%x", h.start, h.end)
			})
		}()
		fmt.Fprintln(w)
	}
	for i := 0; i < 200; i++ {
		var ranges, inputs []mapsRegion
		for j := r.IntN(6); j > 0; j-- {
			s := uintptr(unit * r.IntN(64))
			in := mapsRegion{start: s, end: s + uintptr(unit*(1+r.IntN(5)))}
			inputs = append(inputs, in)
			ranges = addRange(ranges, in)
		}
		fmt.Fprintf(w, "add %s => %s", fmtRanges(inputs), fmtRanges(ranges))
		s := uintptr(unit * r.IntN(64))
		reg := mapsRegion{start: s, end: s + uintptr(unit*(1+r.IntN(30)))}
		fmt.Fprintf(w, " sub %x-%x %s\n", reg.start, reg.end, fmtRanges(subtractRanges(reg, ranges)))
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
