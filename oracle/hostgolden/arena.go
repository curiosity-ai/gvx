//go:build darwin || windows

package main

import (
	"bufio"
	"errors"
	"fmt"
	"runtime"

	"z.gfire.dev/gvx/pkg/memutil"
)

func init() { register("memutil", memutilStep) }

// memutilStep exercises the anonymous arenas of memutil_darwin.go and
// memutil_windows.go, and the Windows MapFile. Addresses never reach the
// output.
func memutilStep(w *bufio.Writer) error {
	errText := func(err error) string {
		if err == nil {
			return "<nil>"
		}
		return fmt.Sprintf("%t %t %q", errors.Is(err, memutil.ErrNotArena), errors.Is(err, memutil.ErrNotMapped), err.Error())
	}
	for _, n := range []int{0, -4096, 4095, 6000} {
		_, err := memutil.AllocateAnonymousArena(n)
		fmt.Fprintf(w, "alloc %d %s\n", n, errText(err))
	}
	arena, err := memutil.AllocateAnonymousArena(3 * 4096)
	if err != nil {
		return err
	}
	for i := range arena {
		arena[i] = byte(i * 7)
	}
	fmt.Fprintf(w, "arena %d\n", len(arena))
	v, err := memutil.RemapAnonymousView(arena, 4096, 8192)
	if err != nil {
		return err
	}
	same := v[0] == arena[4096] && v[8191] == arena[3*4096-1]
	v[1] = 0xab
	arena[4096+2] = 0xcd
	fmt.Fprintf(w, "remap %d %t %t %t\n", len(v), same, arena[4097] == 0xab, v[2] == 0xcd)
	for _, c := range [][2]int{{100, 4096}, {0, 0}, {-4096, 4096}, {4096, 3 * 4096}, {0, 4 * 4096}} {
		_, err := memutil.RemapAnonymousView(arena, c[0], c[1])
		fmt.Fprintf(w, "badremap %d %d %s\n", c[0], c[1], errText(err))
	}
	_, err = memutil.RemapAnonymousView(make([]byte, 4096), 0, 4096)
	fmt.Fprintf(w, "notarena %t\n", errors.Is(err, memutil.ErrNotArena))
	fmt.Fprintf(w, "unmapview %s\n", errText(memutil.UnmapView(v)))
	err = memutil.UnmapView(v)
	fmt.Fprintf(w, "unmapagain %t %t\n", errors.Is(err, memutil.ErrNotArena), errors.Is(err, memutil.ErrNotMapped))
	fmt.Fprintf(w, "unmapempty %s\n", errText(memutil.UnmapView(nil)))
	v2, err := memutil.RemapAnonymousView(arena[4096:], 0, 4096)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "subremap %t\n", v2[5] == arena[4096+5])
	fmt.Fprintf(w, "unmaparena %s\n", errText(memutil.UnmapView(arena)))
	if runtime.GOOS != "windows" {
		return nil
	}
	// The Windows build of internal/xsys/unix (internal, so not importable
	// here) keeps the Linux values.
	const (
		protRead, protWrite    = 0x1, 0x2
		mapShared, mapPrivate  = 0x1, 0x2
		mapFixed, mapAnonymous = 0x10, 0x20
	)
	none := ^uintptr(0)
	rw := uintptr(protRead | protWrite)
	for _, c := range []struct {
		name                      string
		addr, size, flags, offset uintptr
	}{
		{"size0", 0, 0, mapShared | mapAnonymous, 0},
		{"fixed", 0x10000, 4096, mapShared | mapAnonymous | mapFixed, 0},
		{"flags", 0, 4096, mapShared | mapAnonymous | 0x40000, 0},
		{"both", 0, 4096, mapShared | mapPrivate | mapAnonymous, 0},
		{"neither", 0, 4096, mapAnonymous, 0},
		{"anonoffset", 0, 4096, mapShared | mapAnonymous, 4096},
	} {
		_, err := memutil.MapFile(c.addr, c.size, rw, c.flags, none, c.offset)
		fmt.Fprintf(w, "mapfile %s %s\n", c.name, errText(err))
	}
	m, err := memutil.MapSlice(0, 8192, rw, mapShared|mapAnonymous, none, 0)
	if err != nil {
		return err
	}
	m[8191] = 1
	fmt.Fprintf(w, "mapslice %d %d\n", len(m), m[8191])
	fmt.Fprintf(w, "unmapslice %s\n", errText(memutil.UnmapSlice(m)))
	return nil
}
