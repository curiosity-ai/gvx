package main

// pkg/safecopy copies between page-aligned anonymous mappings, as the Sentry
// copies between application memory and its own buffers. C# twin:
// SafecopyPagesBench in bench/Gvx.Benchmarks.

import (
	"fmt"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/pkg/safecopy"
)

func BenchmarkSafecopyPages(b *testing.B) {
	const max = 64 << 10
	src, err := unix.Mmap(-1, 0, max, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		b.Fatal(err)
	}
	defer unix.Munmap(src)
	dst, err := unix.Mmap(-1, 0, max, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		b.Fatal(err)
	}
	defer unix.Munmap(dst)
	for i := range src {
		src[i] = byte(i)
	}
	sp, dp := unsafe.Pointer(&src[0]), unsafe.Pointer(&dst[0])
	for _, n := range []int{4 << 10, 64 << 10} {
		name := fmt.Sprintf("%dK", n>>10)
		b.Run("CopyIn/"+name, func(b *testing.B) {
			b.SetBytes(int64(n))
			for b.Loop() {
				safecopy.CopyIn(dst[:n], sp)
			}
		})
		b.Run("CopyOut/"+name, func(b *testing.B) {
			b.SetBytes(int64(n))
			for b.Loop() {
				safecopy.CopyOut(dp, src[:n])
			}
		})
		b.Run("Copy/"+name, func(b *testing.B) {
			b.SetBytes(int64(n))
			for b.Loop() {
				safecopy.Copy(dp, sp, uintptr(n))
			}
		})
		b.Run("ZeroOut/"+name, func(b *testing.B) {
			b.SetBytes(int64(n))
			for b.Loop() {
				safecopy.ZeroOut(dp, uintptr(n))
			}
		})
	}
}
