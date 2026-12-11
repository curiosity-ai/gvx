package main

// Go side of the pkg/safecopy, pkg/sentry/hostfd, and pkg/aio comparison.
// The C# twins live in bench/Gvx.Benchmarks/HostIOBench.cs under the same
// names. File benchmarks use a 64 KiB temporary file in the page cache.

import (
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"z.gfire.dev/gvx/pkg/aio"
	"z.gfire.dev/gvx/pkg/safecopy"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/hostfd"
)

func hostioBenchFile(b *testing.B) int32 {
	p := filepath.Join(b.TempDir(), "data")
	if err := os.WriteFile(p, make([]byte, 64<<10), 0o600); err != nil {
		b.Fatal(err)
	}
	f, err := os.OpenFile(p, os.O_RDWR, 0)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { f.Close() })
	return int32(f.Fd())
}

func BenchmarkSafecopy(b *testing.B) {
	words := make([]uint64, 1024)
	mem := unsafe.Slice((*byte)(unsafe.Pointer(&words[0])), 8192)
	local := make([]byte, 4096)
	p := unsafe.Pointer(&mem[0])
	b.Run("CopyIn4K", func(b *testing.B) {
		for b.Loop() {
			n, _ := safecopy.CopyIn(local, p)
			sink += uint64(n)
		}
	})
	b.Run("CopyOut4K", func(b *testing.B) {
		for b.Loop() {
			n, _ := safecopy.CopyOut(p, local)
			sink += uint64(n)
		}
	})
	b.Run("Copy64", func(b *testing.B) {
		dst := unsafe.Pointer(&mem[4096])
		for b.Loop() {
			n, _ := safecopy.Copy(dst, p, 64)
			sink += uint64(n)
		}
	})
	b.Run("SwapUint32", func(b *testing.B) {
		for b.Loop() {
			old, _ := safecopy.SwapUint32(p, 7)
			sink += uint64(old)
		}
	})
	b.Run("CompareAndSwapUint32", func(b *testing.B) {
		for b.Loop() {
			prev, _ := safecopy.CompareAndSwapUint32(p, 7, 7)
			sink += uint64(prev)
		}
	})
}

func BenchmarkHostfd(b *testing.B) {
	buf := make([]byte, 4096)
	one := safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf))
	four := safemem.BlockSeqFromSlice([]safemem.Block{
		safemem.BlockFromSafeSlice(buf[0:1024]), safemem.BlockFromSafeSlice(buf[1024:2048]),
		safemem.BlockFromSafeSlice(buf[2048:3072]), safemem.BlockFromSafeSlice(buf[3072:4096]),
	})
	b.Run("Preadv2One4K", func(b *testing.B) {
		fd := hostioBenchFile(b)
		for b.Loop() {
			n, _ := hostfd.Preadv2(fd, one, 4096, 0)
			sink += n
		}
	})
	b.Run("Preadv2Four1K", func(b *testing.B) {
		fd := hostioBenchFile(b)
		for b.Loop() {
			n, _ := hostfd.Preadv2(fd, four, 4096, 0)
			sink += n
		}
	})
	b.Run("Pwritev2Four1K", func(b *testing.B) {
		fd := hostioBenchFile(b)
		for b.Loop() {
			n, _ := hostfd.Pwritev2(fd, four, 4096, 0)
			sink += n
		}
	})
	b.Run("ReadWriterAtFull4K", func(b *testing.B) {
		fd := hostioBenchFile(b)
		for b.Loop() {
			rw := hostfd.GetReadWriterAt(fd, 8192, 0)
			n, _ := safemem.ReadFullToBlocks(rw.ReadToBlocks, four)
			hostfd.PutReadWriterAt(rw)
			sink += n
		}
	})
}

func BenchmarkAio(b *testing.B) {
	buf := make([]byte, 4*4096)
	cs := make([]aio.Completion, 0, 4)
	run := func(b *testing.B, q aio.Queue) {
		fd := hostioBenchFile(b)
		defer q.Destroy()
		for b.Loop() {
			for i := 0; i < 4; i++ {
				aio.Read(q, uint64(i), fd, int64(i*4096), buf[i*4096:(i+1)*4096])
			}
			cs, _ = q.Wait(cs[:0], 4)
			sink += uint64(len(cs))
		}
	}
	b.Run("LinuxQueueRead4x4K", func(b *testing.B) {
		q, err := aio.NewLinuxQueue(4)
		if err != nil {
			b.Fatal(err)
		}
		run(b, q)
	})
	b.Run("GoQueueRead4x4K", func(b *testing.B) {
		run(b, aio.NewGoQueue(4))
	})
	b.Run("SerialGoQueueRead4x4K", func(b *testing.B) {
		run(b, aio.NewSerialGoQueue(4))
	})
}
