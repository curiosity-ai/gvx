package main

// Go side of the performance comparison. Each benchmark has a C# twin in
// bench/Gvx.Benchmarks with the same name and input; scripts/bench-compare.sh
// runs both and writes docs/port/benchmarks.md.

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"z.gfire.dev/gvx/pkg/safemem"

	"z.gfire.dev/gvx/pkg/bitmap"
	"z.gfire.dev/gvx/pkg/erofs"
	"z.gfire.dev/gvx/pkg/tcpip/checksum"
)

var sink uint64

func BenchmarkChecksum(b *testing.B) {
	buf := patternBytes(1<<16+64, 9)
	for _, n := range []int{64, 1500, 9000, 65536} {
		for _, off := range []int{0, 1} {
			b.Run(fmt.Sprintf("%d/off%d", n, off), func(b *testing.B) {
				in := buf[off : off+n]
				b.SetBytes(int64(n))
				for b.Loop() {
					sink += uint64(checksum.Checksum(in, 0))
				}
			})
		}
	}
}

func BenchmarkBitmap(b *testing.B) {
	b.Run("AddRemoveFirstZero", func(b *testing.B) {
		// The fd table allocation pattern: take the lowest free slot, release it later.
		bm := bitmap.New(4096)
		for i := uint32(0); i < 4000; i++ {
			bm.Add(i)
		}
		for b.Loop() {
			for i := uint32(100); i < 164; i++ {
				bm.Remove(i)
			}
			for i := 0; i < 64; i++ {
				z, _ := bm.FirstZero(0)
				bm.Add(z)
			}
		}
	})
	b.Run("FlipRange", func(b *testing.B) {
		bm := bitmap.New(1 << 16)
		for b.Loop() {
			bm.FlipRange(3, 1<<16-70)
			bm.FlipRange(100, 300)
		}
	})
	b.Run("ForEach", func(b *testing.B) {
		bm := bitmap.New(1 << 16)
		for i := uint32(0); i < 1<<16; i += 5 {
			bm.Add(i)
		}
		for b.Loop() {
			bm.ForEach(0, 1<<16, func(i uint32) bool { sink += uint64(i); return true })
		}
	})
}

func openBenchImage(b *testing.B) *erofs.Image {
	gz, err := os.ReadFile(filepath.Join("..", "tests", "golden", "erofs", "test.img.gz"))
	if err != nil {
		b.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		b.Fatal(err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		b.Fatal(err)
	}
	p := filepath.Join(b.TempDir(), "bench.img")
	if err := os.WriteFile(p, raw, 0o644); err != nil {
		b.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		b.Fatal(err)
	}
	img, err := erofs.OpenImage(f)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(img.Close)
	return img
}

func mustLookup(b *testing.B, img *erofs.Image, dir erofs.Inode, name string) erofs.Inode {
	nid, err := dir.Lookup(name)
	if err != nil {
		b.Fatal(err)
	}
	ino, err := img.Inode(nid)
	if err != nil {
		b.Fatal(err)
	}
	return ino
}

func BenchmarkErofs(b *testing.B) {
	img := openBenchImage(b)
	root, err := img.Inode(img.RootNid())
	if err != nil {
		b.Fatal(err)
	}
	etc := mustLookup(b, img, root, "etc")
	many := mustLookup(b, img, etc, "many")
	sparse := mustLookup(b, img, root, "sparse")
	b.Run("Lookup/hit", func(b *testing.B) {
		for b.Loop() {
			nid, _ := many.Lookup("file-0777")
			sink += nid
		}
	})
	b.Run("Lookup/miss", func(b *testing.B) {
		for b.Loop() {
			_, err := many.Lookup("file-9999")
			if err == nil {
				b.Fatal("found")
			}
		}
	})
	b.Run("Inode", func(b *testing.B) {
		nid := many.Nid()
		for b.Loop() {
			ino, _ := img.Inode(nid)
			sink += ino.Size()
		}
	})
	b.Run("IterDirents", func(b *testing.B) {
		for b.Loop() {
			many.IterDirents(func(name string, typ uint8, nid uint64) error {
				sink += nid
				return nil
			})
		}
	})
	b.Run("MapBlocks/chunked", func(b *testing.B) {
		for b.Loop() {
			for off := uint64(0); off < sparse.Size(); {
				e, _ := sparse.MapBlocks(off)
				off = e.Off + e.Length
			}
		}
	})
}

func BenchmarkSafemem(b *testing.B) {
	src := make([]byte, 8192)
	blocks := make([]safemem.Block, 16)
	for i := range blocks {
		blocks[i] = safemem.BlockFromSafeSlice(src[i*512 : i*512+256])
	}
	seq := safemem.BlockSeqFromSlice(blocks)
	dst := safemem.BlockSeqOf(safemem.BlockFromSafeSlice(make([]byte, 4096)))
	b.Run("CopySeq", func(b *testing.B) {
		for b.Loop() {
			safemem.CopySeq(dst, seq)
		}
	})
	b.Run("DropFirstWalk", func(b *testing.B) {
		var sink uint64
		for b.Loop() {
			for s := seq; !s.IsEmpty(); s = s.DropFirst64(100) {
				sink += s.NumBytes()
			}
		}
		_ = sink
	})
	b.Run("ZeroSeq", func(b *testing.B) {
		for b.Loop() {
			safemem.ZeroSeq(seq)
		}
	})
}
