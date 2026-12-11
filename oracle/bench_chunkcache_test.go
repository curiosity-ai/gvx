package main

// Go side of the chunkcache comparison. The C# twin lives in
// bench/Gvx.Benchmarks/ChunkcacheBench.cs under the same names.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/chunkcache"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

// chunkcacheBenchBackend is a heap-backed file whose chunks read as ones.
type chunkcacheBenchBackend struct {
	c    *chunkcache.Cache
	size uint64
}

func (b *chunkcacheBenchBackend) ChunkMemory() chunkcache.ChunkMemory { return nil }
func (b *chunkcacheBenchBackend) FileSizeLocked() uint64              { return b.size }
func (b *chunkcacheBenchBackend) CanTranslateLocked(bool) error       { return nil }
func (b *chunkcacheBenchBackend) PrepareAddMappingLocked() error      { return nil }
func (b *chunkcacheBenchBackend) FlushLocked(uint64, uint64) error    { return nil }
func (b *chunkcacheBenchBackend) DropBackendLocked()                  {}
func (b *chunkcacheBenchBackend) TranslateError(err error) error      { return err }

func (b *chunkcacheBenchBackend) ReadChunkAtLocked(dst []byte, off int64) error {
	for i := range dst {
		dst[i] = 1
	}
	return nil
}

func chunkcacheBenchCache() *chunkcache.Cache {
	c := &chunkcache.Cache{}
	c.Init(&chunkcacheBenchBackend{c: c, size: 4 * chunkcache.ChunkSize})
	c.Chunks = make(map[uint64]*chunkcache.Chunk)
	c.Active.Store(true)
	c.DataMu.Lock()
	for i := uint64(0); i < 4; i++ {
		if _, err := c.ChunkLocked(i); err != nil {
			panic(err)
		}
	}
	c.DataMu.Unlock()
	return c
}

func BenchmarkChunkcache(b *testing.B) {
	b.Run("ChunkLockedHit", func(b *testing.B) {
		c := chunkcacheBenchCache()
		var i uint64
		c.DataMu.Lock()
		for b.Loop() {
			ch, _ := c.ChunkLocked(i & 3)
			sink += uint64(ch.Buf[i&0xfff])
			i++
		}
		c.DataMu.Unlock()
	})
	b.Run("TranslateHit", func(b *testing.B) {
		c := chunkcacheBenchCache()
		ctx := context.Background()
		var i uint64
		for b.Loop() {
			start := (i & 63) * hostarch.PageSize
			mr := memmap.MappableRange{Start: start, End: start + hostarch.PageSize}
			ts, _ := c.Translate(ctx, mr, mr, hostarch.Read)
			sink += ts[0].Offset
			i++
		}
	})
	b.Run("CopyThrough4K", func(b *testing.B) {
		c := chunkcacheBenchCache()
		src := make([]byte, 4096)
		var i int64
		c.DataMu.Lock()
		for b.Loop() {
			c.CopyThroughLocked((i&63)*4096, src)
			i++
		}
		c.DataMu.Unlock()
	})
	b.Run("ReadAtToBlocks4K", func(b *testing.B) {
		src := make([]byte, 1<<16)
		dst := make([]byte, 4096)
		readAt := func(p []byte, off int64) (int, error) { return copy(p, src[off:]), nil }
		var i int64
		for b.Loop() {
			done, _, _ := chunkcache.ReadAtToBlocks(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(dst)), (i&15)*4096, readAt)
			sink += done
			i++
		}
	})
}
