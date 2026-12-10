package main

// Go side of the MemoryFile restore comparison: LoadFrom of 32 MiB of
// committed pages, read from the metadata stream (Stream), from a pages file
// until LoadFrom returns while pages load in the background (AsyncStart, the
// time before a restored kernel can run), and from a pages file until every
// page is loaded (AsyncAll). Making the MemoryFile, waiting for background
// loading to end, and destroying the file are not timed.
// bench/Gvx.Benchmarks/PgallocLoadBench.cs holds the twins.

import (
	"bytes"
	"context"
	"io"
	"os"
	"testing"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/state/stateio"
	"z.gfire.dev/gvx/pkg/sentry/usage"
)

func benchPgallocLoadFile(b *testing.B) *pgalloc.MemoryFile {
	fd, err := memutil.CreateMemFD("pgalloc-load-bench", 0)
	if err != nil {
		b.Fatal(err)
	}
	f, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "pgalloc-load-bench"), pgalloc.MemoryFileOpts{
		DelayedEviction:      pgalloc.DelayedEvictionManual,
		DisableIMAWorkAround: true,
		Accounting:           usage.NewMemoryLocked(),
	})
	if err != nil {
		b.Fatal(err)
	}
	return f
}

// benchPgallocLoadSource saves eight 4 MiB ranges of patterned pages, of
// alternating kinds, both to one stream and to metadata plus a pages file.
func benchPgallocLoadSource(b *testing.B) (stream, meta, pages []byte) {
	f := benchPgallocLoadFile(b)
	defer f.Destroy()
	for i := 0; i < 8; i++ {
		kind := usage.Anonymous
		if i%2 == 1 {
			kind = usage.Tmpfs
		}
		fr, err := f.Allocate(4<<20, pgalloc.AllocOpts{Kind: kind, Mode: pgalloc.AllocateAndCommit})
		if err != nil {
			b.Fatal(err)
		}
		bs, err := f.MapInternal(fr, hostarch.Write)
		if err != nil {
			b.Fatal(err)
		}
		buf := make([]byte, fr.Length())
		for j := range buf {
			buf[j] = byte(j*7 + i)
		}
		if _, err := safemem.CopySeq(bs, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf))); err != nil {
			b.Fatal(err)
		}
	}
	var sbuf, mbuf, pbuf bytes.Buffer
	if err := f.SaveTo(context.Background(), &sbuf, &pgalloc.SaveOpts{}); err != nil {
		b.Fatal(err)
	}
	done := make(chan error, 1)
	apfs, err := pgalloc.StartAsyncPagesFileSave(stateio.NewIOWriter(&pbuf, 1<<20, 16, 4), func(err error) { done <- err })
	if err != nil {
		b.Fatal(err)
	}
	if err := f.SaveTo(context.Background(), &mbuf, &pgalloc.SaveOpts{PagesFile: apfs}); err != nil {
		b.Fatal(err)
	}
	apfs.MemoryFilesDone()
	if err := <-done; err != nil {
		b.Fatal(err)
	}
	return sbuf.Bytes(), mbuf.Bytes(), pbuf.Bytes()
}

func BenchmarkPgallocLoad(b *testing.B) {
	oldTarget := log.Log().Emitter
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	b.Cleanup(func() { log.SetTarget(oldTarget) })
	stream, meta, pages := benchPgallocLoadSource(b)
	b.Run("Stream", func(b *testing.B) {
		for b.Loop() {
			b.StopTimer()
			f := benchPgallocLoadFile(b)
			b.StartTimer()
			if err := f.LoadFrom(context.Background(), bytes.NewReader(stream), &pgalloc.LoadOpts{}); err != nil {
				b.Fatal(err)
			}
			b.StopTimer()
			f.Destroy()
			b.StartTimer()
		}
	})
	run := func(b *testing.B, all bool) {
		for b.Loop() {
			b.StopTimer()
			f := benchPgallocLoadFile(b)
			done := make(chan error, 1)
			apfl, err := pgalloc.StartAsyncPagesFileLoad(stateio.NewIOReader(bytes.NewReader(pages), 1<<20, 16, 4), func(err error) { done <- err }, nil, pgalloc.AsyncPagesFileLoadOpts{})
			if err != nil {
				b.Fatal(err)
			}
			b.StartTimer()
			if err := f.LoadFrom(context.Background(), bytes.NewReader(meta), &pgalloc.LoadOpts{PagesFile: apfl}); err != nil {
				b.Fatal(err)
			}
			if all {
				if err := f.AwaitLoadAll(); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			apfl.MemoryFilesDone()
			if err := <-done; err != nil {
				b.Fatal(err)
			}
			f.Destroy()
			b.StartTimer()
		}
	}
	b.Run("AsyncStart", func(b *testing.B) { run(b, false) })
	b.Run("AsyncAll", func(b *testing.B) { run(b, true) })
}
