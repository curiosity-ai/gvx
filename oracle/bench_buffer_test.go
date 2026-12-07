package main

// Go side of the pkg/buffer comparison. C# twins live in
// bench/Gvx.Benchmarks/BufferBench.cs with Description equal to each name.

import (
	"bytes"
	"io"
	"testing"

	"z.gfire.dev/gvx/pkg/buffer"
)

// mtuBuffer returns 64 KiB split into 1460-byte views, as TCP segments
// queued in a receive buffer.
func mtuBuffer(payload []byte) buffer.Buffer {
	var b buffer.Buffer
	for off := 0; off < len(payload); off += 1460 {
		part := buffer.MakeWithData(payload[off:min(off+1460, len(payload))])
		b.Merge(&part)
	}
	return b
}

type bufferSizeSum struct{ n int }

func BenchmarkBuffer(b *testing.B) {
	payload := patternBytes(1<<16, 21)
	b.Run("AppendTruncate", func(b *testing.B) {
		// Build a packet from a link header, a network header, and a payload, then drop it.
		for b.Loop() {
			var buf buffer.Buffer
			buf.Append(buffer.NewViewWithData(payload[:54]))
			buf.Append(buffer.NewViewWithData(payload[54:1454]))
			buf.Prepend(buffer.NewViewWithData(payload[:14]))
			buf.TrimFront(14)
			buf.Truncate(100)
			buf.Truncate(0)
		}
	})
	b.Run("Clone", func(b *testing.B) {
		buf := mtuBuffer(payload)
		defer buf.Release()
		for b.Loop() {
			c := buf.Clone()
			c.Release()
		}
	})
	b.Run("PullUp/contiguous", func(b *testing.B) {
		buf := mtuBuffer(payload)
		defer buf.Release()
		for b.Loop() {
			v, _ := buf.PullUp(14, 20)
			sink += uint64(v.Size())
		}
	})
	b.Run("PullUp/merge", func(b *testing.B) {
		for b.Loop() {
			h := buffer.MakeWithData(payload[:8])
			rest := buffer.MakeWithData(payload[8:1500])
			h.Merge(&rest)
			v, _ := h.PullUp(0, 40)
			sink += uint64(v.Size())
			h.Release()
		}
	})
	b.Run("IterateViews", func(b *testing.B) {
		buf := mtuBuffer(payload)
		defer buf.Release()
		for b.Loop() {
			l := buf.AsViewList()
			for v := l.Front(); v != nil; v = v.Next() {
				sink += uint64(v.Size())
			}
		}
	})
	b.Run("Apply", func(b *testing.B) {
		buf := mtuBuffer(payload)
		defer buf.Release()
		var s bufferSizeSum
		fn := func(v *buffer.View) { s.n += v.Size() }
		for b.Loop() {
			buf.Apply(fn)
		}
		sink += uint64(s.n)
	})
	b.Run("Checksum", func(b *testing.B) {
		buf := mtuBuffer(payload)
		defer buf.Release()
		for b.Loop() {
			sink += uint64(buf.Checksum(7))
		}
	})
	b.Run("WriteRead64K", func(b *testing.B) {
		// Queue 64 KiB in MTU-size writes, then drain it in MTU-size reads.
		p := make([]byte, 1500)
		for b.Loop() {
			var buf buffer.Buffer
			for off := 0; off < len(payload); off += 1500 {
				buf.Append(buffer.NewViewWithData(payload[off:min(off+1500, len(payload))]))
			}
			r := buf.AsBufferReader()
			for r.Len() > 0 {
				r.Read(p)
			}
		}
	})
	b.Run("WriteFromReader64K", func(b *testing.B) {
		var rd bytes.Reader
		for b.Loop() {
			var buf buffer.Buffer
			rd.Reset(payload)
			buf.WriteFromReader(&rd, int64(len(payload)))
			buf.ReadToWriter(io.Discard, buf.Size())
			buf.Release()
		}
	})
	b.Run("DeepClone", func(b *testing.B) {
		buf := mtuBuffer(payload)
		defer buf.Release()
		for b.Loop() {
			c := buf.DeepClone()
			c.Release()
		}
	})
}
