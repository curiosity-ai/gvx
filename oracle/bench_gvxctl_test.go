package main

// Go side of the pkg/gvx/control comparison. The C# twin lives in
// bench/Gvx.Benchmarks/GvxControlBench.cs under the same names: the frame
// codec on an in-memory buffer, 64 frames per op.

import (
	"bytes"
	"testing"

	"z.gfire.dev/gvx/pkg/gvx/control"
)

func BenchmarkGvxControl(b *testing.B) {
	payload := make([]byte, 4096)
	for i := range payload {
		payload[i] = byte(i * 7)
	}
	f := control.Frame{Type: control.FrameData, Channel: control.ChannelStdout, StreamID: 3, Payload: payload}
	b.Run("WriteFrame4K", func(b *testing.B) {
		var buf bytes.Buffer
		buf.Grow(64 * (4096 + 12))
		for b.Loop() {
			buf.Reset()
			for i := 0; i < 64; i++ {
				if err := control.WriteFrame(&buf, f, 0); err != nil {
					b.Fatal(err)
				}
			}
		}
	})
	b.Run("ReadFrame4K", func(b *testing.B) {
		var buf bytes.Buffer
		for i := 0; i < 64; i++ {
			control.WriteFrame(&buf, f, 0)
		}
		data := buf.Bytes()
		r := bytes.NewReader(data)
		var n int
		for b.Loop() {
			r.Reset(data)
			for i := 0; i < 64; i++ {
				g, err := control.ReadFrame(r, 0)
				if err != nil {
					b.Fatal(err)
				}
				n += len(g.Payload)
			}
		}
		sink += uint64(n)
	})
}
