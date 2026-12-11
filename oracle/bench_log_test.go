package main

import (
	"io"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/log"
)

// BenchmarkLog measures one glog line and one JSON line to a discarding
// writer, plus a disabled Debugf. The C# twin is LogBench.
func BenchmarkLog(b *testing.B) {
	ts := time.Unix(1700000000, 123456789).UTC()
	g := log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}}
	b.Run("GoogleEmit", func(b *testing.B) {
		for b.Loop() {
			g.Emit(0, log.Info, ts, "%s", "Unsupported data layout 0x1 at inode (nid=3)")
		}
	})
	j := log.JSONEmitter{Writer: &log.Writer{Next: io.Discard}}
	b.Run("JSONEmit", func(b *testing.B) {
		for b.Loop() {
			j.Emit(0, log.Info, ts, "%s", "Unsupported data layout 0x1 at inode (nid=3)")
		}
	})
	l := &log.BasicLogger{Level: log.Info, Emitter: g}
	b.Run("DisabledDebugf", func(b *testing.B) {
		for i := 0; b.Loop(); i++ {
			l.Debugf("value %d", i)
		}
	})
}
