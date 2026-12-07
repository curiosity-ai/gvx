package main

// Go side of the pkg/state/wire benchmarks. The C# twins live in
// bench/Gvx.Benchmarks/WireBench.cs under the same names.

import (
	"bytes"
	"testing"

	"z.gfire.dev/gvx/pkg/state/wire"
)

// wireSample is SampleObject in tests/Gvx.Tests/StateWireGoldenTests.cs.
func wireSample() *wire.Struct {
	inner := wireStruct(7, wire.Int(-12345), wire.Float64(3.5))
	return wireStruct(42,
		wire.Uint(1<<40),
		wireStr("hello, wire"),
		&wire.Array{Contents: []wire.Object{wire.Uint(1), wire.Uint(200), wire.Uint(30000), wire.Uint(4)}},
		inner,
		&wire.Ref{Root: 9, Dots: []wire.Dot{wire.Index(2), wireField("f")}, Type: wire.TypeID(3)},
	)
}

var sinkObj wire.Object

func BenchmarkWireSave(b *testing.B) {
	s := wireSample()
	var buf bytes.Buffer
	w := &wire.Writer{Writer: &buf}
	for b.Loop() {
		buf.Reset()
		wire.Save(w, s)
	}
}

func BenchmarkWireLoad(b *testing.B) {
	enc := wireSave(wireSample())
	r := bytes.NewReader(enc)
	wr := &wire.Reader{Reader: r}
	for b.Loop() {
		r.Reset(enc)
		sinkObj = wire.Load(wr)
	}
}
