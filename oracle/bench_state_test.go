package main

// Go side of the pkg/state benchmarks: StateSave and StateLoad use the
// legacy wire engine, StateGraphSave and StateGraphLoad the graph engine
// (Go's default). The C# twins
// live in bench/Gvx.Benchmarks/StateBench.cs under the same names. Both
// save and load the "mid" golden graph: 200 nodes with leaves, slices,
// arrays, interior pointers, interfaces, and maps.

import (
	"bytes"
	"context"
	"testing"

	"gvx.oracle/statefixture"
	pkgstate "z.gfire.dev/gvx/pkg/state"
)

func BenchmarkStateSave(b *testing.B) {
	root := &statefixture.Root{}
	statefixture.MidGraph(root, 200, 1)
	prev := pkgstate.GraphEngineEnabled()
	pkgstate.EnableGraphEngine(false)
	defer pkgstate.EnableGraphEngine(prev)
	var buf bytes.Buffer
	for b.Loop() {
		buf.Reset()
		if _, err := pkgstate.Save(context.Background(), &buf, root); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStateLoad(b *testing.B) {
	root := &statefixture.Root{}
	statefixture.MidGraph(root, 200, 1)
	stream := stateSave(root)
	r := bytes.NewReader(stream)
	for b.Loop() {
		r.Reset(stream)
		if _, err := pkgstate.Load(context.Background(), r, &statefixture.Root{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStateGraphSave(b *testing.B) {
	root := &statefixture.Root{}
	statefixture.MidGraph(root, 200, 1)
	var buf bytes.Buffer
	for b.Loop() {
		buf.Reset()
		if _, err := pkgstate.Save(context.Background(), &buf, root); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStateGraphLoad(b *testing.B) {
	root := &statefixture.Root{}
	statefixture.MidGraph(root, 200, 1)
	var buf bytes.Buffer
	if _, err := pkgstate.Save(context.Background(), &buf, root); err != nil {
		b.Fatal(err)
	}
	stream := buf.Bytes()
	r := bytes.NewReader(stream)
	for b.Loop() {
		r.Reset(stream)
		if _, err := pkgstate.Load(context.Background(), r, &statefixture.Root{}); err != nil {
			b.Fatal(err)
		}
	}
}
