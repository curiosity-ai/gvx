package main

// Benchmarks of Kernel.SaveTo over the kernel of kernelBenchSetup: one
// created init task. Wire saves with the wire (object) engine, Graph with
// the graph engine. bench/Gvx.Benchmarks/KernelSaveBench.cs is the twin.

import (
	"bytes"
	"io"
	"testing"

	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

type kernelSaveDiscard struct{ *bytes.Buffer }

func (kernelSaveDiscard) Close() error { return nil }

func BenchmarkKernelSave(b *testing.B) {
	// SaveTo logs at Info; keep the output parseable.
	oldTarget := log.Log().Emitter
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	b.Cleanup(func() { log.SetTarget(oldTarget) })
	k, _ := kernelBenchSetup(b)
	k.Pause()
	defer k.Unpause()
	var buf bytes.Buffer
	for _, tc := range []struct {
		name  string
		graph bool
	}{{"Wire", false}, {"Graph", true}} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				buf.Reset()
				graph := tc.graph
				if err := k.SaveTo(k.SupervisorContext(), kernelSaveDiscard{&buf}, nil, nil, false, true, nil, vfs.PrepareSaveOptions{}, &graph); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
