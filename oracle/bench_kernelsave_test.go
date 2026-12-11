package main

// Benchmarks of Kernel.SaveTo over the kernel of kernelBenchSetup: one
// created init task. Wire saves with the wire (object) engine, Graph with
// the graph engine. BenchmarkKernelLoad restores those checkpoints with
// LoadFrom into a fresh kernel and MemoryFile; making and destroying them
// is not timed. bench/Gvx.Benchmarks/KernelSaveBench.cs holds the twins.

import (
	"bytes"
	"io"
	"testing"

	"os"

	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	sentrytime "z.gfire.dev/gvx/pkg/sentry/time"
	"z.gfire.dev/gvx/pkg/sentry/usage"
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

func BenchmarkKernelLoad(b *testing.B) {
	oldTarget := log.Log().Emitter
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	b.Cleanup(func() { log.SetTarget(oldTarget) })
	k, _ := kernelBenchSetup(b)
	k.Pause()
	defer k.Unpause()
	for _, tc := range []struct {
		name  string
		graph bool
	}{{"Wire", false}, {"Graph", true}} {
		var buf bytes.Buffer
		graph := tc.graph
		if err := k.SaveTo(k.SupervisorContext(), kernelSaveDiscard{&buf}, nil, nil, false, true, nil, vfs.PrepareSaveOptions{}, &graph); err != nil {
			b.Fatal(err)
		}
		state := buf.Bytes()
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				fd, err := memutil.CreateMemFD("kernel-bench-load", 0)
				if err != nil {
					b.Fatal(err)
				}
				mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "kernel-bench-load"), pgalloc.MemoryFileOpts{Accounting: usage.NewMemoryLocked()})
				if err != nil {
					b.Fatal(err)
				}
				k2 := &kernel.Kernel{Platform: k.Platform}
				k2.SetMemoryFile(mf)
				b.StartTimer()
				if err := k2.LoadFrom(k2.SupervisorContext(), bytes.NewReader(state), nil, nil, nil, sentrytime.NewCalibratedClocks(false), &vfs.CompleteRestoreOptions{}, nil); err != nil {
					b.Fatal(err)
				}
				b.StopTimer()
				k2.Timekeeper().Destroy()
				mf.Destroy()
				b.StartTimer()
			}
		})
	}
}
