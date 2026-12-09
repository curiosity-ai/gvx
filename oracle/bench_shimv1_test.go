package main

// Go side of the pkg/shim/v1 comparison. The C# twins live in
// bench/Gvx.Benchmarks/ShimV1Bench.cs under the same names.

import (
	"context"
	"testing"

	task "github.com/containerd/containerd/api/runtime/task/v3"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/containerd/v2/pkg/shutdown"
	v1 "z.gfire.dev/gvx/pkg/shim/v1"
	"z.gfire.dev/gvx/pkg/shim/v1/runsccmd"
)

// BenchmarkShimV1 measures a task call through the shim redirector, the
// service containerd talks to: Connect, forwarded to the runsc service.
func BenchmarkShimV1(b *testing.B) {
	prev := runsccmd.Monitor
	ctx, sd := shutdown.WithShutdown(context.Background())
	ctx = namespaces.WithNamespace(ctx, "default")
	s, err := v1.NewShimRedirector(ctx, shimRunscDiscard{}, sd)
	// NewTaskService routes runsc commands through the reaper, which this
	// process does not drive; restore the monitor for later benchmarks.
	runsccmd.Monitor = prev
	if err != nil {
		b.Fatal(err)
	}
	defer sd.Shutdown()
	b.Run("Connect", func(b *testing.B) {
		req := &task.ConnectRequest{ID: "c1"}
		for b.Loop() {
			if _, err := s.Connect(ctx, req); err != nil {
				b.Fatal(err)
			}
		}
	})
}
