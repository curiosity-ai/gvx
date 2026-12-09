package main

// Go side of the pkg/shim/v1/runsc comparison. The C# twins live in
// bench/Gvx.Benchmarks/ShimRunscBench.cs under the same names.

import (
	"context"
	"testing"

	task "github.com/containerd/containerd/api/runtime/task/v3"
	"github.com/containerd/containerd/v2/core/events"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/containerd/v2/pkg/shutdown"
	"z.gfire.dev/gvx/pkg/shim/v1/runsc"
	"z.gfire.dev/gvx/pkg/shim/v1/runsccmd"
)

type shimRunscDiscard struct{}

func (shimRunscDiscard) Publish(context.Context, string, events.Event) error { return nil }
func (shimRunscDiscard) Close() error                                        { return nil }

// BenchmarkShimRunsc measures the task service's request path without a
// runsc call: Connect, which containerd sends on every reconnect.
func BenchmarkShimRunsc(b *testing.B) {
	prev := runsccmd.Monitor
	ctx, sd := shutdown.WithShutdown(context.Background())
	ctx = namespaces.WithNamespace(ctx, "default")
	s, err := runsc.NewTaskService(ctx, shimRunscDiscard{}, sd)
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
