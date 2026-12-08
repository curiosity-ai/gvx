package main

// Go side of the control shim ttRPC comparison. The C# twin lives in
// bench/Gvx.Benchmarks/GvxshimBench.cs under the same name: one unary Task
// Connect call over a Unix socket, through containerd/ttrpc on both ends,
// as the gvx control shim answers containerd.

import (
	"context"
	"net"
	"path/filepath"
	"testing"

	task "github.com/containerd/containerd/api/runtime/task/v3"
	"github.com/containerd/ttrpc"
)

type gvxshimBenchService struct{}

func (gvxshimBenchService) connect(ctx context.Context, unmarshal func(any) error) (any, error) {
	var req task.ConnectRequest
	if err := unmarshal(&req); err != nil {
		return nil, err
	}
	md, _ := ttrpc.GetMetadata(ctx)
	if len(md["containerd-namespace-ttrpc"]) != 1 {
		return nil, context.Canceled
	}
	return &task.ConnectResponse{ShimPid: 4242, Version: "gvx-control-v1"}, nil
}

// BenchmarkGvxshimTtrpc measures one Connect round trip.
func BenchmarkGvxshimTtrpc(b *testing.B) {
	b.Run("Connect", func(b *testing.B) {
		path := filepath.Join(b.TempDir(), "task")
		l, err := net.Listen("unix", path)
		if err != nil {
			b.Fatal(err)
		}
		server, err := ttrpc.NewServer()
		if err != nil {
			b.Fatal(err)
		}
		server.RegisterService("containerd.task.v3.Task", &ttrpc.ServiceDesc{Methods: map[string]ttrpc.Method{"Connect": gvxshimBenchService{}.connect}})
		go server.Serve(context.Background(), l)
		defer server.Close()
		conn, err := net.Dial("unix", path)
		if err != nil {
			b.Fatal(err)
		}
		client := ttrpc.NewClient(conn)
		defer client.Close()
		ctx := ttrpc.WithMetadata(context.Background(), ttrpc.MD{"containerd-namespace-ttrpc": {"default"}})
		req := &task.ConnectRequest{ID: "bench"}
		for b.Loop() {
			var resp task.ConnectResponse
			if err := client.Call(ctx, "containerd.task.v3.Task", "Connect", req, &resp); err != nil || resp.ShimPid != 4242 {
				b.Fatal(err)
			}
		}
	})
}
