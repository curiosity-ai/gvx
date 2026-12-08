package main

// Go side of the gofer protocol comparison. The C# twins live in
// bench/Gvx.Benchmarks/GoferBench.cs under the same names.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/flipcall"
)

// BenchmarkFlipcall measures one SendRecv round trip of a 64-byte datagram
// between a client and a server thread sharing a packet window.
func BenchmarkFlipcall(b *testing.B) {
	b.Run("RoundTrip", func(b *testing.B) {
		pwa, err := flipcall.NewPacketWindowAllocator()
		if err != nil {
			b.Fatal(err)
		}
		defer pwa.Destroy()
		desc, err := pwa.Allocate(flipcall.PacketWindowLengthForDataCap(4096))
		if err != nil {
			b.Fatal(err)
		}
		client, _ := flipcall.NewEndpoint(flipcall.ClientSide, desc)
		server, _ := flipcall.NewEndpoint(flipcall.ServerSide, desc)
		defer client.Destroy()
		defer server.Destroy()
		go func() {
			n, err := server.RecvFirst()
			for err == nil {
				n, err = server.SendRecv(n)
			}
		}()
		if err := client.Connect(); err != nil {
			b.Fatal(err)
		}
		for b.Loop() {
			if _, err := client.SendRecv(64); err != nil {
				b.Fatal(err)
			}
		}
		server.Shutdown()
		client.Shutdown()
	})
}
