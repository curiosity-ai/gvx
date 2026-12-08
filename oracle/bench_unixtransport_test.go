package main

// Go side of the unix/transport comparison. The C# twins live in
// bench/Gvx.Benchmarks/UnixTransportBench.cs under the same names. Each op
// runs 1024 times per iteration.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/socket/unix/transport"
)

const unixBenchOps = 1024

func benchUnixPair(b *testing.B, stype linux.SockType, size int) {
	ctx := context.Background()
	a, p := transport.NewPair(ctx, stype, &utIDs{})
	send := [][]byte{make([]byte, size)}
	buf := make([]byte, size)
	for b.Loop() {
		for i := 0; i < unixBenchOps; i++ {
			if _, _, err := a.SendMsg(ctx, send, transport.ControlMessages{}, nil); err != nil {
				b.Fatal(err)
			}
			if _, _, err := p.RecvMsg(ctx, [][]byte{buf}, transport.RecvArgs{}); err != nil {
				b.Fatal(err)
			}
		}
	}
	a.Close(ctx)
	p.Close(ctx)
}

func BenchmarkUnixTransport(b *testing.B) {
	b.Run("SeqpacketSendRecv64", func(b *testing.B) { benchUnixPair(b, linux.SOCK_SEQPACKET, 64) })
	b.Run("StreamSendRecv4096", func(b *testing.B) { benchUnixPair(b, linux.SOCK_STREAM, 4096) })
	b.Run("DgramSendRecv512", func(b *testing.B) { benchUnixPair(b, linux.SOCK_DGRAM, 512) })
}
