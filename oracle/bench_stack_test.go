package main

// Go side of the pkg/tcpip/stack benchmarks. The C# twins live in
// bench/Gvx.Benchmarks/StackBench.cs.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

func BenchmarkStackPacket(b *testing.B) {
	frame := make([]byte, 14+20+20+64)
	b.Run("ConsumeClone", func(b *testing.B) {
		for b.Loop() {
			pk := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
			pk.LinkHeader().Consume(14)
			pk.NetworkHeader().Consume(20)
			pk.TransportHeader().Consume(20)
			c := pk.Clone()
			sink += uint64(c.Data().Size() + pk.HeaderSize())
			c.DecRef()
			pk.DecRef()
		}
	})
	b.Run("PushOutbound", func(b *testing.B) {
		for b.Loop() {
			pk := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: 54, Payload: buffer.MakeWithData(frame[:64])})
			clear(pk.TransportHeader().Push(20))
			clear(pk.NetworkHeader().Push(20))
			clear(pk.LinkHeader().Push(14))
			sink += uint64(pk.Size())
			pk.DecRef()
		}
	})
	b.Run("DataTrimFront", func(b *testing.B) {
		for b.Loop() {
			pk := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
			pk.NetworkHeader().Consume(20)
			pk.Data().TrimFront(30)
			sink += uint64(pk.Data().Size())
			pk.DecRef()
		}
	})
}
