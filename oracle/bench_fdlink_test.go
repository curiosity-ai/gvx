package main

// Go side of the host-backed link benchmarks: the sharedmem queues and the
// fdbased dispatch and write paths over a socketpair. C# twins:
// bench/Gvx.Benchmarks/FdLinkBench.cs.

import (
	"runtime"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/fdbased"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/link/sharedmem/pipe"
	"z.gfire.dev/gvx/pkg/tcpip/link/sharedmem/queue"
)

// fdlBenchSink counts deliveries.
type fdlBenchSink struct{ n atomic.Int64 }

func (s *fdlBenchSink) DeliverNetworkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {
	s.n.Add(1)
}
func (s *fdlBenchSink) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

// fdlBenchEndpoint returns an ethernet fdbased endpoint over one end of a
// SOCK_SEQPACKET socketpair, and the blocking peer descriptor.
func fdlBenchEndpoint(b *testing.B, mode fdbased.PacketDispatchMode) (stack.LinkEndpoint, int, func()) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
	if err != nil {
		b.Fatal(err)
	}
	ep, err := fdbased.New(&fdbased.Options{FDs: []int{fds[0]}, MTU: 1500, EthernetHeader: true, Address: lnkMACs[0],
		PacketDispatchMode: mode, ProcessorsPerChannel: 1})
	if err != nil {
		b.Fatal(err)
	}
	return ep, fds[1], func() {
		ep.Close()
		unix.Close(fds[0])
		unix.Close(fds[1])
	}
}

// BenchmarkFdlFdbasedWrite writes one 64-byte packet and reads it at the peer.
func BenchmarkFdlFdbasedWrite(b *testing.B) {
	ep, peer, done := fdlBenchEndpoint(b, fdbased.RecvMMsg)
	defer done()
	buf := make([]byte, 2048)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		lnkBenchWrite(ep, ep)
		if _, err := unix.Read(peer, buf); err != nil {
			b.Fatal(err)
		}
	}
}

// fdlBenchDispatch writes b.N frames at the peer and waits until the
// dispatcher has delivered them all.
func fdlBenchDispatch(b *testing.B, mode fdbased.PacketDispatchMode) {
	ep, peer, done := fdlBenchEndpoint(b, mode)
	defer done()
	frame := make([]byte, header.EthernetMinimumSize+64)
	header.Ethernet(frame).Encode(&header.EthernetFields{SrcAddr: lnkMACs[1], DstAddr: lnkMACs[0], Type: header.IPv4ProtocolNumber})
	sink := &fdlBenchSink{}
	ep.Attach(sink)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := unix.Write(peer, frame); err != nil {
			b.Fatal(err)
		}
	}
	for sink.n.Load() < int64(b.N) {
		runtime.Gosched()
	}
	b.StopTimer()
	ep.Attach(nil)
}

// BenchmarkFdlFdbasedDispatchReadv delivers frames read with readv.
func BenchmarkFdlFdbasedDispatchReadv(b *testing.B) { fdlBenchDispatch(b, fdbased.Readv) }

// BenchmarkFdlFdbasedDispatchRecvMMsg delivers frames read with recvmmsg.
func BenchmarkFdlFdbasedDispatchRecvMMsg(b *testing.B) { fdlBenchDispatch(b, fdbased.RecvMMsg) }

// BenchmarkFdlQueueTxRoundTrip enqueues a two-buffer packet, has the peer
// pull it and complete it, and reaps the completion.
func BenchmarkFdlQueueTxRoundTrip(b *testing.B) {
	txb := make([]byte, 4096)
	rxb := make([]byte, 4096)
	var shared atomicbitops.Uint32
	var q queue.Tx
	q.Init(txb, rxb, &shared)
	var peerRx pipe.Rx
	var peerTx pipe.Tx
	peerRx.Init(txb)
	peerTx.Init(rxb)
	b2 := &queue.TxBuffer{Offset: 4096, Size: 2048}
	b1 := &queue.TxBuffer{Offset: 0, Size: 2048, Next: b2}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if !q.Enqueue(uint64(i), 3000, 2, b1) {
			b.Fatal("enqueue")
		}
		p := peerRx.Pull()
		id := queue.DecodeTxPacketHeader(p).ID
		peerRx.Flush()
		c := peerTx.Push(8)
		queue.EncodeTxCompletion(c, id)
		peerTx.Flush()
		if _, ok := q.CompletedPacket(); !ok {
			b.Fatal("completion")
		}
	}
}

// BenchmarkFdlQueueRxRoundTrip posts one buffer, has the peer fill it, and
// dequeues the completion.
func BenchmarkFdlQueueRxRoundTrip(b *testing.B) {
	txb := make([]byte, 4096)
	rxb := make([]byte, 4096)
	var shared atomicbitops.Uint32
	var q queue.Rx
	q.Init(txb, rxb, &shared)
	var peerRx pipe.Rx
	var peerTx pipe.Tx
	peerRx.Init(txb)
	peerTx.Init(rxb)
	post := []queue.RxBuffer{{Offset: 0, Size: 2048, ID: 7}}
	out := make([]queue.RxBuffer, 0, 4)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if !q.PostBuffers(post) {
			b.Fatal("post")
		}
		p := peerRx.Pull()
		rb := queue.DecodeRxBufferHeader(p)
		peerRx.Flush()
		c := peerTx.Push(queue.RxCompletionSize(1))
		queue.EncodeRxCompletion(c, 1500, 0)
		rb.Size = 1500
		queue.EncodeRxCompletionBuffer(c, 0, rb)
		peerTx.Flush()
		var n uint32
		out, n = q.Dequeue(out[:0])
		if n != 1500 {
			b.Fatal("dequeue")
		}
	}
}
