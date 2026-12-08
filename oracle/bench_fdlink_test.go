package main

// Go side of the host-backed link benchmarks: the sharedmem queues and the
// fdbased dispatch and write paths over a socketpair. C# twins:
// bench/Gvx.Benchmarks/FdLinkBench.cs.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/tcpip/link/sharedmem/pipe"
	"z.gfire.dev/gvx/pkg/tcpip/link/sharedmem/queue"
)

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
