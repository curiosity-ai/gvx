package main

// Golden data for the host-backed link endpoints: pkg/tcpip/link/sharedmem
// with its pipe and queue packages, pkg/tcpip/link/vxlan, and
// pkg/tcpip/link/fdbased. The C# replays are tests/Gvx.Tests/FdLinkTests.cs
// and its siblings.
//
// The pipe and queue scenarios run random operation sequences over Go byte
// slices and record every result plus an FNV-1a hash of the ring memory
// after each operation, and the full memory at the end.

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"path/filepath"

	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/tcpip/link/sharedmem/pipe"
	"z.gfire.dev/gvx/pkg/tcpip/link/sharedmem/queue"
)

func init() { registerGolden("fdlink", goldenFdlink) }

// fdlSteps lists the scenario files; other golden_fdl*.go files add to it.
var fdlSteps = []struct {
	file string
	fn   func(w *bufio.Writer, r *rand.Rand)
}{
	{"pipe.txt", fdlPipe},
	{"queue.txt", fdlQueue},
}

func goldenFdlink(dir string) error {
	// Warnings of malformed descriptors go nowhere.
	oldTarget := log.Log().Emitter
	log.SetTarget(&lnkLogCapture{})
	defer log.SetTarget(oldTarget)
	for _, s := range fdlSteps {
		// Seed from the file name, so adding a scenario file keeps the others.
		r := rand.New(rand.NewPCG(fdlFnv([]byte(s.file)), 77))
		if err := createText(filepath.Join(dir, s.file), func(w *bufio.Writer) { s.fn(w, r) }); err != nil {
			return err
		}
	}
	return nil
}

// fdlFnv is the 64-bit FNV-1a hash of b.
func fdlFnv(b []byte) uint64 {
	h := uint64(14695981039346656037)
	for _, c := range b {
		h ^= uint64(c)
		h *= 1099511628211
	}
	return h
}

// fdlSlice prints a pipe buffer: "nil" for nil, "-" for empty, else hex.
func fdlSlice(b []byte) string {
	if b == nil {
		return "nil"
	}
	return tcpHex(b)
}

// fdlPipe: one ring shared by a pipe.Tx and a pipe.Rx.
//
//	pipe <size>
//	<op> <arg> => <result> <fnv>
//	end <hex>
//
// Ops: push n (result nil or length; the buffer is filled with a counter),
// tflush, tabort, pull (nil or the bytes), rflush, rabort, cap n.
func fdlPipe(w *bufio.Writer, r *rand.Rand) {
	for run := 0; run < 60; run++ {
		size := 16 + r.IntN(400)
		buf := make([]byte, size)
		var tx pipe.Tx
		var rx pipe.Rx
		tx.Init(buf)
		rx.Init(buf)
		fmt.Fprintf(w, "pipe %d\n", size)
		mem := tx.Bytes()
		fill := byte(0)
		for op := 0; op < 120; op++ {
			var line string
			switch k := r.IntN(10); {
			case k < 3:
				n := r.IntN(size/3 + 1)
				if r.IntN(20) == 0 {
					n = r.IntN(size + 8)
				}
				b := tx.Push(uint64(n))
				if b == nil {
					line = fmt.Sprintf("push %d => nil", n)
				} else {
					for i := range b {
						fill++
						b[i] = fill
					}
					line = fmt.Sprintf("push %d => %d", n, len(b))
				}
			case k < 5:
				tx.Flush()
				line = "tflush 0 => ok"
			case k == 5:
				if r.IntN(3) == 0 {
					tx.Abort()
					line = "tabort 0 => ok"
				} else {
					n := r.IntN(64)
					line = fmt.Sprintf("cap %d => %d", n, tx.Capacity(uint64(n)))
				}
			case k < 8:
				line = fmt.Sprintf("pull 0 => %s", fdlSlice(rx.Pull()))
			case k == 8:
				rx.Flush()
				line = "rflush 0 => ok"
			default:
				if r.IntN(3) == 0 {
					rx.Abort()
					line = "rabort 0 => ok"
				} else {
					rx.Flush()
					line = "rflush 0 => ok"
				}
			}
			fmt.Fprintf(w, "%s %016x\n", line, fdlFnv(mem))
		}
		fmt.Fprintf(w, "end %s\n", tcpHex(mem))
	}
}

// fdlQueue drives queue.Tx and queue.Rx against a hand-run peer made of
// pipe.Rx and pipe.Tx, as sharedmem's server side does.
//
//	txq <txsize> <rxsize>    or    rxq <txsize> <rxsize>
//	<op> <args> => <result> <fnv of tx ring> <fnv of rx ring> <shared state>
//	end <tx hex> <rx hex>
func fdlQueue(w *bufio.Writer, r *rand.Rand) {
	for run := 0; run < 40; run++ {
		txSize := 64 + 8*r.IntN(60)
		rxSize := 64 + 8*r.IntN(60)
		txb := make([]byte, txSize)
		rxb := make([]byte, rxSize)
		var shared atomicbitops.Uint32
		var peerRx pipe.Rx
		var peerTx pipe.Tx
		peerRx.Init(txb)
		peerTx.Init(rxb)
		state := func() string {
			return fmt.Sprintf("%016x %016x %d", fdlFnv(txb), fdlFnv(rxb), shared.Load())
		}
		if run%2 == 0 {
			var q queue.Tx
			q.Init(txb, rxb, &shared)
			fmt.Fprintf(w, "txq %d %d\n", txSize, rxSize)
			for op := 0; op < 80; op++ {
				var line string
				switch k := r.IntN(8); {
				case k < 3:
					id := r.Uint64() >> uint(r.IntN(64))
					total := r.Uint32() >> uint(r.IntN(32))
					cnt := r.IntN(5)
					var head *queue.TxBuffer
					spec := ""
					for i := 0; i < cnt; i++ {
						b := &queue.TxBuffer{Offset: r.Uint64() >> 40, Size: r.Uint32() >> 16}
						spec = fmt.Sprintf("%s%d.%d,", spec, b.Offset, b.Size)
						b.Next = head
						head = b
					}
					if spec == "" {
						spec = "-"
					}
					line = fmt.Sprintf("enq %d %d %s => %t", id, total, spec, q.Enqueue(id, total, uint32(cnt), head))
				case k < 5:
					b := peerRx.Pull()
					if b == nil {
						line = "ppull => nil"
					} else if len(b) < 16 {
						line = fmt.Sprintf("ppull => short %s", tcpHex(b))
					} else {
						info := queue.DecodeTxPacketHeader(b)
						s := fmt.Sprintf("%d %d %d %d", info.ID, info.Size, info.Reserved, info.BufferCount)
						for i := 0; i < info.BufferCount; i++ {
							d := queue.DecodeTxBufferHeader(b, i)
							s += fmt.Sprintf(" %d.%d", d.Offset, d.Size)
						}
						line = "ppull => " + s
					}
					peerRx.Flush()
				case k == 5:
					// Complete an id; sometimes with a malformed size.
					n := 8
					if r.IntN(6) == 0 {
						n = r.IntN(16)
					}
					id := r.Uint64() >> uint(r.IntN(64))
					b := peerTx.Push(uint64(n))
					if b == nil {
						line = fmt.Sprintf("pdone %d %d => nil", n, id)
					} else {
						if n == 8 {
							queue.EncodeTxCompletion(b, id)
						} else {
							for i := range b {
								b[i] = byte(id >> (8 * (i % 8)))
							}
						}
						peerTx.Flush()
						line = fmt.Sprintf("pdone %d %d => ok", n, id)
					}
				case k == 6:
					id, ok := q.CompletedPacket()
					line = fmt.Sprintf("completed => %d %t", id, ok)
				default:
					v := uint32(r.IntN(3))
					shared.Store(v)
					line = fmt.Sprintf("notif %d => %t", v, q.NotificationsEnabled())
				}
				fmt.Fprintf(w, "%s %s\n", line, state())
			}
		} else {
			var q queue.Rx
			q.Init(txb, rxb, &shared)
			fmt.Fprintf(w, "rxq %d %d => %d\n", txSize, rxSize, q.PostedBuffersLimit())
			var out []queue.RxBuffer
			for op := 0; op < 80; op++ {
				var line string
				switch k := r.IntN(9); {
				case k < 2:
					cnt := r.IntN(4)
					bufs := make([]queue.RxBuffer, cnt)
					spec := ""
					for i := range bufs {
						bufs[i] = queue.RxBuffer{Offset: r.Uint64() >> 40, Size: r.Uint32() >> 16, ID: r.Uint64() >> 30, UserData: r.Uint64() >> 20}
						spec += fmt.Sprintf("%d.%d.%d.%d,", bufs[i].Offset, bufs[i].Size, bufs[i].ID, bufs[i].UserData)
					}
					if spec == "" {
						spec = "-"
					}
					line = fmt.Sprintf("post %s => %t", spec, q.PostBuffers(bufs))
				case k < 4:
					flush := r.IntN(4) != 0
					b := peerRx.Pull()
					if b == nil {
						line = fmt.Sprintf("ppull %t => nil", flush)
					} else {
						d := queue.DecodeRxBufferHeader(b)
						line = fmt.Sprintf("ppull %t => %d %d %d %d %d", flush, len(b), d.Offset, d.Size, d.ID, d.UserData)
					}
					if flush {
						peerRx.Flush()
					}
				case k < 6:
					// Fill a completion with cnt buffers. Sizes sometimes
					// overflow or fall short of the total.
					cnt := r.IntN(4)
					sz := int(queue.RxCompletionSize(cnt))
					if r.IntN(8) == 0 {
						sz = r.IntN(8)
					}
					total := uint32(r.IntN(5000))
					exact := r.IntN(3) != 0
					spec := ""
					b := peerTx.Push(uint64(sz))
					if b == nil {
						line = fmt.Sprintf("pfill %d %d => nil", sz, total)
						break
					}
					if sz >= 8 {
						res := r.Uint32()
						queue.EncodeRxCompletion(b, total, res)
						spec = fmt.Sprintf("%d:", res)
						sum := uint32(0)
						for i := 0; i < cnt; i++ {
							rb := queue.RxBuffer{Offset: r.Uint64() >> 40, Size: uint32(r.IntN(3000)), ID: r.Uint64() >> 30, UserData: r.Uint64() >> 20}
							if r.IntN(10) == 0 {
								rb.Size = 0xfffffff0
							}
							sum += rb.Size
							queue.EncodeRxCompletionBuffer(b, i, rb)
							spec += fmt.Sprintf("%d.%d.%d.%d,", rb.Offset, rb.Size, rb.ID, rb.UserData)
						}
						if exact {
							// Rewrite the total to the buffer sum.
							total = sum
							queue.EncodeRxCompletion(b, total, res)
						}
					} else {
						for i := range b {
							b[i] = byte(total)
						}
					}
					if spec == "" {
						spec = "-"
					}
					peerTx.Flush()
					line = fmt.Sprintf("pfill %d %d %s => ok", sz, total, spec)
				case k < 8:
					var n uint32
					out, n = q.Dequeue(out[:0])
					s := fmt.Sprintf("%d %d", len(out), n)
					for _, b := range out {
						s += fmt.Sprintf(" %d.%d.%d.%d", b.Offset, b.Size, b.ID, b.UserData)
					}
					line = "deq => " + s
				default:
					if r.IntN(2) == 0 {
						q.EnableNotification()
						line = "enable => ok"
					} else {
						q.DisableNotification()
						line = "disable => ok"
					}
				}
				fmt.Fprintf(w, "%s %s\n", line, state())
			}
		}
		fmt.Fprintf(w, "end %s %s\n", tcpHex(txb), tcpHex(rxb))
	}
}
