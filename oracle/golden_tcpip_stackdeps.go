package main

// Golden data for the dependencies of pkg/tcpip/stack: pkg/refs and
// pkg/tcpip/transport/tcpconntrack. internal/weakmap depends on the garbage
// collector and is covered by unit tests only.

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strings"

	"z.gfire.dev/gvx/pkg/refs"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcpconntrack"
)

func init() { registerGolden("stackdeps", goldenStackDeps) }

func goldenStackDeps(dir string) error {
	return createText(filepath.Join(dir, "stackdeps.txt"), func(w *bufio.Writer) {
		r := rand.New(rand.NewPCG(300, 13))
		goldenRefs(w)
		goldenTcpConntrack(w, r)
	})
}

func goldenRefs(w *bufio.Writer) {
	for _, v := range []string{"disabled", "log-names", "panic", "bogus", ""} {
		var m refs.LeakMode
		if err := m.Set(v); err != nil {
			fmt.Fprintf(w, "leakset %s => err %s\n", q(v), q(err.Error()))
			continue
		}
		fmt.Fprintf(w, "leakset %s => %d %s\n", q(v), m, m.String())
	}
	for m := refs.LeakMode(0); m < 4; m++ {
		func() {
			defer func() {
				if p := recover(); p != nil {
					fmt.Fprintf(w, "leakstr %d => panic %v\n", m, p)
				}
			}()
			fmt.Fprintf(w, "leakstr %d => %s\n", m, m.String())
		}()
	}
}

// ctSegment builds a TCP header with optional window scale option.
func ctSegment(r *rand.Rand, seq, ack uint32, flags header.TCPFlags, syn bool) []byte {
	var opts []byte
	if syn && r.IntN(3) != 0 {
		opts = []byte{1, 3, 3, byte(r.IntN(17))}
	}
	b := make([]byte, header.TCPMinimumSize+len(opts))
	header.TCP(b).Encode(&header.TCPFields{
		SrcPort: 1000, DstPort: 80, SeqNum: seq, AckNum: ack, DataOffset: uint8(len(b)),
		Flags: flags, WindowSize: uint16(r.IntN(70000)),
	})
	copy(b[header.TCPMinimumSize:], opts)
	return b
}

// goldenTcpConntrack drives a TCB with segment sequences that loosely follow
// a real handshake, data transfer, and close, with random corruption.
func goldenTcpConntrack(w *bufio.Writer, r *rand.Rand) {
	flagSets := []header.TCPFlags{
		header.TCPFlagAck, header.TCPFlagAck, header.TCPFlagAck | header.TCPFlagPsh, header.TCPFlagAck | header.TCPFlagFin,
		header.TCPFlagRst, header.TCPFlagRst | header.TCPFlagAck, header.TCPFlagSyn, header.TCPFlagSyn | header.TCPFlagAck, 0,
	}
	for i := 0; i < 400; i++ {
		var tcb tcpconntrack.TCB
		var segs, outs []string
		iss := r.Uint32()
		if r.IntN(4) == 0 {
			iss = 0xffffffff - uint32(r.IntN(100))
		}
		irs := r.Uint32()
		syn := ctSegment(r, iss, 0, header.TCPFlagSyn, true)
		dl := r.IntN(3)
		res := tcb.Init(header.TCP(syn), dl)
		segs = append(segs, fmt.Sprintf("i:%s:%d", tcpHex(syn), dl))
		outs = append(outs, fmt.Sprintf("%d/%d/%t/%d/%d/%t", res, tcb.State(), tcb.IsAlive(), tcb.OriginalSendSequenceNumber(), tcb.ReplySendSequenceNumber(), tcb.IsEmpty()))
		oNext, rNext := iss+1, irs
		for k := 0; k < 3+r.IntN(12); k++ {
			reply := r.IntN(2) == 0
			var flags header.TCPFlags
			var seq, ack uint32
			isSyn := false
			if k == 0 && r.IntN(5) != 0 {
				reply, flags, seq, ack, isSyn = true, header.TCPFlagSyn|header.TCPFlagAck, irs, oNext, true
				rNext = irs + 1
			} else {
				flags = flagSets[r.IntN(len(flagSets))]
				isSyn = flags&header.TCPFlagSyn != 0
				if reply {
					seq, ack = rNext, oNext
				} else {
					seq, ack = oNext, rNext
				}
				switch r.IntN(6) {
				case 0:
					seq += uint32(r.IntN(200000)) - 100000
				case 1:
					ack += uint32(r.IntN(20)) - 10
				}
			}
			dlen := 0
			if r.IntN(2) == 0 {
				dlen = r.IntN(3000)
			}
			b := ctSegment(r, seq, ack, flags, isSyn)
			var res tcpconntrack.Result
			if reply {
				res = tcb.UpdateStateReply(header.TCP(b), dlen)
				rNext = seq + uint32(dlen)
			} else {
				res = tcb.UpdateStateOriginal(header.TCP(b), dlen)
				oNext = seq + uint32(dlen)
			}
			if flags&header.TCPFlagFin != 0 {
				if reply {
					rNext++
				} else {
					oNext++
				}
			}
			d := "o"
			if reply {
				d = "r"
			}
			segs = append(segs, fmt.Sprintf("%s:%s:%d", d, tcpHex(b), dlen))
			outs = append(outs, fmt.Sprintf("%d/%d/%t/%d/%d/%t", res, tcb.State(), tcb.IsAlive(), tcb.OriginalSendSequenceNumber(), tcb.ReplySendSequenceNumber(), tcb.IsEmpty()))
		}
		fmt.Fprintf(w, "tcb %s => %s\n", strings.Join(segs, ","), strings.Join(outs, ","))
	}
	var empty tcpconntrack.TCB
	fmt.Fprintf(w, "empty => %t %t %d\n", empty.IsEmpty(), empty.IsAlive(), empty.State())
}
