package main

// Golden data for pkg/tcpip/stack stage (a): PacketBuffer, PacketHeader,
// PacketData, Range, PayloadSince, BufferSince, and PacketBufferList.
//
// Each "pkt" line builds a packet from a reserve size and payload views, then
// applies a list of ops. After every op it prints the packet state, so the C#
// replay compares the whole trajectory.

import (
	"bufio"
	"bytes"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strings"

	_ "unsafe" // go:linkname
	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

func init() { registerGolden("stack", goldenStack) }

func goldenStack(dir string) error {
	steps := []struct {
		file string
		fn   func(w *bufio.Writer, r *rand.Rand)
	}{
		{"packet.txt", goldenStackPacket},
		{"nud.txt", goldenStackNUD},
		{"core.txt", goldenStackCore},
		{"neigh.txt", goldenStackNeigh},
		{"fib.txt", goldenStackFib},
	}
	for i, s := range steps {
		r := rand.New(rand.NewPCG(uint64(400+i), 17))
		if err := createText(filepath.Join(dir, s.file), func(w *bufio.Writer) { s.fn(w, r) }); err != nil {
			return err
		}
	}
	return nil
}

var pktHeaderNames = []string{"v", "l", "n", "t"}

func pktHeader(pk *stack.PacketBuffer, c string) stack.PacketHeader {
	switch c {
	case "v":
		return pk.VirtioNetHeader()
	case "l":
		return pk.LinkHeader()
	case "n":
		return pk.NetworkHeader()
	default:
		return pk.TransportHeader()
	}
}

// pktState prints sizes, the bytes from the first header on, each header,
// and the data.
func pktState(pk *stack.PacketBuffer) string {
	v := pk.ToView()
	all := tcpHex(v.AsSlice())
	v.Release()
	var hs []string
	for _, c := range pktHeaderNames {
		hs = append(hs, tcpHex(pktHeader(pk, c).Slice()))
	}
	return fmt.Sprintf("%d/%d/%d/%d/%d/%s/%s/%s", pk.Size(), pk.HeaderSize(), pk.ReservedHeaderBytes(), pk.AvailableHeaderBytes(), pk.Data().Size(), all, strings.Join(hs, "."), tcpHex(pk.Data().AsRange().ToSlice()))
}

func pktPanics(fn func() string) (s string) {
	defer func() {
		if p := recover(); p != nil {
			s = fmt.Sprintf("panic %v", p)
		}
	}()
	return fn()
}

func rViews(r *rand.Rand, max int) ([][]byte, string) {
	var views [][]byte
	var specs []string
	for k := r.IntN(max + 1); k > 0; k-- {
		b := rbytes(r, 1+r.IntN(40))
		views = append(views, b)
		specs = append(specs, tcpHex(b))
	}
	if len(specs) == 0 {
		return nil, "-"
	}
	return views, strings.Join(specs, ".")
}

func viewsBuffer(views [][]byte) buffer.Buffer {
	var b buffer.Buffer
	for _, v := range views {
		b.Append(buffer.NewViewWithData(append([]byte(nil), v...)))
	}
	return b
}

type sliceW struct{ bytes.Buffer }

func goldenStackPacket(w *bufio.Writer, r *rand.Rand) {
	for i := 0; i < 600; i++ {
		reserve := []int{0, 0, 14, 34, 54, 64, 100}[r.IntN(7)]
		views, spec := rViews(r, 4)
		pk := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: reserve, Payload: viewsBuffer(views)})
		var ops, outs []string
		outs = append(outs, pktState(pk))
		for k := 0; k < 1+r.IntN(8); k++ {
			var op string
			var out string
			switch c := r.IntN(17); c {
			case 0, 1:
				h := pktHeaderNames[r.IntN(4)]
				n := r.IntN(30)
				data := rbytes(r, n)
				op = fmt.Sprintf("push:%s:%s", h, tcpHex(data))
				out = pktPanics(func() string {
					b := pktHeader(pk, h).Push(n)
					copy(b, data)
					return pktState(pk)
				})
			case 2, 3:
				h := pktHeaderNames[r.IntN(4)]
				n := r.IntN(30)
				op = fmt.Sprintf("cons:%s:%d", h, n)
				out = pktPanics(func() string {
					v, ok := pktHeader(pk, h).Consume(n)
					return fmt.Sprintf("%t:%s|%s", ok, tcpHex(v), pktState(pk))
				})
			case 4:
				n := r.IntN(40)
				op = fmt.Sprintf("dpull:%d", n)
				v, ok := pk.Data().PullUp(n)
				out = fmt.Sprintf("%t:%s|%s", ok, tcpHex(v), pktState(pk))
			case 5:
				n := r.IntN(40)
				op = fmt.Sprintf("dcons:%d", n)
				v, ok := pk.Data().Consume(n)
				out = fmt.Sprintf("%t:%s|%s", ok, tcpHex(v), pktState(pk))
			case 6:
				n := r.IntN(50) - 5
				op = fmt.Sprintf("dtrim:%d", n)
				pk.Data().TrimFront(n)
				out = pktState(pk)
			case 7:
				n := r.IntN(60)
				op = fmt.Sprintf("dcap:%d", n)
				out = pktPanics(func() string {
					pk.Data().CapLength(n)
					return pktState(pk)
				})
			case 8:
				peek := r.IntN(2) == 0
				op = fmt.Sprintf("readto:%t", peek)
				var sw sliceW
				n, err := pk.Data().ReadTo(&sw, peek)
				out = fmt.Sprintf("%d:%v:%s|%s", n, err, tcpHex(sw.Bytes()), pktState(pk))
			case 9:
				src, sspec := rViews(r, 3)
				n := r.IntN(60)
				op = fmt.Sprintf("readfrom:%s:%d", sspec, n)
				b := viewsBuffer(src)
				got := pk.Data().ReadFrom(&b, n)
				out = fmt.Sprintf("%d:%d|%s", got, b.Size(), pktState(pk))
				b.Release()
			case 10:
				src, sspec := rViews(r, 3)
				op = fmt.Sprintf("merge:%s", sspec)
				b := viewsBuffer(src)
				pk.Data().MergeBuffer(&b)
				out = pktState(pk)
			case 11:
				op = "clone"
				c := pk.Clone()
				out = pktState(c)
				c.DecRef()
			case 12:
				op = "inbound"
				c := pk.CloneToInbound()
				out = pktState(c)
				c.DecRef()
			case 13:
				res := []int{0, 20, 40}[r.IntN(3)]
				op = fmt.Sprintf("deep:%d", res)
				out = pktPanics(func() string {
					c := pk.DeepCopyForForwarding(res)
					defer c.DecRef()
					return pktState(c)
				})
			case 14:
				h := pktHeaderNames[r.IntN(4)]
				op = fmt.Sprintf("since:%s", h)
				v := stack.PayloadSince(pktHeader(pk, h))
				var vs string
				if v == nil {
					vs = "nil"
				} else {
					vs = tcpHex(v.AsSlice())
					v.Release()
				}
				b := stack.BufferSince(pktHeader(pk, h))
				out = fmt.Sprintf("%s:%s", vs, tcpHex(b.Flatten()))
				b.Release()
			case 15:
				off, max := r.IntN(30), r.IntN(30)
				op = fmt.Sprintf("range:%d:%d", off, max)
				rg := pk.Data().AsRange().SubRange(off).Capped(max)
				out = fmt.Sprintf("%d:%s", rg.Size(), tcpHex(rg.ToSlice()))
			case 16:
				op = "slices"
				var parts []string
				for _, s := range pk.AsSlices() {
					parts = append(parts, tcpHex(s))
				}
				b := pk.ToBuffer()
				out = fmt.Sprintf("%s:%s:%d", strings.Join(parts, "."), tcpHex(b.Flatten()), pk.Data().Checksum())
				b.Release()
			}
			ops = append(ops, op)
			outs = append(outs, out)
		}
		if len(ops) == 0 {
			ops = []string{"-"}
		}
		fmt.Fprintf(w, "pkt %d %s %s => %s\n", reserve, spec, strings.Join(ops, ","), strings.Join(outs, ","))
		pk.DecRef()
	}

	// ReserveHeaderBytes on a fresh and a reserved packet.
	for _, res := range []int{0, 20} {
		pk := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: res, Payload: buffer.MakeWithData([]byte{1, 2, 3})})
		out := pktPanics(func() string {
			pk.ReserveHeaderBytes(10)
			return pktState(pk)
		})
		fmt.Fprintf(w, "reserve %d 10 => %s\n", res, out)
		pk.DecRef()
	}

	// ExperimentOptionValue on IPv4 options and IPv6 extension headers.
	for i := 0; i < 40; i++ {
		var netHdr []byte
		proto := header.IPv4ProtocolNumber
		if r.IntN(2) == 0 {
			var opts header.IPv4OptionsSerializer
			if r.IntN(3) != 0 {
				opts = append(opts, &header.IPv4SerializableRouterAlertOption{})
			}
			if r.IntN(2) == 0 {
				opts = append(opts, &header.IPv4SerializableExperimentOption{Tag: uint16(r.Uint32())})
			}
			netHdr = make([]byte, header.IPv4MinimumSize+int(opts.Length()))
			header.IPv4(netHdr).Encode(&header.IPv4Fields{TotalLength: uint16(len(netHdr) + 8), Protocol: 17, TTL: 64, Options: opts})
		} else {
			proto = header.IPv6ProtocolNumber
			var exts header.IPv6ExtHdrSerializer
			if r.IntN(2) == 0 {
				exts = append(exts, &header.IPv6ExperimentExtHdr{Value: uint16(r.Uint32())})
			}
			netHdr = make([]byte, header.IPv6MinimumSize+exts.Length())
			header.IPv6(netHdr).Encode(&header.IPv6Fields{PayloadLength: uint16(exts.Length() + 8), TransportProtocol: 17, HopLimit: 64, ExtensionHeaders: exts})
		}
		body := rbytes(r, 8)
		pk := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append(append([]byte(nil), netHdr...), body...))})
		pk.NetworkProtocolNumber = proto
		hl := len(netHdr)
		if proto == header.IPv6ProtocolNumber {
			hl = header.IPv6MinimumSize
		}
		pk.NetworkHeader().Consume(hl)
		v, ok := pk.ExperimentOptionValue()
		fmt.Fprintf(w, "exp %d %d %s => %d %t\n", proto, hl, tcpHex(append(append([]byte(nil), netHdr...), body...)), v, ok)
		pk.DecRef()
	}

	// PacketBufferList.
	for i := 0; i < 20; i++ {
		var l stack.PacketBufferList
		var ops, outs []string
		n := 0
		for k := 0; k < 2+r.IntN(10); k++ {
			if r.IntN(3) == 0 {
				p := l.PopFront()
				ops = append(ops, "pop")
				if p == nil {
					outs = append(outs, "nil")
				} else {
					outs = append(outs, fmt.Sprintf("%d:%d", p.Data().Size(), l.Len()))
					p.DecRef()
				}
				continue
			}
			n++
			ops = append(ops, fmt.Sprintf("push:%d", n))
			l.PushBack(stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(make([]byte, n))}))
			outs = append(outs, fmt.Sprintf("%d", l.Len()))
		}
		var sizes []string
		for _, p := range l.AsSlice() {
			sizes = append(sizes, fmt.Sprintf("%d", p.Data().Size()))
		}
		l.Reset()
		fmt.Fprintf(w, "list %s => %s %s %d\n", strings.Join(ops, ","), strings.Join(outs, ","), strings.Join(sizes, "."), l.Len())
	}
	fmt.Fprintf(w, "structsize => %d\n", stack.PacketBufferStructSize)
	for t := 0; t < 6; t++ {
		fmt.Fprintf(w, "headertype %d => %s\n", t, stackHeaderTypeString(t))
	}
}

//go:linkname stackHeaderTypeString z.gfire.dev/gvx/pkg/tcpip/stack.headerType.String
func stackHeaderTypeString(t int) string
