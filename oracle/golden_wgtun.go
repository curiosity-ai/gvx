package main

// Golden data for pkg/tcpip/link/wgtun and the net/netip parsers it uses.
// tests/Gvx.Tests/WgtunGoldenTests.cs replays it.
//
// endpoints.txt: for each input, the result of netip.ParseAddr,
// netip.ParseAddrPort, and wgtun.ParseEndpoint, each as "ok <String()>"
// (with Is4, Is6, and Is4In6 for addresses) or "err <message>".
//
// proto.txt: wgtun.IPPacketProtocol of packets with a chosen first byte and
// length: "<hex first byte> <len> => <proto> | err <message> <is ErrInvalidIPPacket>".
//
// device.txt drives a wgtun.Device over a channel endpoint whose inbound
// packets go to a recording dispatcher. Every input is printed:
//
//	out <size,...> => ok                     packets the stack sends (channel WritePackets)
//	read <nbufs> <nsizes> <bufsize> <offset> => <n> <size,...> <fnv,...> | left <queued> | err <message> | skip
//	write <offset> <len[:first byte],...> => <n> <err, spaces as _> | delivered <proto.size.fnv,...>
//	notify => ok
//	events => <n queued> <open>
//	close => ok
//
// Packet bytes come from a counter that both sides advance in the same order.

import (
	"bufio"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/link/wgtun"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

func init() { registerGolden("wgtun", goldenWgtun) }

func goldenWgtun(dir string) error {
	if err := createText(filepath.Join(dir, "endpoints.txt"), wgtunEndpoints); err != nil {
		return err
	}
	if err := createText(filepath.Join(dir, "proto.txt"), wgtunProto); err != nil {
		return err
	}
	r := rand.New(rand.NewPCG(0x7767, 5))
	return createText(filepath.Join(dir, "device.txt"), func(w *bufio.Writer) { wgtunDevice(w, r) })
}

var wgtunInputs = []string{
	"", "1.2.3.4", "1.2.3.4:80", "1.2.3.4:", ":80", "1.2.3.4:65535", "1.2.3.4:65536", "1.2.3.4:-1", "1.2.3.4:+1",
	"1.2.3.4:0x10", "1.2.3.4:1_0", "1.2.3.4:00080", "[::1]:51820", "[::1]", "[::1", "::1]:5", "::1:5", "[]:5",
	"[1.2.3.4]:5", "[::ffff:1.2.3.4]:51820", "::ffff:1.2.3.4", "[::ffff:102:304]:1", "[fe80::1%eth0]:5",
	"[fe80::1%]:5", "fe80::1%eth0", "%eth0", "[%eth0]:1", "01.2.3.4", "1.2.3.04", "0.0.0.0", "256.1.1.1",
	"1.2.3", "1.2.3.4.5", ".1.2.3", "1.2.3.", "1..2.3", "1.2.3.x", "1.2.3.4 ", " 1.2.3.4", "a.b.c.d",
	"::", ":::", "::1::", "1::2::3", "12345::", "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7::",
	"1:2:3:4:5:6:7:8::", "::1:2:3:4:5:6:7:8", "1:2:3:4:5:6:1.2.3.4", "1:2:3:4:5:1.2.3.4", "::1.2.3.4",
	"::ffff:1.2.3.256", "1:", ":1", "1:2:3:4:5:6:7:", "fffff::", "FFFF::abcd", "1:2:3:4:5:6:7:1.2.3.4",
	"::1.2.3.4.5", "2001:db8::1", "2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8:0:0:1:0:0:1",
	"2001:db8::1:0:0:1", "x", "10", "[::1]:80:90", "1.2.3.4:80:90", "[::1]x:80", "localhost:80",
	"\u00e9:1", "[::1%\u00e9z]:9", "1.2.3.4:99999999999999999999",
}

func wgtunAddr(a netip.Addr) string {
	return fmt.Sprintf("%s %t %t %t", a, a.Is4(), a.Is6(), a.Is4In6())
}

func wgtunEndpoints(w *bufio.Writer) {
	for _, s := range wgtunInputs {
		fmt.Fprintf(w, "%q\n", s)
		if a, err := netip.ParseAddr(s); err != nil {
			fmt.Fprintf(w, "addr err %s\n", err)
		} else {
			fmt.Fprintf(w, "addr ok %s | %s\n", wgtunAddr(a), wgtunAddr(a.Unmap()))
		}
		if ap, err := netip.ParseAddrPort(s); err != nil {
			fmt.Fprintf(w, "addrport err %s\n", err)
		} else {
			fmt.Fprintf(w, "addrport ok %s %d\n", ap, ap.Port())
		}
		if ep, err := wgtun.ParseEndpoint(s); err != nil {
			fmt.Fprintf(w, "endpoint err %s\n", err)
		} else {
			fmt.Fprintf(w, "endpoint ok %s %s\n", ep.DstToString(), wgtunAddr(ep.DstIP()))
		}
	}
}

func wgtunProto(w *bufio.Writer) {
	for _, first := range []byte{0x00, 0x10, 0x3f, 0x40, 0x45, 0x4f, 0x50, 0x60, 0x6f, 0x70, 0xf0} {
		for _, n := range []int{0, 1, 19, 20, 21, 39, 40, 41} {
			p := make([]byte, n)
			if n > 0 {
				p[0] = first
			}
			proto, err := wgtun.IPPacketProtocol(p)
			if err != nil {
				fmt.Fprintf(w, "%02x %d => err %s %t\n", first, n, err, errors.Is(err, wgtun.ErrInvalidIPPacket))
			} else {
				fmt.Fprintf(w, "%02x %d => %d\n", first, n, proto)
			}
		}
	}
}

// wgtunSink records inbound packets.
type wgtunSink struct {
	mu  sync.Mutex
	got []string
}

func (s *wgtunSink) DeliverNetworkPacket(proto tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	b := pkt.ToView().AsSlice()
	s.mu.Lock()
	s.got = append(s.got, fmt.Sprintf("%d.%d.%016x", proto, len(b), fdlFnv(b)))
	s.mu.Unlock()
}

func (s *wgtunSink) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

func wgtunDevice(w *bufio.Writer, r *rand.Rand) {
	var seq byte
	fill := func(b []byte) {
		for i := range b {
			seq++
			b[i] = seq
		}
	}
	for run := 0; run < 12; run++ {
		ep := channel.New(wgtun.DefaultQueueSize, 1420, "")
		sink := &wgtunSink{}
		ep.Attach(sink)
		d := wgtun.New(ep, fmt.Sprintf("wg%d", run))
		name, _ := d.Name()
		mtu, _ := d.MTU()
		fmt.Fprintf(w, "run %s %d %d %t\n", name, mtu, d.BatchSize(), d.File() == nil)
		var queued []int
		closed := false
		for op := 0; op < 40; op++ {
			switch k := r.IntN(12); {
			case k < 3:
				n := 1 + r.IntN(20)
				var l stack.PacketBufferList
				sizes := make([]string, n)
				for i := 0; i < n; i++ {
					sz := 1 + r.IntN(1500)
					if r.IntN(3) == 0 {
						sz = 20 + r.IntN(100)
					}
					b := make([]byte, sz)
					fill(b)
					// Split the payload over views, as the stack does.
					var buf buffer.Buffer
					for cut := 0; cut < sz; {
						m := 1 + r.IntN(sz-cut)
						buf.Append(buffer.NewViewWithData(b[cut : cut+m]))
						cut += m
					}
					l.PushBack(stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buf}))
					sizes[i] = fmt.Sprint(sz)
					queued = append(queued, sz)
				}
				ep.WritePackets(l)
				l.DecRef()
				fmt.Fprintf(w, "out %s => ok\n", strings.Join(sizes, ","))
			case k < 6:
				nbufs := r.IntN(wgtun.BatchSize + 2)
				nsizes := nbufs
				if r.IntN(8) == 0 {
					nsizes = r.IntN(nbufs + 1)
				}
				bufsize := 64 + r.IntN(1600)
				offset := r.IntN(40)
				if r.IntN(10) == 0 {
					offset = bufsize + r.IntN(3)
				}
				fits := false
				for _, q := range queued {
					if offset <= bufsize && q <= bufsize-offset {
						fits = true
					}
				}
				if !closed && nbufs > 0 && nsizes >= nbufs && !fits {
					// Read would block until a packet that fits arrives.
					fmt.Fprintf(w, "read %d %d %d %d => skip\n", nbufs, nsizes, bufsize, offset)
					continue
				}
				bufs := make([][]byte, nbufs)
				for i := range bufs {
					bufs[i] = make([]byte, bufsize)
				}
				sizes := make([]int, nsizes)
				n, err := d.Read(bufs, sizes, offset)
				if err != nil {
					fmt.Fprintf(w, "read %d %d %d %d => err %s\n", nbufs, nsizes, bufsize, offset, err)
					continue
				}
				// Read takes queued packets in order, dropping those that do
				// not fit, until it has filled every buffer.
				if !closed {
					took, got := 0, 0
					for _, q := range queued {
						took++
						if offset <= bufsize && q <= bufsize-offset {
							got++
						}
						if got == nbufs {
							break
						}
					}
					queued = queued[took:]
				}
				var ss, hs []string
				for i := 0; i < n; i++ {
					ss = append(ss, fmt.Sprint(sizes[i]))
					hs = append(hs, fmt.Sprintf("%016x", fdlFnv(bufs[i])))
				}
				fmt.Fprintf(w, "read %d %d %d %d => %d %s %s | left %d\n", nbufs, nsizes, bufsize, offset, n, strings.Join(ss, ","), strings.Join(hs, ","), ep.NumQueued())
			case k < 9:
				offset := r.IntN(30)
				n := r.IntN(6)
				specs := make([]string, n)
				bufs := make([][]byte, n)
				for i := range bufs {
					l := r.IntN(80)
					if r.IntN(10) == 0 {
						l = r.IntN(offset + 1)
					}
					b := make([]byte, l)
					fill(b)
					if l > offset {
						b[offset] = []byte{0x45, 0x60, 0x4f, 0x6a, 0x10, 0x00}[r.IntN(6)]
					}
					specs[i] = fmt.Sprintf("%d", l)
					if l > offset {
						specs[i] = fmt.Sprintf("%d:%02x", l, b[offset])
					}
					bufs[i] = b
				}
				got, err := d.Write(bufs, offset)
				es := "<nil>"
				if err != nil {
					es = strings.ReplaceAll(err.Error(), " ", "_")
				}
				sink.mu.Lock()
				dl := strings.Join(sink.got, ",")
				sink.got = nil
				sink.mu.Unlock()
				if dl == "" {
					dl = "-"
				}
				spec := strings.Join(specs, ",")
				if spec == "" {
					spec = "-"
				}
				fmt.Fprintf(w, "write %d %s => %d %s | delivered %s\n", offset, spec, got, es, dl)
			case k < 10:
				d.NotifyMTU()
				fmt.Fprintf(w, "notify => ok\n")
			case k < 11:
				n := 0
				open := true
			drain:
				for {
					select {
					case _, ok := <-d.Events():
						if !ok {
							open = false
							break drain
						}
						n++
					default:
						break drain
					}
				}
				fmt.Fprintf(w, "events => %d %t\n", n, open)
			default:
				if r.IntN(4) != 0 {
					fmt.Fprintf(w, "notify => ok\n")
					d.NotifyMTU()
					continue
				}
				d.Close()
				closed = true
				fmt.Fprintf(w, "close => ok\n")
			}
		}
		d.Close()
		ep.Close()
		fmt.Fprintf(w, "end\n")
	}
}
