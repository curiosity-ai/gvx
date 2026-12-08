package main

// Golden data for the pkg/tcpip/link endpoints (channel, loopback, pipe,
// nested, waitable, muxed, ethernet, packetsocket, qdisc, fifo, sniffer,
// veth) and for transport/internal/network and noop. Each scenario builds
// endpoints, drives them with random packets, and prints what reached the
// dispatchers and queues. The C# replay is tests/Gvx.Tests/LinkTests.cs.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/checksum"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/link/ethernet"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/link/muxed"
	"z.gfire.dev/gvx/pkg/tcpip/link/nested"
	"z.gfire.dev/gvx/pkg/tcpip/link/packetsocket"
	"z.gfire.dev/gvx/pkg/tcpip/link/pipe"
	"z.gfire.dev/gvx/pkg/tcpip/link/qdisc"
	"z.gfire.dev/gvx/pkg/tcpip/link/qdisc/fifo"
	"z.gfire.dev/gvx/pkg/tcpip/link/sniffer"
	"z.gfire.dev/gvx/pkg/tcpip/link/veth"
	"z.gfire.dev/gvx/pkg/tcpip/link/waitable"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

func init() { registerGolden("link", goldenLink) }

func goldenLink(dir string) error {
	steps := []struct {
		file string
		fn   func(w *bufio.Writer, r *rand.Rand)
	}{
		{"link.txt", goldenLinkEndpoints},
		{"sniffer.txt", goldenLinkSniffer},
	}
	for i, s := range steps {
		r := rand.New(rand.NewPCG(uint64(900+i), 31))
		if err := createText(filepath.Join(dir, s.file), func(w *bufio.Writer) { s.fn(w, r) }); err != nil {
			return err
		}
	}
	// transport/internal/network and noop are internal packages, so their
	// emitters run inside copies of the packages (see runPackageShadow).
	if err := runPackageShadow("pkg/tcpip/transport/internal/network", "network", "dgramshadow", filepath.Join(dir, "dgram.txt")); err != nil {
		return err
	}
	return runPackageShadow("pkg/tcpip/transport/internal/noop", "noop", "noopshadow", filepath.Join(dir, "noop.txt"))
}

// ---- shared helpers ----

// lnkRec records what a dispatcher receives.
type lnkRec struct{ out []string }

func lnkPkt(p *stack.PacketBuffer) string {
	return fmt.Sprintf("%d:%d:%s:%s:%s:%s", p.NetworkProtocolNumber, p.PktType, tcpHex(p.LinkHeader().Slice()), tcpHex(p.NetworkHeader().Slice()),
		tcpHex(p.TransportHeader().Slice()), tcpHex(p.Data().AsRange().ToSlice()))
}

func (d *lnkRec) DeliverNetworkPacket(proto tcpip.NetworkProtocolNumber, p *stack.PacketBuffer) {
	d.out = append(d.out, fmt.Sprintf("N%d/%s", proto, lnkPkt(p)))
}

func (d *lnkRec) DeliverLinkPacket(proto tcpip.NetworkProtocolNumber, p *stack.PacketBuffer) {
	d.out = append(d.out, fmt.Sprintf("L%d/%s", proto, lnkPkt(p)))
}

func (d *lnkRec) take() string {
	if len(d.out) == 0 {
		return "-"
	}
	s := strings.Join(d.out, ",")
	d.out = nil
	return s
}

func lnkErr(e tcpip.Error) string {
	if e == nil {
		return "nil"
	}
	return errTypeName(e)
}

func lnkUnhex(s string) []byte {
	if s == "-" {
		return nil
	}
	var b []byte
	fmt.Sscanf(s, "%x", &b)
	return b
}

// lnkNewPkt builds an outbound packet: the payload as data, a reserved
// header area, the network protocol, and the egress route link addresses.
func lnkNewPkt(proto tcpip.NetworkProtocolNumber, payload []byte, src, dst tcpip.LinkAddress, remote tcpip.Address) *stack.PacketBuffer {
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: 32, Payload: buffer.MakeWithData(payload)})
	p.NetworkProtocolNumber = proto
	p.EgressRoute.LocalLinkAddress = src
	p.EgressRoute.RemoteLinkAddress = dst
	p.EgressRoute.RemoteAddress = remote
	return p
}

func lnkInbound(frame []byte) *stack.PacketBuffer {
	return stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
}

func lnkProps(e stack.LinkEndpoint) string {
	gso := "-"
	if g, ok := e.(stack.GSOEndpoint); ok {
		gso = fmt.Sprintf("%d/%d", g.GSOMaxSize(), g.SupportedGSO())
	}
	arp := "panic"
	func() {
		defer func() { recover() }()
		arp = strconv.Itoa(int(e.ARPHardwareType()))
	}()
	return fmt.Sprintf("%d %d %d %s %s %s %t", e.MTU(), e.Capabilities(), e.MaxHeaderLength(), tcpHex([]byte(e.LinkAddress())), arp, gso, e.IsAttached())
}

func lnkWrite(e stack.LinkWriter, pkts []*stack.PacketBuffer) string {
	var l stack.PacketBufferList
	for _, p := range pkts {
		l.PushBack(p)
	}
	n, err := e.WritePackets(l)
	for _, p := range pkts {
		p.DecRef()
	}
	return fmt.Sprintf("%d %s", n, lnkErr(err))
}

func lnkReadAll(c *channel.Endpoint) string {
	var out []string
	for p := c.Read(); p != nil; p = c.Read() {
		v := p.ToView()
		out = append(out, fmt.Sprintf("%d:%s:%d", p.NetworkProtocolNumber, tcpHex(v.AsSlice()), p.GSOOptions.Type))
		v.Release()
		p.DecRef()
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, ",")
}

var lnkMACs = []tcpip.LinkAddress{
	"\x02\x00\x00\x00\x00\x01", "\x02\x00\x00\x00\x00\x02", "\xff\xff\xff\xff\xff\xff", "\x01\x00\x5e\x00\x00\x01", "\x33\x33\x00\x00\x00\x01", "",
}

// injectable is a channel endpoint that records InjectOutbound calls, for muxed.
type lnkInjectable struct {
	*channel.Endpoint
	name string
	log  *[]string
}

func (e *lnkInjectable) InjectOutbound(dest tcpip.Address, packet *buffer.View) tcpip.Error {
	*e.log = append(*e.log, fmt.Sprintf("%s:%s:%s", e.name, dest, tcpHex(packet.AsSlice())))
	return nil
}

// lnkWriter records the batches written to it, for fifo.
type lnkWriter struct {
	mu   chan struct{}
	pkts []string
}

func (w *lnkWriter) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	w.mu <- struct{}{}
	for _, p := range pkts.AsSlice() {
		w.pkts = append(w.pkts, fmt.Sprintf("%d:%s", p.Hash, tcpHex(p.Data().AsRange().ToSlice())))
	}
	<-w.mu
	return pkts.Len(), nil
}

func (w *lnkWriter) count() int {
	w.mu <- struct{}{}
	defer func() { <-w.mu }()
	return len(w.pkts)
}

func goldenLinkEndpoints(w *bufio.Writer, r *rand.Rand) {
	protos := []tcpip.NetworkProtocolNumber{0x0800, 0x86dd, 0x0806, 0x88b5}
	randPkts := func(n int) ([]*stack.PacketBuffer, string) {
		var pkts []*stack.PacketBuffer
		var specs []string
		for i := 0; i < n; i++ {
			proto := protos[r.IntN(len(protos))]
			payload := rbytes(r, 1+r.IntN(12))
			src, dst := lnkMACs[r.IntN(2)], lnkMACs[r.IntN(len(lnkMACs))]
			pkts = append(pkts, lnkNewPkt(proto, payload, src, dst, tcpip.Address{}))
			specs = append(specs, fmt.Sprintf("%d.%s.%s.%s", proto, tcpHex(payload), tcpHex([]byte(src)), tcpHex([]byte(dst))))
		}
		return pkts, strings.Join(specs, ",")
	}
	randFrame := func() []byte {
		dst := lnkMACs[r.IntN(len(lnkMACs)-1)]
		f := make([]byte, header.EthernetMinimumSize)
		header.Ethernet(f).Encode(&header.EthernetFields{SrcAddr: lnkMACs[1], DstAddr: dst, Type: protos[r.IntN(len(protos))]})
		n := header.EthernetMinimumSize
		if r.IntN(3) == 0 {
			n = r.IntN(header.EthernetMinimumSize)
		}
		return append(f[:n], rbytes(r, r.IntN(8))...)
	}

	for sc := 0; sc < 200; sc++ {
		rec := &lnkRec{}
		switch kind := r.IntN(10); kind {
		case 0: // channel
			size := r.IntN(4)
			mtu := uint32(1000 + r.IntN(1000))
			c := channel.New(size, mtu, lnkMACs[0])
			c.LinkEPCapabilities = stack.LinkEndpointCapabilities(r.IntN(64))
			c.SupportedGSOKind = stack.SupportedGSO(r.IntN(3))
			fmt.Fprintf(w, "chan %d %d %d %d => %s\n", size, mtu, c.LinkEPCapabilities, c.SupportedGSOKind, lnkProps(c))
			c.Attach(rec)
			for k := 0; k < 8; k++ {
				switch r.IntN(5) {
				case 0, 1:
					pkts, spec := randPkts(1 + r.IntN(4))
					res := lnkWrite(c, pkts)
					fmt.Fprintf(w, "chwrite %s => %s %d\n", spec, res, c.NumQueued())
				case 2:
					fmt.Fprintf(w, "chread => %s\n", lnkReadAll(c))
				case 3:
					f := rbytes(r, 1+r.IntN(10))
					p := lnkInbound(f)
					c.InjectInbound(0x0800, p)
					p.DecRef()
					fmt.Fprintf(w, "chinject %s => %s\n", tcpHex(f), rec.take())
				default:
					c.SetMTU(uint32(r.IntN(2000)))
					c.SetLinkAddress(lnkMACs[r.IntN(len(lnkMACs))])
					fmt.Fprintf(w, "chset %d %s => %s\n", c.MTU(), tcpHex([]byte(c.LinkAddress())), lnkProps(c))
				}
			}
			c.Close()
			pkts, spec := randPkts(1)
			fmt.Fprintf(w, "chclosed %s => %s %d\n", spec, lnkWrite(c, pkts), c.NumQueued())
		case 1, 2: // ethernet over channel, maybe through packetsocket or nested
			c := channel.New(8, uint32(r.IntN(1600)), lnkMACs[r.IntN(len(lnkMACs))])
			c.LinkEPCapabilities = stack.LinkEndpointCapabilities(r.IntN(64))
			c.SupportedGSOKind = stack.SupportedGSO(r.IntN(3))
			wrap := r.IntN(3)
			var lower stack.LinkEndpoint = c
			if wrap == 1 {
				lower = packetsocket.New(c)
			}
			netMTU := r.IntN(2) == 0
			var e *ethernet.Endpoint
			if netMTU {
				e = ethernet.NewWithNetworkMTU(lower)
			} else {
				e = ethernet.New(lower)
			}
			var top stack.LinkEndpoint = e
			if wrap == 2 {
				top = packetsocket.New(e)
			}
			top.Attach(rec)
			fmt.Fprintf(w, "eth %d %s %d %d %d %t => %s\n", c.MTU(), tcpHex([]byte(c.LinkAddress())), c.LinkEPCapabilities, c.SupportedGSOKind, wrap, netMTU, lnkProps(top))
			for k := 0; k < 8; k++ {
				switch r.IntN(3) {
				case 0:
					f := randFrame()
					p := lnkInbound(f)
					c.InjectInbound(0, p)
					p.DecRef()
					fmt.Fprintf(w, "ethin %s => %s\n", tcpHex(f), rec.take())
				case 1:
					pkts, spec := randPkts(1 + r.IntN(3))
					for _, p := range pkts {
						top.AddHeader(p)
					}
					res := lnkWrite(top, pkts)
					fmt.Fprintf(w, "ethout %s => %s %s %s\n", spec, res, lnkReadAll(c), rec.take())
				default:
					f := randFrame()
					p := lnkInbound(f)
					ok := top.ParseHeader(p)
					fmt.Fprintf(w, "ethparse %s => %t %s\n", tcpHex(f), ok, lnkPkt(p))
					p.DecRef()
				}
			}
			top.Attach(nil)
			f := randFrame()
			p := lnkInbound(f)
			c.InjectInbound(0, p)
			p.DecRef()
			fmt.Fprintf(w, "ethdetached %s => %t %t %s\n", tcpHex(f), top.IsAttached(), c.IsAttached(), rec.take())
		case 3: // pipe
			mtu := uint32(r.IntN(3000))
			a, b := pipe.New(lnkMACs[0], lnkMACs[1], mtu)
			recB := &lnkRec{}
			attach := r.IntN(3) != 0
			if attach {
				b.Attach(recB)
			}
			a.Attach(rec)
			fmt.Fprintf(w, "pipe %d %t => %s / %s\n", mtu, attach, lnkProps(a), lnkProps(b))
			for k := 0; k < 4; k++ {
				pkts, spec := randPkts(1 + r.IntN(3))
				side := r.IntN(2)
				var res string
				if side == 0 {
					res = lnkWrite(a, pkts)
				} else {
					res = lnkWrite(b, pkts)
				}
				fmt.Fprintf(w, "pipew %d %s => %s %s %s\n", side, spec, res, rec.take(), recB.take())
			}
		case 4: // loopback
			l := loopback.New()
			attach := r.IntN(4) != 0
			if attach {
				l.Attach(rec)
			}
			fmt.Fprintf(w, "loop %t => %s\n", attach, lnkProps(l))
			for k := 0; k < 4; k++ {
				pkts, spec := randPkts(1 + r.IntN(3))
				res := lnkWrite(l, pkts)
				fmt.Fprintf(w, "loopw %s => %s %s\n", spec, res, rec.take())
			}
			mtu := uint32(r.IntN(100))
			l.SetMTU(mtu)
			l.SetLinkAddress(lnkMACs[1])
			fmt.Fprintf(w, "loopset %d => %s\n", mtu, lnkProps(l))
		case 5: // waitable
			c := channel.New(16, 1500, lnkMACs[0])
			e := waitable.New(c)
			e.Attach(rec)
			fmt.Fprintf(w, "wait => %s\n", lnkProps(e))
			for k := 0; k < 6; k++ {
				switch r.IntN(4) {
				case 0:
					pkts, spec := randPkts(1 + r.IntN(2))
					fmt.Fprintf(w, "waitw %s => %s %s\n", spec, lnkWrite(e, pkts), lnkReadAll(c))
				case 1:
					f := rbytes(r, 1+r.IntN(6))
					p := lnkInbound(f)
					c.InjectInbound(0x86dd, p)
					p.DecRef()
					fmt.Fprintf(w, "waitin %s => %s\n", tcpHex(f), rec.take())
				case 2:
					e.WaitWrite()
					fmt.Fprintf(w, "waitwrite => ok\n")
				default:
					e.WaitDispatch()
					fmt.Fprintf(w, "waitdispatch => ok\n")
				}
			}
		case 6: // muxed
			var log []string
			addrs := []tcpip.Address{tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), tcpip.AddrFrom4([4]byte{10, 0, 0, 3})}
			routes := map[tcpip.Address]stack.InjectableLinkEndpoint{}
			chans := map[string]*channel.Endpoint{}
			var spec []string
			for i := 0; i < 1+r.IntN(2); i++ {
				c := channel.New(8, uint32(1000+r.IntN(1000)), lnkMACs[i])
				c.LinkEPCapabilities = stack.LinkEndpointCapabilities(r.IntN(64))
				name := fmt.Sprintf("c%d", i)
				routes[addrs[i]] = &lnkInjectable{Endpoint: c, name: name, log: &log}
				chans[name] = c
				spec = append(spec, fmt.Sprintf("%d.%d", c.MTU(), c.LinkEPCapabilities))
			}
			m := muxed.NewInjectableEndpoint(routes)
			attach := r.IntN(3) != 0
			if attach {
				m.Attach(rec)
			}
			fmt.Fprintf(w, "mux %s %t => %s\n", strings.Join(spec, ","), attach, lnkProps(m))
			for k := 0; k < 5; k++ {
				switch r.IntN(3) {
				case 0:
					var pkts []*stack.PacketBuffer
					var ps []string
					for i := 0; i < 1+r.IntN(3); i++ {
						ai := r.IntN(3)
						payload := rbytes(r, 1+r.IntN(6))
						pkts = append(pkts, lnkNewPkt(0x0800, payload, "", "", addrs[ai]))
						ps = append(ps, fmt.Sprintf("%d.%s", ai, tcpHex(payload)))
					}
					res := lnkWrite(m, pkts)
					fmt.Fprintf(w, "muxw %s => %s %s %s\n", strings.Join(ps, ","), res, lnkReadAll(chans["c0"]), func() string {
						if c, ok := chans["c1"]; ok {
							return lnkReadAll(c)
						}
						return "-"
					}())
				case 1:
					ai := r.IntN(3)
					payload := rbytes(r, 1+r.IntN(6))
					err := m.InjectOutbound(addrs[ai], buffer.NewViewWithData(payload))
					out := "-"
					if len(log) > 0 {
						out = strings.Join(log, ",")
					}
					fmt.Fprintf(w, "muxout %d %s => %s %s\n", ai, tcpHex(payload), lnkErr(err), out)
					log = nil
				default:
					if !attach {
						continue
					}
					payload := rbytes(r, 1+r.IntN(6))
					p := lnkInbound(payload)
					m.InjectInbound(0x0806, p)
					p.DecRef()
					fmt.Fprintf(w, "muxin %s => %s\n", tcpHex(payload), rec.take())
				}
			}
			mtu := uint32(500 + r.IntN(100))
			m.SetMTU(mtu)
			fmt.Fprintf(w, "muxset %d => %s\n", mtu, lnkProps(m))
		case 7: // nested directly: GSO passes through
			c := channel.New(4, 1400, lnkMACs[1])
			c.SupportedGSOKind = stack.SupportedGSO(r.IntN(3))
			var n nested.Endpoint
			n.Init(c, rec)
			n.Attach(rec)
			fmt.Fprintf(w, "nested %d => %s %t\n", c.SupportedGSOKind, lnkProps(&n), n.Child() == stack.LinkEndpoint(c))
			pkts, spec := randPkts(2)
			fmt.Fprintf(w, "nestedw %s => %s %s\n", spec, lnkWrite(&n, pkts), lnkReadAll(c))
		case 8: // veth
			// The backlog holds every packet of a write (at most 3), so no
			// write races the delivery goroutine.
			backlog := uint32(3 + r.IntN(2))
			a, b := veth.NewPair(uint32(1000+r.IntN(1000)), backlog)
			recB := &vethRec{mu: make(chan struct{}, 1)}
			b.Attach(recB)
			closed := 0
			a.SetOnCloseAction(func() { closed++ })
			b.SetOnCloseAction(func() { closed += 10 })
			fmt.Fprintf(w, "veth %d %d => %d %d %d %d %t %t %t\n", a.MTU(), backlog, a.MTU(), a.Capabilities(), a.GSOMaxSize(), a.SupportedGSO(), a.IsAttached(), b.IsAttached(),
				len(a.LinkAddress()) == 6 && a.LinkAddress()[0]&3 == 2)
			for k := 0; k < 3; k++ {
				pkts, spec := randPkts(1 + r.IntN(3))
				n := len(pkts)
				res := lnkWrite(a, pkts)
				got := recB.wait(n)
				fmt.Fprintf(w, "vethw %s => %s %s\n", spec, res, got)
			}
			a.Close()
			b.Close()
			pkts, spec := randPkts(1)
			fmt.Fprintf(w, "vethclosed %s => %d %s\n", spec, closed, lnkWrite(a, pkts))
		default: // circular list and fifo
			var l qdisc.PacketBufferCircularList
			size := 1 + r.IntN(4)
			l.Init(size)
			var ops, script []string
			for k := 0; k < 12; k++ {
				switch r.IntN(3) {
				case 0, 1:
					data := rbytes(r, 2)
					script = append(script, "p"+tcpHex(data))
					if l.HasSpace() {
						p := lnkInbound(data)
						l.PushBack(p)
						ops = append(ops, "p"+tcpHex(p.Data().AsRange().ToSlice()))
					} else {
						ops = append(ops, "full")
					}
				default:
					script = append(script, "r")
					if f := l.PeekFront(); f != nil {
						ops = append(ops, "f"+tcpHex(f.Data().AsRange().ToSlice()))
					}
					p := l.RemoveFront()
					if p == nil {
						ops = append(ops, "nil")
					} else {
						ops = append(ops, "r"+tcpHex(p.Data().AsRange().ToSlice()))
						p.DecRef()
					}
				}
				ops = append(ops, fmt.Sprintf("%d%t%t", l.Length(), l.IsEmpty(), l.HasSpace()))
			}
			l.DecRef()
			fmt.Fprintf(w, "circ %d %s => %s\n", size, strings.Join(script, ","), strings.Join(ops, " "))

			lw := &lnkWriter{mu: make(chan struct{}, 1)}
			nq := 1 + r.IntN(3)
			d := fifo.New(lw, nq, 64)
			var specs []string
			n := 1 + r.IntN(40)
			for i := 0; i < n; i++ {
				payload := rbytes(r, 1+r.IntN(4))
				p := lnkInbound(payload)
				p.Hash = r.Uint32()
				specs = append(specs, fmt.Sprintf("%d.%s", p.Hash, tcpHex(payload)))
				if err := d.WritePacket(p); err != nil {
					panic(err)
				}
				p.DecRef()
			}
			for lw.count() < n {
				time.Sleep(time.Millisecond)
			}
			d.Close()
			p := lnkInbound([]byte{1})
			err := d.WritePacket(p)
			p.DecRef()
			// Each queue keeps its order; queues interleave freely.
			byQueue := map[int][]string{}
			for _, s := range lw.pkts {
				h, _ := strconv.ParseUint(strings.Split(s, ":")[0], 10, 32)
				q := int(h) % nq
				byQueue[q] = append(byQueue[q], s)
			}
			var qs []string
			for q := 0; q < nq; q++ {
				qs = append(qs, strings.Join(byQueue[q], ","))
			}
			fmt.Fprintf(w, "fifo %d %s => %s %s\n", nq, strings.Join(specs, ","), strings.Join(qs, "|"), lnkErr(err))
		}
	}
}

// vethRec records deliveries from the veth goroutine.
type vethRec struct {
	mu  chan struct{}
	out []string
}

func (d *vethRec) DeliverNetworkPacket(proto tcpip.NetworkProtocolNumber, p *stack.PacketBuffer) {
	d.mu <- struct{}{}
	d.out = append(d.out, fmt.Sprintf("N%d/%s", proto, lnkPkt(p)))
	<-d.mu
}

func (d *vethRec) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

func (d *vethRec) wait(n int) string {
	for {
		d.mu <- struct{}{}
		if len(d.out) >= n {
			s := strings.Join(d.out, ",")
			d.out = nil
			<-d.mu
			return s
		}
		<-d.mu
		time.Sleep(time.Millisecond)
	}
}

// ---- sniffer ----

type lnkLogCapture struct{ msgs []string }

func (c *lnkLogCapture) Emit(_ int, level log.Level, _ time.Time, format string, v ...any) {
	c.msgs = append(c.msgs, fmt.Sprintf("%d %s", level, fmt.Sprintf(format, v...)))
}

func lnkIPv4(src, dst tcpip.Address, proto uint8, id uint16, flags uint8, off uint16, payload []byte) []byte {
	b := make([]byte, header.IPv4MinimumSize+len(payload))
	ip := header.IPv4(b)
	ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(b)), ID: id, Flags: flags, FragmentOffset: off, TTL: 64, Protocol: proto, SrcAddr: src, DstAddr: dst})
	ip.SetChecksum(^ip.CalculateChecksum())
	copy(b[20:], payload)
	return b
}

func lnkIPv6(src, dst tcpip.Address, next uint8, ext []byte, payload []byte) []byte {
	b := make([]byte, header.IPv6MinimumSize+len(ext)+len(payload))
	header.IPv6(b).Encode(&header.IPv6Fields{PayloadLength: uint16(len(ext) + len(payload)), TransportProtocol: tcpip.TransportProtocolNumber(next), HopLimit: 64, SrcAddr: src, DstAddr: dst})
	copy(b[40:], ext)
	copy(b[40+len(ext):], payload)
	return b
}

func lnkTransport(r *rand.Rand, proto uint8, src, dst tcpip.Address) []byte {
	switch proto {
	case 6:
		hl := 20 + 4*r.IntN(4)
		b := make([]byte, hl+r.IntN(10))
		flags := []header.TCPFlags{header.TCPFlagSyn, header.TCPFlagSyn | header.TCPFlagAck, header.TCPFlagAck, header.TCPFlagAck | header.TCPFlagPsh, header.TCPFlagFin, 0}[r.IntN(6)]
		header.TCP(b).Encode(&header.TCPFields{SrcPort: uint16(r.IntN(70000)), DstPort: 80, SeqNum: r.Uint32(), AckNum: r.Uint32(), DataOffset: uint8(hl), Flags: flags, WindowSize: uint16(r.IntN(65536))})
		opts := b[20:hl]
		for i := 0; i < len(opts); {
			switch k := r.IntN(6); {
			case k == 0 && len(opts)-i >= 4:
				copy(opts[i:], []byte{2, 4, byte(r.IntN(256)), byte(r.IntN(256))})
				i += 4
			case k == 1 && len(opts)-i >= 3:
				copy(opts[i:], []byte{3, 3, byte(r.IntN(16))})
				i += 3
			case k == 2 && len(opts)-i >= 10:
				opts[i], opts[i+1] = 8, 10
				binary.BigEndian.PutUint32(opts[i+2:], r.Uint32())
				binary.BigEndian.PutUint32(opts[i+6:], r.Uint32())
				i += 10
			case k == 3 && len(opts)-i >= 2:
				copy(opts[i:], []byte{4, 2})
				i += 2
			case k == 4 && len(opts)-i >= 10:
				opts[i], opts[i+1] = 5, 10
				binary.BigEndian.PutUint32(opts[i+2:], r.Uint32())
				binary.BigEndian.PutUint32(opts[i+6:], r.Uint32())
				i += 10
			default:
				opts[i] = 1
				i++
			}
		}
		if r.IntN(8) == 0 {
			b[12] = byte(r.IntN(16)) << 4
		}
		x := header.PseudoHeaderChecksum(6, src, dst, uint16(len(b)))
		header.TCP(b).SetChecksum(^checksum.Checksum(b, x))
		return b[:len(b)-r.IntN(2)*r.IntN(len(b)+1)/2]
	case 17:
		b := make([]byte, 8+r.IntN(6))
		header.UDP(b).Encode(&header.UDPFields{SrcPort: uint16(r.IntN(65536)), DstPort: 53, Length: uint16(len(b) + r.IntN(2)*r.IntN(10)), Checksum: uint16(r.IntN(65536))})
		return b[:len(b)-r.IntN(2)*r.IntN(len(b)+1)]
	case 1, 58:
		b := rbytes(r, r.IntN(12))
		if len(b) > 0 {
			b[0] = []byte{0, 3, 4, 5, 8, 11, 12, 13, 14, 15, 16, 1, 2, 128, 129, 133, 134, 135, 136, 137, 99}[r.IntN(21)]
		}
		return b
	}
	return rbytes(r, r.IntN(8))
}

func goldenLinkSniffer(w *bufio.Writer, r *rand.Rand) {
	capture := &lnkLogCapture{}
	oldTarget := log.Log().Emitter
	oldLevel := log.Log().Level
	log.SetTarget(capture)
	log.SetLevel(log.Debug)
	defer func() {
		log.SetTarget(oldTarget)
		log.SetLevel(oldLevel)
	}()
	v4 := []tcpip.Address{tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), tcpip.AddrFrom4([4]byte{192, 168, 3, 4})}
	v6 := []tcpip.Address{iptV6Addr(0xfd00, 1), iptV6Addr(0x2001, 0xab)}
	for i := 0; i < 600; i++ {
		var proto tcpip.NetworkProtocolNumber
		var b []byte
		tp := []uint8{6, 6, 17, 1, 58, 99}[r.IntN(6)]
		switch k := r.IntN(10); {
		case k < 5:
			proto = header.IPv4ProtocolNumber
			off := uint16(0)
			var flags uint8
			if r.IntN(5) == 0 {
				off = uint16(8 * r.IntN(4))
				flags = uint8(r.IntN(2)) * header.IPv4FlagMoreFragments
			}
			b = lnkIPv4(v4[0], v4[1], tp, uint16(r.IntN(65536)), flags, off, lnkTransport(r, tp, v4[0], v4[1]))
			if r.IntN(10) == 0 {
				b = b[:r.IntN(len(b)+1)]
			}
		case k < 8:
			proto = header.IPv6ProtocolNumber
			next := tp
			var ext []byte
			switch r.IntN(4) {
			case 0:
				ext = []byte{tp, 0, 1, 4, 0, 0, 0, 0}
				next = 0
			case 1:
				ext = make([]byte, 8)
				ext[0] = tp
				binary.BigEndian.PutUint16(ext[2:], uint16(r.IntN(4))<<3|uint16(r.IntN(2)))
				binary.BigEndian.PutUint32(ext[4:], r.Uint32())
				next = 44
			}
			b = lnkIPv6(v6[0], v6[1], next, ext, lnkTransport(r, tp, v6[0], v6[1]))
		case k < 9:
			proto = header.ARPProtocolNumber
			b = make([]byte, header.ARPSize)
			a := header.ARP(b)
			a.SetIPv4OverEthernet()
			a.SetOp(header.ARPRequest)
			copy(a.HardwareAddressSender(), lnkMACs[0])
			copy(a.ProtocolAddressSender(), v4[0].AsSlice())
			copy(a.ProtocolAddressTarget(), v4[1].AsSlice())
			if r.IntN(3) == 0 {
				b[0] = 9
			}
			b = b[:len(b)-r.IntN(2)*r.IntN(len(b))]
		default:
			proto = tcpip.NetworkProtocolNumber(0x88b5)
			b = rbytes(r, 4)
		}
		gso := stack.GSO{}
		if r.IntN(5) == 0 {
			gso = stack.GSO{Type: stack.GSOType(1 + r.IntN(3)), NeedsCsum: r.IntN(2) == 0, CsumOffset: uint16(r.IntN(100)), MSS: uint16(r.IntN(9000)), L3HdrLen: 20, MaxSize: uint32(r.IntN(1 << 17))}
		}
		dir := sniffer.Direction(r.IntN(2))
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
		pkt.GSOOptions = gso
		prefix := []string{"", "p1 ", "[x] "}[r.IntN(3)]
		sniffer.LogPacket(prefix, dir, proto, pkt)
		pkt.DecRef()
		fmt.Fprintf(w, "log %d %d %d.%t.%d.%d.%d.%d %q %s => %q\n", dir, proto, gso.Type, gso.NeedsCsum, gso.CsumOffset, gso.MSS, gso.L3HdrLen, gso.MaxSize, prefix, tcpHex(b), capture.msgs)
		capture.msgs = nil
	}

	// pcap records through DumpPacket with fixed times, and the stream that
	// the endpoint writes with headers already parsed. The file header
	// records the offset of time.Local; pin it so TZ cannot change it.
	savedLocal := time.Local
	time.Local = time.UTC
	defer func() { time.Local = savedLocal }()
	for i := 0; i < 40; i++ {
		var buf bytes.Buffer
		snap := uint32([]int{0, 10, 60, 65536}[r.IntN(4)])
		c := channel.New(8, 1500, "")
		s, err := sniffer.NewWithWriter(c, &buf, snap)
		if err != nil {
			panic(err)
		}
		atomicLogOff := sniffer.LogPackets.Load()
		sniffer.LogPackets.Store(0)
		var specs []string
		for k := 0; k < 1+r.IntN(4); k++ {
			b := lnkIPv4(v4[0], v4[1], 17, 7, 0, 0, lnkTransport(r, 17, v4[0], v4[1]))
			split := r.IntN(len(b) + 1)
			bb := buffer.MakeWithData(b[:split])
			bb.Append(buffer.NewViewWithData(b[split:]))
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: bb})
			consumed := r.IntN(2) == 0
			if consumed {
				pkt.NetworkHeader().Consume(20)
			}
			sec, usec := int64(r.IntN(1<<31)), int64(r.IntN(1000000))
			ts := time.Unix(sec, usec*1000)
			s.DumpPacket(sniffer.Direction(r.IntN(2)), header.IPv4ProtocolNumber, pkt, &ts)
			pkt.DecRef()
			specs = append(specs, fmt.Sprintf("%d.%d.%d.%t.%s", sec, usec, split, consumed, tcpHex(b)))
		}
		sniffer.LogPackets.Store(atomicLogOff)
		fmt.Fprintf(w, "pcap %d %s => %s\n", snap, strings.Join(specs, ","), tcpHex(buf.Bytes()))
	}
	capture.msgs = nil
}
