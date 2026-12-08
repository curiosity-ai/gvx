package main

// Golden data for pkg/tcpip/link/vxlan. Each scenario builds a netstack with
// IPv4 and UDP over a channel underlay, creates VXLAN links, edits their
// forwarding tables, sends inner frames (recording the encapsulated packets
// the underlay emits), and injects encapsulated datagrams (recording what
// the link delivers). A sentinel datagram ends every receive batch. Times
// in the forwarding table depend on the wall clock and stay out of the data.
// tests/Gvx.Tests/VxlanTests.cs replays the scenarios.
//
//	vx <sc> <mtu> => -
//	new <vni> <port> <local> <group> <link> <mtu> <opts> => <err> <props> | <config>
//	fdbadd <mac> <state> <flags> <ip> <port> <vni> <link> <mode> => <err>
//	fdbdel <mac> <ip> <port> <vni> => <err>
//	fdb => <entries>
//	tx <frame> => <underlay packets>
//	rx <datagrams> => <deliveries>
//	close => -

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"time"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/link/vxlan"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/udp"
)

func init() {
	fdlSteps = append(fdlSteps, struct {
		file string
		fn   func(w *bufio.Writer, r *rand.Rand)
	}{"vxlan.txt", fdlVxlan})
}

var fdlVxMACs = []tcpip.LinkAddress{"\x02\x00\x00\x00\x00\x0a", "\x02\x00\x00\x00\x00\x0b", "\x02\x00\x00\x00\x00\x0c",
	"\x00\x00\x00\x00\x00\x00", "\xff\xff\xff\xff\xff\xff", "\x01\x00\x5e\x00\x00\x01"}

var fdlVxIPs = []tcpip.Address{
	tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), tcpip.AddrFrom4([4]byte{10, 0, 0, 3}), tcpip.AddrFrom4([4]byte{10, 0, 0, 1}),
	{}, tcpip.AddrFrom4([4]byte{0, 0, 0, 0}), tcpip.AddrFrom4([4]byte{224, 0, 0, 5}), iptV6Addr(0xfd00, 2), tcpip.AddrFrom4([4]byte{192, 168, 9, 9}),
}

func fdlAddr(a tcpip.Address) string {
	if a.Len() == 0 {
		return "-"
	}
	return tcpHex(a.AsSlice())
}

// fdlVxRec records deliveries and counts sentinel frames.
type fdlVxRec struct {
	mu        sync.Mutex
	out       []string
	sentinels int
}

var fdlVxSentinel = []byte{0x5e, 0x17, 0x5e, 0x17, 0x5e, 0x17}

func (d *fdlVxRec) DeliverNetworkPacket(proto tcpip.NetworkProtocolNumber, p *stack.PacketBuffer) {
	data := p.Data().AsRange().ToSlice()
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(data) == len(fdlVxSentinel) && string(data) == string(fdlVxSentinel) {
		d.sentinels++
		return
	}
	d.out = append(d.out, fmt.Sprintf("N%d/%s", proto, lnkPkt(p)))
}

func (d *fdlVxRec) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

func (d *fdlVxRec) take(n int) string {
	deadline := time.Now().Add(20 * time.Second)
	for {
		d.mu.Lock()
		if d.sentinels >= n {
			s := strings.Join(d.out, ",")
			d.out = nil
			d.mu.Unlock()
			if s == "" {
				return "-"
			}
			return s
		}
		d.mu.Unlock()
		if time.Now().After(deadline) {
			panic("vxlan golden: sentinel never arrived")
		}
		time.Sleep(100 * time.Microsecond)
	}
}

// fdlVxInner builds a random inner ethernet frame.
func fdlVxInner(r *rand.Rand) []byte {
	var payload []byte
	typ := header.IPv4ProtocolNumber
	switch r.IntN(4) {
	case 0:
		payload = lnkIPv4(tcpip.AddrFrom4([4]byte{192, 168, 0, byte(r.IntN(4))}), tcpip.AddrFrom4([4]byte{192, 168, 0, 9}), []uint8{6, 17, 1}[r.IntN(3)], uint16(r.IntN(65536)), 0, 0, rbytes(r, 4+r.IntN(30)))
	case 1:
		typ = header.IPv6ProtocolNumber
		payload = lnkIPv6(iptV6Addr(0xfd01, byte(r.IntN(4))), iptV6Addr(0xfd01, 9), []uint8{6, 17, 58}[r.IntN(3)], nil, rbytes(r, 4+r.IntN(30)))
	case 2:
		typ = header.ARPProtocolNumber
		payload = rbytes(r, 28)
	default:
		payload = rbytes(r, r.IntN(10))
		typ = tcpip.NetworkProtocolNumber(r.IntN(65536))
	}
	f := make([]byte, header.EthernetMinimumSize)
	header.Ethernet(f).Encode(&header.EthernetFields{SrcAddr: fdlVxMACs[r.IntN(4)], DstAddr: fdlVxMACs[r.IntN(len(fdlVxMACs))], Type: typ})
	f = append(f, payload...)
	if r.IntN(15) == 0 {
		f = f[:r.IntN(len(f))]
	}
	return f
}

// fdlVxDatagram wraps a VXLAN header and inner frame in IPv4 and UDP to
// 10.0.0.1:port.
func fdlVxDatagram(src tcpip.Address, sport, port uint16, vxh, inner []byte) []byte {
	u := make([]byte, header.UDPMinimumSize+len(vxh)+len(inner))
	header.UDP(u).Encode(&header.UDPFields{SrcPort: sport, DstPort: port, Length: uint16(len(u))})
	copy(u[8:], vxh)
	copy(u[8+len(vxh):], inner)
	return lnkIPv4(src, tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), 17, 7, 0, 0, u)
}

func fdlVxHeader(r *rand.Rand, vni uint32) []byte {
	h := []byte{0x08, 0, 0, 0, byte(vni >> 16), byte(vni >> 8), byte(vni), 0}
	switch r.IntN(8) {
	case 0:
		h[0] = 0x88
		h[1] = 0x48
	case 1:
		h[0] = 0
	case 2:
		h[2] = 1
	case 3:
		h[7] = 1
	}
	if r.IntN(10) == 0 {
		h = h[:r.IntN(8)]
	}
	return h
}

func fdlVxProps(e *vxlan.Endpoint) string {
	c := e.Config()
	return fmt.Sprintf("%s | %d %d %s %s %d %d %d %d %t %d %d %d %d %t %t %t %d %s", lnkProps(e), c.VNI, c.Port, fdlAddr(c.Local), fdlAddr(c.Group), c.Link, c.TTL, c.TOS, c.DF,
		c.Learning, c.AgeingSeconds, c.Limit, c.PortLow, c.PortHigh, c.UDPCsum, c.GBP, c.IPv6(), c.MTU, tcpHex([]byte(c.Address)))
}

func fdlVxFDB(e *vxlan.Endpoint) string {
	var out []string
	for _, f := range e.FDB() {
		var rs []string
		for _, rm := range f.Remotes {
			rs = append(rs, fmt.Sprintf("%s:%d:%d:%d", fdlAddr(rm.IP), rm.Port, rm.VNI, rm.Link))
		}
		out = append(out, fmt.Sprintf("%s/%d/%d/%t/%s", tcpHex([]byte(f.MAC)), f.State, f.Flags, f.Static(), strings.Join(rs, ";")))
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, ",")
}

func fdlErr(err error) string {
	if err == nil {
		return "nil"
	}
	return err.Error()
}

func fdlVxlan(w *bufio.Writer, r *rand.Rand) {
	for sc := 0; sc < 30; sc++ {
		mtu := []uint32{1500, 9000, 1280, 60}[r.IntN(4)]
		s := stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
			Clock:              faketime.NewManualClock(),
			RandSource:         &splitMixSource{s: uint64(sc)},
			SecureRNG:          &ip4Reader{s: splitMixSource{s: uint64(sc) + 1000}},
		})
		under := channel.New(256, mtu, "")
		if err := s.CreateNIC(1, under); err != nil {
			panic(err)
		}
		if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), PrefixLen: 24}}, stack.AddressProperties{}); err != nil {
			panic(err)
		}
		s.SetRouteTable([]tcpip.Route{{Destination: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{10, 0, 0, 0}), PrefixLen: 24}.Subnet(), NIC: 1}})
		fmt.Fprintf(w, "vx %d %d => -\n", sc, mtu)

		var eps []*vxlan.Endpoint
		var recs []*fdlVxRec
		var sentinels []int
		for op := 0; op < 24; op++ {
			k := r.IntN(12)
			if len(eps) == 0 && k > 1 {
				k = 0
			}
			switch {
			case k < 2:
				vni := []uint32{1, 2, 0xffffff, 1 << 24, uint32(r.IntN(1 << 24))}[r.IntN(5)]
				port := []uint16{0, 4789, 0}[r.IntN(3)]
				local := []tcpip.Address{{}, {}, fdlVxIPs[2], fdlVxIPs[6]}[r.IntN(4)]
				group := []tcpip.Address{{}, {}, fdlVxIPs[0], fdlVxIPs[5], fdlVxIPs[6], fdlVxIPs[7]}[r.IntN(6)]
				link := tcpip.NICID(r.IntN(2))
				vmtu := []uint32{0, 0, 1400, 30, 70000}[r.IntN(5)]
				cfg := vxlan.Config{ID: tcpip.NICID(10 + op), VNI: vni, Port: port, Local: local, Group: group, Link: link, MTU: vmtu,
					TTL: uint8(r.IntN(3)) * 32, TOS: uint8(r.IntN(2)) * 0x10, DF: uint8(r.IntN(2)), Learning: r.IntN(2) == 0, AgeingSeconds: 300,
					Limit: uint32(r.IntN(3)) * 2, UDPCsum: r.IntN(2) == 0, GBP: r.IntN(3) == 0, Address: fdlVxMACs[r.IntN(3)]}
				if r.IntN(3) == 0 {
					cfg.PortLow, cfg.PortHigh = uint16(1000+r.IntN(1000)), uint16(1000+r.IntN(1000))
				}
				opts := fmt.Sprintf("%d.%d.%d.%t.%d.%t.%t.%s.%d.%d", cfg.TTL, cfg.TOS, cfg.DF, cfg.Learning, cfg.Limit, cfg.UDPCsum, cfg.GBP, tcpHex([]byte(cfg.Address)), cfg.PortLow, cfg.PortHigh)
				e, err := vxlan.New(s, cfg)
				line := fmt.Sprintf("new %d %d %s %s %d %d %s => %s", vni, port, fdlAddr(local), fdlAddr(group), link, vmtu, opts, fdlErr(err))
				if err == nil {
					rec := &fdlVxRec{}
					e.Attach(rec)
					eps = append(eps, e)
					recs = append(recs, rec)
					sentinels = append(sentinels, 0)
					line += " " + fdlVxProps(e)
				}
				fmt.Fprintln(w, line)
				continue
			}
			i := r.IntN(len(eps))
			e := eps[i]
			switch {
			case k < 4:
				mac := fdlVxMACs[r.IntN(len(fdlVxMACs))]
				state := []uint16{vxlan.NUDReachable, vxlan.NUDPermanent, vxlan.NUDNoARP, 0}[r.IntN(4)]
				flags := uint8(r.IntN(2)) * vxlan.NTFSelf
				ip := fdlVxIPs[r.IntN(len(fdlVxIPs))]
				port := []uint16{4789, 8472}[r.IntN(2)]
				vni := uint32(r.IntN(3))
				link := tcpip.NICID(r.IntN(2))
				mode := vxlan.UpdateMode{Create: r.IntN(4) != 0, Excl: r.IntN(3) == 0, Replace: r.IntN(3) == 0, Append: r.IntN(2) == 0}
				err := e.FDBUpdate(mac, state, flags, vxlan.Remote{IP: ip, Port: port, VNI: vni, Link: link}, mode)
				fmt.Fprintf(w, "fdbadd %d %s %d %d %s %d %d %d %t.%t.%t.%t => %s\n", i, tcpHex([]byte(mac)), state, flags, fdlAddr(ip), port, vni, link,
					mode.Create, mode.Excl, mode.Replace, mode.Append, fdlErr(err))
			case k < 5:
				mac := fdlVxMACs[r.IntN(len(fdlVxMACs))]
				ip := fdlVxIPs[r.IntN(len(fdlVxIPs))]
				port := []uint16{4789, 8472}[r.IntN(2)]
				vni := uint32(r.IntN(3))
				err := e.FDBDelete(mac, vxlan.Remote{IP: ip, Port: port, VNI: vni})
				fmt.Fprintf(w, "fdbdel %d %s %s %d %d => %s\n", i, tcpHex([]byte(mac)), fdlAddr(ip), port, vni, fdlErr(err))
			case k < 6:
				fmt.Fprintf(w, "fdb %d => %s\n", i, fdlVxFDB(e))
			case k < 9:
				frame := fdlVxInner(r)
				p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
				var l stack.PacketBufferList
				l.PushBack(p)
				n, err := e.WritePackets(l)
				p.DecRef()
				var outs []string
				for q := under.Read(); q != nil; q = under.Read() {
					v := q.ToView()
					outs = append(outs, tcpHex(v.AsSlice()))
					v.Release()
					q.DecRef()
				}
				if len(outs) == 0 {
					outs = []string{"-"}
				}
				fmt.Fprintf(w, "tx %d %s => %d %s %s\n", i, tcpHex(frame), n, lnkErr(err), strings.Join(outs, ","))
			case k < 11:
				c := e.Config()
				var dgs []string
				cnt := 1 + r.IntN(4)
				for j := 0; j <= cnt; j++ {
					src := fdlVxIPs[r.IntN(2)]
					vni := c.VNI
					if r.IntN(6) == 0 {
						vni = uint32(r.IntN(3))
					}
					var d []byte
					if j == cnt {
						// The sentinel: a broadcast frame with a fixed payload.
						inner := make([]byte, header.EthernetMinimumSize)
						header.Ethernet(inner).Encode(&header.EthernetFields{SrcAddr: fdlVxMACs[3], DstAddr: fdlVxMACs[4], Type: 0x88b5})
						inner = append(inner, fdlVxSentinel...)
						d = fdlVxDatagram(fdlVxIPs[1], 7777, c.Port, []byte{0x08, 0, 0, 0, byte(c.VNI >> 16), byte(c.VNI >> 8), byte(c.VNI), 0}, inner)
					} else {
						d = fdlVxDatagram(src, uint16(40000+r.IntN(100)), c.Port, fdlVxHeader(r, vni), fdlVxInner(r))
					}
					dgs = append(dgs, tcpHex(d))
					under.InjectInbound(header.IPv4ProtocolNumber, stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(d)}))
				}
				sentinels[i]++
				fmt.Fprintf(w, "rx %d %s => %s\n", i, strings.Join(dgs, ","), recs[i].take(sentinels[i]))
			default:
				e.Close()
				fmt.Fprintf(w, "close %d => -\n", i)
				eps = append(eps[:i], eps[i+1:]...)
				recs = append(recs[:i], recs[i+1:]...)
				sentinels = append(sentinels[:i], sentinels[i+1:]...)
			}
		}
		for _, e := range eps {
			e.Close()
		}
		vxlan.CloseStack(s)
		s.Close()
	}
}
