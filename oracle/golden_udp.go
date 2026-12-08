package main

// Golden data for pkg/tcpip/transport/{udp,icmp,raw}, driven through the real
// Go stack. Each scenario builds an IPv4 stack with UDP, ICMPv4, and ICMPv6
// transports and the raw endpoint factory on two channel-style links, then
// runs random socket operations on up to six endpoints (UDP over IPv4, UDP
// over IPv6 with v4-mapped addresses, ICMP echo, associated raw, and
// unassociated raw): bind, connect, disconnect, shutdown, close, write, read,
// socket options, readiness, and error queue reads. Other operations inject
// packets (UDP with good, zero, and bad checksums, echo replies and requests,
// ICMP errors about our datagrams) and advance the clock. A UDP forwarder
// sometimes takes packets for port 7.
//
// After each operation it records every waiter notification and every packet
// written to a link. Each scenario ends with the UDP and ICMPv4 counters of
// the stack and the counters of every endpoint. tests/Gvx.Tests/UdpTests.cs
// replays it.

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/checksum"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport"
	"z.gfire.dev/gvx/pkg/tcpip/transport/icmp"
	"z.gfire.dev/gvx/pkg/tcpip/transport/raw"
	"z.gfire.dev/gvx/pkg/tcpip/transport/udp"
	"z.gfire.dev/gvx/pkg/waiter"
)

func init() { registerGolden("udp", goldenUdp) }

func goldenUdp(dir string) error {
	r := rand.New(rand.NewPCG(1717, 17))
	return createText(filepath.Join(dir, "udp.txt"), func(w *bufio.Writer) { goldenUdpScenarios(w, r) })
}

// udpAddrs are the addresses operations pick from by index. Index 9 is the
// empty address.
var udpAddrs = []tcpip.Address{
	tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), tcpip.AddrFrom4([4]byte{192, 168, 1, 1}),
	tcpip.AddrFrom4([4]byte{192, 168, 1, 7}), tcpip.AddrFrom4([4]byte{10, 0, 0, 255}), tcpip.AddrFrom4([4]byte{255, 255, 255, 255}),
	tcpip.AddrFrom4([4]byte{224, 0, 0, 1}), tcpip.AddrFrom4([4]byte{224, 0, 1, 5}), tcpip.AddrFrom4([4]byte{8, 8, 8, 8}),
	{}, tcpip.AddrFrom4([4]byte{0, 0, 0, 0}), tcpip.AddrFrom4([4]byte{1, 2, 3, 4}),
	tcpip.AddrFrom16([16]byte{10: 0xff, 11: 0xff, 12: 10, 13: 0, 14: 0, 15: 2}),
	tcpip.AddrFrom16([16]byte{10: 0xff, 11: 0xff, 12: 10, 13: 0, 14: 0, 15: 1}),
	tcpip.AddrFrom16([16]byte{0: 0xfe, 1: 0x80, 15: 1}),
}

var udpPorts = []uint16{0, 53, 80, 7, 5000}

// Endpoint kinds.
const (
	udpKindUDP4 = iota
	udpKindUDP6
	udpKindICMP4
	udpKindICMP6
	udpKindRawUDP
	udpKindRawICMP
	udpKindRawUnassoc
	udpKindBadProto
	udpKindCount
)

type udpSlot struct {
	ep   tcpip.Endpoint
	wq   *waiter.Queue
	kind int
}

// udpStatValues lists every counter of a stats struct in field order. Unlike
// ip4StatValues it also takes StatCounter values, as TransportEndpointStats
// holds them.
func udpStatValues(v reflect.Value) string {
	var out []string
	var walk func(v reflect.Value)
	walk = func(v reflect.Value) {
		for i := 0; i < v.NumField(); i++ {
			f := v.Field(i)
			switch {
			case f.Type() == reflect.TypeOf((*tcpip.StatCounter)(nil)):
				out = append(out, fmt.Sprint(f.Interface().(*tcpip.StatCounter).Value()))
			case f.Type() == reflect.TypeOf(tcpip.StatCounter{}):
				out = append(out, fmt.Sprint(f.Addr().Interface().(*tcpip.StatCounter).Value()))
			case f.Kind() == reflect.Struct:
				walk(f)
			}
		}
	}
	walk(v)
	return strings.Join(out, "/")
}

func udpFull(a tcpip.FullAddress) string {
	return fmt.Sprintf("%d/%s/%d", a.NIC, a.Addr, a.Port)
}

// udpCM formats the control messages of a read.
func udpCM(cm tcpip.ReceivableControlMessages) string {
	var b strings.Builder
	if cm.HasTimestamp {
		fmt.Fprintf(&b, "ts%d", cm.Timestamp.UnixNano())
	}
	if cm.HasTOS {
		fmt.Fprintf(&b, ",tos%d", cm.TOS)
	}
	if cm.HasTTL {
		fmt.Fprintf(&b, ",ttl%d", cm.TTL)
	}
	if cm.HasTClass {
		fmt.Fprintf(&b, ",tc%d", cm.TClass)
	}
	if cm.HasHopLimit {
		fmt.Fprintf(&b, ",hl%d", cm.HopLimit)
	}
	if cm.HasIPPacketInfo {
		fmt.Fprintf(&b, ",pi%d/%s/%s", cm.PacketInfo.NIC, cm.PacketInfo.LocalAddr, cm.PacketInfo.DestinationAddr)
	}
	if cm.HasIPv6PacketInfo {
		fmt.Fprintf(&b, ",pi6%d/%s", cm.IPv6PacketInfo.NIC, cm.IPv6PacketInfo.Addr)
	}
	if cm.HasOriginalDstAddress {
		fmt.Fprintf(&b, ",od%s", udpFull(cm.OriginalDstAddress))
	}
	return b.String()
}

func udpInfo(ep tcpip.Endpoint) string {
	i := ep.Info().(*stack.TransportEndpointInfo)
	return fmt.Sprintf("%d/%d/%d/%s/%d/%s/%d/%s/%d/%d", i.NetProto, i.TransProto, i.ID.LocalPort, i.ID.LocalAddress, i.ID.RemotePort, i.ID.RemoteAddress,
		i.BindNICID, i.BindAddr, i.RegisterNICID, ep.State())
}

// udpSockErr formats a dequeued socket error.
func udpSockErr(e *tcpip.SockError) string {
	if e == nil {
		return "none"
	}
	var payload []byte
	if e.Payload != nil {
		payload = e.Payload.AsSlice()
	}
	return fmt.Sprintf("%s/%d/%d/%d/%d/%s/%s/%s/%d", coreErr(e.Err), e.Cause.Origin(), e.Cause.Type(), e.Cause.Code(), e.Cause.Info(),
		tcpHex(payload), udpFull(e.Dst), udpFull(e.Offender), e.NetProto)
}

// udpPacket builds an IPv4 packet carrying a UDP datagram. csum picks a good
// (0), zero (1), or bad (2) checksum; lenDelta changes the UDP length field.
func udpPacket(src, dst tcpip.Address, sport, dport uint16, tos, ttl uint8, data []byte, csum int, lenDelta int) []byte {
	u := make([]byte, header.UDPMinimumSize+len(data))
	copy(u[header.UDPMinimumSize:], data)
	h := header.UDP(u)
	h.Encode(&header.UDPFields{SrcPort: sport, DstPort: dport, Length: uint16(len(u) + lenDelta)})
	switch csum {
	case 0:
		xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, src, dst, uint16(len(u)))
		xsum = checksum.Checksum(u, xsum)
		if xsum != 0xffff {
			xsum = ^xsum
		}
		h.SetChecksum(xsum)
	case 2:
		h.SetChecksum(0x1234)
	}
	b := make([]byte, header.IPv4MinimumSize)
	ip := header.IPv4(b)
	ip.Encode(&header.IPv4Fields{TOS: tos, TotalLength: uint16(len(b) + len(u)), TTL: ttl, Protocol: uint8(header.UDPProtocolNumber), SrcAddr: src, DstAddr: dst})
	ip.SetChecksum(^ip.CalculateChecksum())
	return append(b, u...)
}

// udpICMP builds an IPv4 packet carrying an ICMPv4 message.
func udpICMP(src, dst tcpip.Address, msg []byte) []byte {
	if len(msg) >= header.ICMPv4MinimumSize {
		binary.BigEndian.PutUint16(msg[2:], 0)
		binary.BigEndian.PutUint16(msg[2:], ^checksum.Checksum(msg, 0))
	}
	b := make([]byte, header.IPv4MinimumSize)
	ip := header.IPv4(b)
	ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(b) + len(msg)), TTL: 64, Protocol: uint8(header.ICMPv4ProtocolNumber), SrcAddr: src, DstAddr: dst})
	ip.SetChecksum(^ip.CalculateChecksum())
	return append(b, msg...)
}

// udpApplyFlags sets the receive options a new endpoint starts with.
func udpApplyFlags(ops *tcpip.SocketOptions, flags int) {
	ops.SetReceiveTOS(flags&1 != 0)
	ops.SetReceiveTTL(flags&2 != 0)
	ops.SetReceivePacketInfo(flags&4 != 0)
	ops.SetReceiveOriginalDstAddress(flags&8 != 0)
	ops.SetIPv4RecvError(flags&16 != 0)
	ops.SetReusePort(flags&32 != 0)
	ops.SetBroadcast(flags&64 != 0)
}

// udpConnected is udpLocal over the connected UDP slots, if there are any.
func udpConnected(slots []*udpSlot, r *rand.Rand) (tcpip.Address, uint16, tcpip.Address, uint16, bool) {
	var conn []*udpSlot
	for _, s := range slots {
		if s != nil && (s.kind == udpKindUDP4 || s.kind == udpKindUDP6) && s.ep.State() == uint32(transport.DatagramEndpointStateConnected) {
			conn = append(conn, s)
		}
	}
	if len(conn) == 0 || r.IntN(4) == 0 {
		return udpLocal(slots, r)
	}
	return udpLocal(conn, r)
}

// udpPickPort returns a well-known port or the local port of a slot.
func udpPickPort(slots []*udpSlot, r *rand.Rand) uint16 {
	if r.IntN(2) == 0 {
		if _, lp, _, _, ok := udpLocal(slots, r); ok {
			return lp
		}
	}
	return udpPorts[r.IntN(len(udpPorts))]
}

// udpLocal returns the bound local address and port of a slot, if any.
func udpLocal(slots []*udpSlot, r *rand.Rand) (tcpip.Address, uint16, tcpip.Address, uint16, bool) {
	var cands []*udpSlot
	for _, s := range slots {
		if s != nil {
			cands = append(cands, s)
		}
	}
	if len(cands) == 0 {
		return tcpip.Address{}, 0, tcpip.Address{}, 0, false
	}
	s := cands[r.IntN(len(cands))]
	la, _ := s.ep.GetLocalAddress()
	ra, _ := s.ep.GetRemoteAddress()
	addr := la.Addr
	if addr.Len() == 16 {
		addr = tcpip.AddrFrom4Slice(addr.AsSlice()[12:])
	}
	raddr := ra.Addr
	if raddr.Len() == 16 {
		raddr = tcpip.AddrFrom4Slice(raddr.AsSlice()[12:])
	}
	return addr, la.Port, raddr, ra.Port, true
}

func goldenUdpScenarios(w *bufio.Writer, r *rand.Rand) {
	for sc := 0; sc < 110; sc++ {
		var log []string
		clock := faketime.NewManualClock()
		handleLocal := r.IntN(3) != 0
		s := stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
			Clock:              clock,
			HandleLocal:        handleLocal,
			RandSource:         &splitMixSource{s: uint64(sc)},
			SecureRNG:          &ip4Reader{s: splitMixSource{s: uint64(sc) + 1000}},
			RawFactory:         raw.EndpointFactory{},
		})
		links := []*chanLink{
			{addr: tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, 1}), mtu: 1500},
			{addr: tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, 2}), mtu: 1500},
		}
		for i, l := range links {
			if err := s.CreateNIC(tcpip.NICID(i+1), l); err != nil {
				panic(err)
			}
		}
		for i, a := range []tcpip.Address{udpAddrs[0], udpAddrs[2]} {
			if err := s.AddProtocolAddress(tcpip.NICID(i+1), tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: a, PrefixLen: 24}}, stack.AddressProperties{}); err != nil {
				panic(err)
			}
		}
		s.SetRouteTable([]tcpip.Route{
			{Destination: tcpip.AddressWithPrefix{Address: udpAddrs[0], PrefixLen: 24}.Subnet(), NIC: 1},
			{Destination: tcpip.AddressWithPrefix{Address: udpAddrs[2], PrefixLen: 24}.Subnet(), NIC: 2},
			{Destination: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{}), PrefixLen: 0}.Subnet(), Gateway: tcpip.AddrFrom4([4]byte{10, 0, 0, 254}), NIC: 1},
		})
		// The stack replies to echo requests without limit, so the golden
		// data does not depend on the rate limiter's refill rounding.
		s.SetICMPLimit(1000)
		s.SetICMPBurst(1000)
		slots := make([]*udpSlot, 6)
		var all []*udpSlot
		newSlot := func(i int, ep tcpip.Endpoint, wq *waiter.Queue, kind int) {
			sl := &udpSlot{ep: ep, wq: wq, kind: kind}
			slots[i] = sl
			all = append(all, sl)
			e := waiter.NewFunctionEntry(waiter.EventMask(0xffff), func(m waiter.EventMask) {
				log = append(log, fmt.Sprintf("ev%d:%x", i, uint64(m)))
			})
			wq.EventRegister(&e)
		}
		fwd := r.IntN(2) == 0
		if fwd {
			f := udp.NewForwarder(s, func(req *udp.ForwarderRequest) bool {
				id := req.ID()
				if id.LocalPort != 7 {
					return false
				}
				free := -1
				for i, sl := range slots {
					if sl == nil {
						free = i
						break
					}
				}
				if free < 0 {
					log = append(log, fmt.Sprintf("fwd:%d:full", id.RemotePort))
					req.Release()
					return true
				}
				var wq waiter.Queue
				ep, err := req.CreateEndpoint(&wq)
				log = append(log, fmt.Sprintf("fwd:%d:%d:%s", id.RemotePort, free, coreErr(err)))
				if err == nil {
					newSlot(free, ep, &wq, udpKindUDP4)
				}
				return true
			})
			s.SetTransportProtocolHandler(udp.ProtocolNumber, f.HandlePacket)
		}
		fmt.Fprintf(w, "ustack %d %t %t => ok\n", sc, handleLocal, fwd)

		for k := 0; k < 80; k++ {
			var line string
			slot := r.IntN(len(slots))
			sl := slots[slot]
			op := r.IntN(100)
			if sl == nil && op < 89 {
				op = 0
			}
			switch {
			case op < 6:
				kind := []int{udpKindUDP4, udpKindUDP4, udpKindUDP4, udpKindUDP4, udpKindUDP4, udpKindUDP6, udpKindUDP6, udpKindICMP4, udpKindICMP4,
					udpKindICMP4, udpKindICMP6, udpKindRawUDP, udpKindRawUDP, udpKindRawICMP, udpKindRawICMP, udpKindRawUnassoc, udpKindBadProto}[r.IntN(17)]
				if sl != nil {
					sl.ep.Close()
				}
				slots[slot] = nil
				var wq waiter.Queue
				var ep tcpip.Endpoint
				var err tcpip.Error
				switch kind {
				case udpKindUDP4:
					ep, err = s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
				case udpKindUDP6:
					ep, err = s.NewEndpoint(udp.ProtocolNumber, header.IPv6ProtocolNumber, &wq)
				case udpKindICMP4:
					ep, err = s.NewEndpoint(icmp.ProtocolNumber4, ipv4.ProtocolNumber, &wq)
				case udpKindICMP6:
					ep, err = s.NewEndpoint(icmp.ProtocolNumber6, header.IPv6ProtocolNumber, &wq)
				case udpKindRawUDP:
					ep, err = s.NewRawEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &wq, true)
				case udpKindRawICMP:
					ep, err = s.NewRawEndpoint(icmp.ProtocolNumber4, ipv4.ProtocolNumber, &wq, true)
				case udpKindRawUnassoc:
					ep, err = s.NewRawEndpoint(header.UDPProtocolNumber, ipv4.ProtocolNumber, &wq, false)
				default:
					// Mismatched protocols.
					sub := r.IntN(3)
					kind += sub
					switch sub {
					case 0:
						ep, err = s.NewEndpoint(icmp.ProtocolNumber4, header.IPv6ProtocolNumber, &wq)
					case 1:
						ep, err = s.NewEndpoint(99, ipv4.ProtocolNumber, &wq)
					default:
						ep, err = s.NewRawEndpoint(icmp.ProtocolNumber6, ipv4.ProtocolNumber, &wq, true)
					}
				}
				res := coreErr(err)
				flags := r.IntN(128)
				if err == nil {
					newSlot(slot, ep, &wq, kind)
					udpApplyFlags(ep.SocketOptions(), flags)
					res += " " + udpInfo(ep)
				}
				line = fmt.Sprintf("unew %d %d %d => %s", slot, kind, flags, res)
			case op < 14:
				ai := []int{0, 2, 9, 9, 10, 4, 7, 5, 11, 13, 12, 14}[r.IntN(12)]
				pi := udpPorts[r.IntN(len(udpPorts))]
				nic := tcpip.NICID([]int{0, 0, 0, 1, 2, 3}[r.IntN(6)])
				err := sl.ep.Bind(tcpip.FullAddress{NIC: nic, Addr: udpAddrs[ai], Port: pi})
				la, _ := sl.ep.GetLocalAddress()
				line = fmt.Sprintf("ubind %d %d %d %d => %s %s %s", slot, ai, pi, nic, coreErr(err), udpFull(la), udpInfo(sl.ep))
			case op < 22:
				ai := []int{1, 3, 0, 0, 2, 8, 4, 5, 7, 9, 11, 12, 13}[r.IntN(13)]
				pi := udpPickPort(slots, r)
				nic := tcpip.NICID([]int{0, 0, 0, 1, 2}[r.IntN(5)])
				err := sl.ep.Connect(tcpip.FullAddress{NIC: nic, Addr: udpAddrs[ai], Port: pi})
				ra, rerr := sl.ep.GetRemoteAddress()
				line = fmt.Sprintf("uconn %d %d %d %d => %s %s %s %s", slot, ai, pi, nic, coreErr(err), udpFull(ra), coreErr(rerr), udpInfo(sl.ep))
			case op < 24:
				err := sl.ep.Disconnect()
				line = fmt.Sprintf("udisc %d => %s %s", slot, coreErr(err), udpInfo(sl.ep))
			case op < 26:
				f := tcpip.ShutdownFlags(1 + r.IntN(3))
				err := sl.ep.Shutdown(f)
				line = fmt.Sprintf("ushut %d %d => %s", slot, f, coreErr(err))
			case op < 27:
				sl.ep.Close()
				gone := r.IntN(2) == 0
				line = fmt.Sprintf("uclose %d %t => %s", slot, gone, udpInfo(sl.ep))
				if gone {
					slots[slot] = nil
				}
			case op < 42:
				var to *tcpip.FullAddress
				toS := "-"
				if r.IntN(3) != 0 {
					ai := []int{1, 3, 0, 0, 2, 2, 8, 4, 5, 7, 11, 12, 13, 9}[r.IntN(14)]
					pi := udpPickPort(slots, r)
					to = &tcpip.FullAddress{Addr: udpAddrs[ai], Port: pi, NIC: tcpip.NICID([]int{0, 0, 0, 2}[r.IntN(4)])}
					toS = fmt.Sprintf("%d/%d/%d", ai, pi, to.NIC)
				}
				size := []int{0, 3, 8, 20, 100, 1400, 2000, 70000}[r.IntN(8)]
				data := make([]byte, size)
				for i := range data {
					data[i] = byte(i*7 + size)
				}
				switch {
				case size > 2000:
					// Too long for any transport; the C# side rebuilds the pattern.
				case sl.kind == udpKindICMP4 || sl.kind == udpKindICMP6 || sl.kind == udpKindRawICMP:
					if size >= 8 {
						data[0] = []byte{8, 8, 8, 0, 128}[r.IntN(5)]
						data[1] = byte(r.IntN(5) / 4)
					}
				case sl.kind == udpKindRawUnassoc:
					if size >= header.IPv4MinimumSize && r.IntN(4) != 0 {
						dst := udpAddrs[[]int{1, 3, 8}[r.IntN(3)]]
						copy(data, ip4Header(udpAddrs[0], dst, uint8(header.UDPProtocolNumber), 33, 9, 0, 0, nil, size-header.IPv4MinimumSize))
					}
				}
				more := r.IntN(15) == 0
				n, err := sl.ep.Write(bytesPayloader(data), tcpip.WriteOptions{To: to, More: more})
				dataS := tcpHex(data)
				if size > 2000 {
					dataS = fmt.Sprintf("z%d", size)
				}
				line = fmt.Sprintf("uwrite %d %s %t %s => %d %s", slot, toS, more, dataS, n, coreErr(err))
			case op < 54:
				peek := r.IntN(4) == 0
				needAddr := r.IntN(3) != 0
				size := []int{2000, 2000, 4, 0}[r.IntN(4)]
				buf := make([]byte, size)
				sw := tcpip.SliceWriter(buf)
				res, err := sl.ep.Read(&sw, tcpip.ReadOptions{Peek: peek, NeedRemoteAddr: needAddr})
				out := coreErr(err)
				if err == nil || res.Total != 0 {
					out += fmt.Sprintf(" %d/%d %s %s %s", res.Count, res.Total, udpFull(res.RemoteAddr), udpCM(res.ControlMessages), tcpHex(buf[:res.Count]))
				}
				line = fmt.Sprintf("uread %d %t %t %d => %s", slot, peek, needAddr, size, out)
			case op < 66:
				nic := 1 + r.IntN(2)
				var b []byte
				switch kind := r.IntN(8); kind {
				case 0, 1, 2:
					src := udpAddrs[[]int{1, 3, 8, 1, 0}[r.IntN(5)]]
					dst := udpAddrs[[]int{0, 2, 4, 5, 7, 6, 0}[r.IntN(7)]]
					sport := udpPorts[1+r.IntN(4)]
					dport := udpPorts[1+r.IntN(4)]
					if la, lp, _, _, ok := udpLocal(slots, r); ok && r.IntN(3) != 0 {
						dport = lp
						if la.BitLen() != 0 && r.IntN(2) == 0 {
							dst = la
						}
					}
					size := []int{0, 5, 30, 300}[r.IntN(4)]
					data := rbytes(r, size)
					csum := []int{0, 0, 0, 1, 2}[r.IntN(5)]
					lenDelta := []int{0, 0, 0, 0, 0, 0, 1, -1, -8}[r.IntN(9)]
					b = udpPacket(src, dst, sport, dport, uint8(r.IntN(3)*8), uint8([]int{64, 1, 200}[r.IntN(3)]), data, csum, lenDelta)
					if nic == 2 && dst == udpAddrs[0] {
						nic = 1
					}
				case 3, 4:
					// Echo reply.
					ident := uint16(r.IntN(3))
					if _, lp, _, _, ok := udpLocal(slots, r); ok && r.IntN(4) != 0 {
						ident = lp
					}
					msg := append([]byte{byte([]header.ICMPv4Type{header.ICMPv4EchoReply, header.ICMPv4EchoReply, header.ICMPv4Echo}[r.IntN(3)]), 0, 0, 0, 0, 0, 0, byte(r.IntN(9))}, rbytes(r, r.IntN(20))...)
					binary.BigEndian.PutUint16(msg[4:], ident)
					b = udpICMP(udpAddrs[[]int{1, 3, 8}[r.IntN(3)]], udpAddrs[[]int{0, 2}[nic-1]], msg)
				default:
					// An ICMP error about one of our datagrams, preferably a
					// connected one.
					la, lp, ra, rp, ok := udpConnected(slots, r)
					if !ok || la.BitLen() == 0 {
						la = udpAddrs[0]
					}
					if ra.BitLen() == 0 {
						ra = udpAddrs[[]int{1, 3}[r.IntN(2)]]
					}
					inner := udpPacket(la, ra, lp, rp, 0, 64, rbytes(r, 4), 0, 0)
					code := byte([]int{3, 3, 3, 1, 4, 0, 13}[r.IntN(7)])
					msg := append([]byte{byte([]header.ICMPv4Type{header.ICMPv4DstUnreachable, header.ICMPv4DstUnreachable, header.ICMPv4TimeExceeded}[r.IntN(3)]), code, 0, 0, 0, 0, 0x05, 0x00}, inner...)
					b = udpICMP(ra, la, msg)
					if la == udpAddrs[2] {
						nic = 2
					} else {
						nic = 1
					}
				}
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
				links[nic-1].disp.DeliverNetworkPacket(ipv4.ProtocolNumber, pkt)
				pkt.DecRef()
				line = fmt.Sprintf("uin %d %s => ok", nic, tcpHex(b))
			case op < 76:
				ops := sl.ep.SocketOptions()
				i := r.IntN(19)
				v := r.IntN(2) == 0
				var res string
				var a, b int64
				switch i {
				case 0:
					ops.SetBroadcast(v)
				case 1:
					ops.SetReceiveTOS(v)
				case 2:
					ops.SetReceiveTTL(v)
				case 3:
					ops.SetReceivePacketInfo(v)
				case 4:
					ops.SetReceiveOriginalDstAddress(v)
				case 5:
					ops.SetNoChecksum(v)
				case 6:
					ops.SetReuseAddress(v)
				case 7:
					ops.SetReusePort(v)
				case 8:
					ops.SetMulticastLoop(v)
				case 9:
					ops.SetIPv4RecvError(v)
				case 10:
					ops.SetV6Only(v)
				case 11:
					sz := []int64{0, 1, 2000, 4096, 1 << 20}[r.IntN(5)]
					a = sz
					ops.SetReceiveBufferSize(sz, true)
					res = fmt.Sprint(ops.GetReceiveBufferSize())
				case 12:
					sz := []int64{1, 4096, 65536}[r.IntN(3)]
					a = sz
					ops.SetSendBufferSize(sz, true)
					res = fmt.Sprint(ops.GetSendBufferSize())
				case 13:
					d := int32([]int{0, 0, 1, 2, 9}[r.IntN(5)])
					a = int64(d)
					res = fmt.Sprintf("%d %s", d, coreErr(ops.SetBindToDevice(d)))
				case 14, 15:
					opt := []tcpip.SockOptInt{tcpip.IPv4TTLOption, tcpip.MulticastTTLOption, tcpip.IPv4TOSOption, tcpip.IPv6TrafficClassOption, tcpip.IPv6HopLimitOption, tcpip.IPv6Checksum, tcpip.MTUDiscoverOption}[r.IntN(7)]
					val := []int{0, 1, 64, 255, 256, -1, 3}[r.IntN(7)]
					a, b = int64(opt), int64(val)
					res = fmt.Sprintf("%d %d %s", opt, val, coreErr(sl.ep.SetSockOptInt(opt, val)))
				case 16:
					opt := []tcpip.SockOptInt{tcpip.ReceiveQueueSizeOption, tcpip.SendQueueSizeOption, tcpip.IPv4TTLOption, tcpip.MulticastTTLOption, tcpip.IPv4TOSOption, tcpip.IPv6TrafficClassOption, tcpip.IPv6Checksum, tcpip.MTUDiscoverOption}[r.IntN(8)]
					a = int64(opt)
					got, err := sl.ep.GetSockOptInt(opt)
					res = fmt.Sprintf("%d %d %s", opt, got, coreErr(err))
				case 17:
					gi := []int{7, 6, 0}[r.IntN(3)]
					ga := udpAddrs[gi]
					nic := tcpip.NICID(r.IntN(3))
					a, b = int64(gi), int64(nic)
					var err tcpip.Error
					if sl.ep.State() == uint32(transport.DatagramEndpointStateClosed) {
						// Go panics on a membership change after Close.
						res = "closed"
						break
					}
					if v {
						err = sl.ep.SetSockOpt(&tcpip.AddMembershipOption{NIC: nic, MulticastAddr: ga})
					} else {
						err = sl.ep.SetSockOpt(&tcpip.RemoveMembershipOption{NIC: nic, MulticastAddr: ga})
					}
					res = fmt.Sprintf("%s %d %s", ga, nic, coreErr(err))
				default:
					var err tcpip.Error
					a = int64(r.IntN(3))
					switch a {
					case 0:
						b = int64(r.IntN(3))
						err = sl.ep.SetSockOpt(&tcpip.MulticastInterfaceOption{NIC: tcpip.NICID(b)})
					case 1:
						v := tcpip.SocketDetachFilterOption(0)
						err = sl.ep.SetSockOpt(&v)
					default:
						var f tcpip.ICMPv6Filter
						err = sl.ep.GetSockOpt(&f)
					}
					res = coreErr(err)
				}
				line = fmt.Sprintf("uopt %d %d %t %d %d => %s", slot, i, v, a, b, res)
			case op < 82:
				la, lerr := sl.ep.GetLocalAddress()
				ra, rerr := sl.ep.GetRemoteAddress()
				line = fmt.Sprintf("uaddr %d => %s %s %s %s %s %x", slot, udpFull(la), coreErr(lerr), udpFull(ra), coreErr(rerr), udpInfo(sl.ep), uint64(sl.ep.Readiness(waiter.EventMask(0xffff))))
			case op < 86:
				ops := sl.ep.SocketOptions()
				var res string
				last := r.IntN(2) == 0
				if last {
					res = coreErr(ops.GetLastError())
				} else {
					res = udpSockErr(ops.DequeueErr())
				}
				line = fmt.Sprintf("uerr %d %t => %s", slot, last, res)
			case op < 89:
				var err tcpip.Error
				if p, ok := sl.ep.(tcpip.EndpointWithPreflight); ok {
					var to *tcpip.FullAddress
					toS := "-"
					if r.IntN(2) == 0 {
						to = &tcpip.FullAddress{Addr: udpAddrs[1], Port: udpPorts[r.IntN(len(udpPorts))]}
						toS = fmt.Sprint(to.Port)
					}
					err = p.Preflight(tcpip.WriteOptions{To: to})
					line = fmt.Sprintf("upre %d %s => %s %s", slot, toS, coreErr(err), udpInfo(sl.ep))
				} else {
					line = fmt.Sprintf("upre %d x => none", slot)
				}
			default:
				d := []time.Duration{time.Millisecond, 500 * time.Millisecond, time.Second, 5 * time.Second}[r.IntN(4)]
				clock.Advance(d)
				line = fmt.Sprintf("uadvance %d => ok", d)
			}
			clock.RunImmediatelyScheduledJobs()
			fmt.Fprintln(w, line)
			for i, l := range links {
				for _, o := range l.written {
					log = append(log, fmt.Sprintf("out%d:%s", i+1, o))
				}
				l.written = nil
			}
			if len(log) > 0 {
				fmt.Fprintf(w, "ulog => %s\n", strings.Join(log, ","))
			}
			log = log[:0]
		}
		gs := s.Stats()
		st := []string{udpStatValues(reflect.ValueOf(gs.UDP)), udpStatValues(reflect.ValueOf(gs.ICMP.V4)), fmt.Sprint(gs.DroppedPackets.Value())}
		for _, sl := range all {
			st = append(st, udpStatValues(reflect.ValueOf(sl.ep.Stats().(*tcpip.TransportEndpointStats)).Elem()))
		}
		fmt.Fprintf(w, "ustats => %s\n", strings.Join(st, " "))
		for _, sl := range all {
			sl.ep.Close()
		}
		s.Destroy()
	}
}

// bytesPayloader is a tcpip.Payloader over a byte slice.
func bytesPayloader(b []byte) *strings.Reader { return strings.NewReader(string(b)) }
