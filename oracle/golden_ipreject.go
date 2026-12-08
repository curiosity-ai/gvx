package main

// Golden data for the iptables REJECT target: the ICMP errors of
// ipv4.SendRejectionError and ipv6.SendRejectionError, and the TCP reset of
// network/internal/ip.RejectWithTCPReset. Each scenario installs a filter
// table with a REJECT rule on one hook and sends TCP, UDP, and ICMP packets
// in, through, and out of a two-NIC stack. tests/Gvx.Tests/IpRejectTests.cs
// replays the lines.

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"sort"
	"strings"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/checksum"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

func init() { registerGolden("ipreject", goldenIpReject) }

// ipRejAddrs are the addresses of the scenarios: own addresses, remote
// hosts on each NIC, multicast, broadcast, unspecified, and mapped ones.
var ipRejAddrs4 = []tcpip.Address{
	tcpip.AddrFrom4([4]byte{10, 0, 0, 1}),        // 0: NIC 1.
	tcpip.AddrFrom4([4]byte{192, 168, 1, 1}),     // 1: NIC 2.
	tcpip.AddrFrom4([4]byte{10, 0, 0, 2}),        // 2: host on NIC 1.
	tcpip.AddrFrom4([4]byte{192, 168, 1, 9}),     // 3: host on NIC 2.
	tcpip.AddrFrom4([4]byte{224, 0, 0, 1}),       // 4: multicast.
	tcpip.AddrFrom4([4]byte{10, 0, 0, 255}),      // 5: subnet broadcast.
	tcpip.AddrFrom4([4]byte{0, 0, 0, 0}),         // 6: unspecified.
	tcpip.AddrFrom4([4]byte{255, 255, 255, 255}), // 7: broadcast.
	tcpip.AddrFrom4([4]byte{8, 8, 8, 8}),         // 8: off-link.
}

var ipRejAddrs6 = []tcpip.Address{
	ip6A("2001:db8:1:0:0:0:0:1"), // 0: NIC 1.
	ip6A("2001:db8:2:0:0:0:0:1"), // 1: NIC 2.
	ip6A("2001:db8:1:0:0:0:0:2"), // 2: host on NIC 1.
	ip6A("2001:db8:2:0:0:0:0:9"), // 3: host on NIC 2.
	ip6A("ff02:0:0:0:0:0:0:1"),   // 4: multicast.
	ip6A("0:0:0:0:0:ffff:a00:2"), // 5: IPv4-mapped.
	ip6A("0:0:0:0:0:0:0:0"),      // 6: unspecified.
	ip6A("ff0e:0:0:0:0:0:0:101"), // 7: global multicast.
	ip6A("2001:db8:9:0:0:0:0:9"), // 8: off-link.
}

// ipRejTransport builds a TCP, UDP, or ICMP payload with a checksum over
// the pseudo-header of src and dst; bad flips the checksum.
func ipRejTransport(r *rand.Rand, v6 bool, proto uint8, src, dst tcpip.Address, bad bool) []byte {
	data := make([]byte, []int{0, 0, 3, 20}[r.IntN(4)])
	for i := range data {
		data[i] = byte(r.IntN(256))
	}
	var b []byte
	switch proto {
	case uint8(header.TCPProtocolNumber):
		hl := []int{20, 20, 24, 16}[r.IntN(4)]
		b = make([]byte, max(hl, 20))
		t := header.TCP(b)
		flags := header.TCPFlags([]uint8{0x02, 0x10, 0x18, 0x11, 0x04, 0x01, 0x03, 0x12, 0x00}[r.IntN(9)])
		t.Encode(&header.TCPFields{SrcPort: uint16(1000 + r.IntN(3)), DstPort: uint16([]int{80, 22}[r.IntN(2)]),
			SeqNum: r.Uint32(), AckNum: r.Uint32(), DataOffset: uint8(hl), Flags: flags, WindowSize: 1000})
		b = append(b, data...)
		if hl > 20 {
			b[20] = 1
		}
		xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, src, dst, uint16(len(b)))
		xsum = checksum.Checksum(b, xsum)
		binary.BigEndian.PutUint16(b[16:], ^xsum)
		if bad {
			b[16] ^= 0x55
		}
	case uint8(header.UDPProtocolNumber):
		b = make([]byte, 8)
		binary.BigEndian.PutUint16(b, 1000)
		binary.BigEndian.PutUint16(b[2:], 53)
		b = append(b, data...)
		binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
	default:
		b = make([]byte, 8)
		if v6 {
			b[0] = byte(header.ICMPv6EchoRequest)
		} else {
			b[0] = byte(header.ICMPv4Echo)
		}
		b = append(b, data...)
	}
	return b
}

// ipRejPacket builds a packet from src to dst. frag selects no fragment
// header (0), a first fragment (1), or a later fragment (2).
func ipRejPacket(r *rand.Rand, v6 bool, src, dst tcpip.Address, proto uint8, frag int, bad bool) []byte {
	payload := ipRejTransport(r, v6, proto, src, dst, bad)
	if !v6 {
		h := make([]byte, header.IPv4MinimumSize)
		var flags uint8
		var off uint16
		switch frag {
		case 1:
			flags = header.IPv4FlagMoreFragments
		case 2:
			off = 8
		}
		header.IPv4(h).Encode(&header.IPv4Fields{TotalLength: uint16(len(h) + len(payload)), ID: 7, Flags: flags, FragmentOffset: off,
			TTL: uint8([]int{64, 1}[r.IntN(2)]), Protocol: proto, SrcAddr: src, DstAddr: dst})
		header.IPv4(h).SetChecksum(^header.IPv4(h).CalculateChecksum())
		return append(h, payload...)
	}
	next := proto
	var ext []byte
	if frag != 0 {
		ext = make([]byte, 8)
		ext[0] = proto
		off := uint16(0)
		if frag == 2 {
			off = 1
		}
		binary.BigEndian.PutUint16(ext[2:], off<<3|1)
		binary.BigEndian.PutUint32(ext[4:], 99)
		next = uint8(header.IPv6FragmentExtHdrIdentifier)
	}
	h := make([]byte, header.IPv6MinimumSize)
	header.IPv6(h).Encode(&header.IPv6Fields{PayloadLength: uint16(len(ext) + len(payload)), TransportProtocol: tcpip.TransportProtocolNumber(next),
		HopLimit: uint8([]int{64, 1}[r.IntN(2)]), SrcAddr: src, DstAddr: dst})
	return append(append(h, ext...), payload...)
}

type ipRejEnv struct {
	w     *bufio.Writer
	s     *stack.Stack
	clock *faketime.ManualClock
	links []*chanLink
}

func (e *ipRejEnv) flush() string {
	var log []string
	for i, l := range e.links {
		for _, o := range l.written {
			log = append(log, fmt.Sprintf("out%d:%s", i+1, o))
		}
		l.written = nil
	}
	sort.Strings(log)
	return orDash(strings.Join(log, ","))
}

func ipRejFilter(netProto tcpip.NetworkProtocolNumber) stack.IPHeaderFilter {
	if netProto == header.IPv6ProtocolNumber {
		return stack.EmptyFilter6()
	}
	return stack.EmptyFilter4()
}

// ipRejTable is a filter table with a REJECT rule on hook and ACCEPT
// everywhere else.
func ipRejTable(hook stack.Hook, netProto tcpip.NetworkProtocolNumber, reject stack.Target, checkTCP bool) stack.Table {
	t := stack.Table{
		BuiltinChains: [stack.NumHooks]int{stack.Prerouting: stack.HookUnset, stack.Postrouting: stack.HookUnset},
		Underflows:    [stack.NumHooks]int{stack.Prerouting: stack.HookUnset, stack.Postrouting: stack.HookUnset},
	}
	for _, h := range []stack.Hook{stack.Input, stack.Forward, stack.Output} {
		t.BuiltinChains[h] = len(t.Rules)
		if h == hook {
			f := ipRejFilter(netProto)
			if checkTCP {
				f.Protocol, f.CheckProtocol = header.TCPProtocolNumber, true
			}
			t.Rules = append(t.Rules, stack.Rule{Filter: f, Target: reject})
		}
		t.Underflows[h] = len(t.Rules)
		t.Rules = append(t.Rules, stack.Rule{Filter: ipRejFilter(netProto), Target: &stack.AcceptTarget{NetworkProtocol: netProto}})
	}
	t.Rules = append(t.Rules, stack.Rule{Filter: ipRejFilter(netProto), Target: &stack.ErrorTarget{NetworkProtocol: netProto}})
	return t
}

func goldenIpReject(dir string) error {
	r := rand.New(rand.NewPCG(7070, 7))
	return createText(filepath.Join(dir, "reject.txt"), func(w *bufio.Writer) {
		for sc := 0; sc < 120; sc++ {
			v6 := sc%2 == 1
			hook := []stack.Hook{stack.Input, stack.Forward, stack.Output}[r.IntN(3)]
			var rejectWith int
			if v6 {
				rejectWith = []int{1, 2, 4, 5, 7, 7, 7}[r.IntN(7)]
			} else {
				rejectWith = []int{1, 2, 3, 6, 7, 8, 8, 8, 9}[r.IntN(9)]
			}
			checkTCP := r.IntN(3) == 0
			fwd := r.IntN(3) != 0
			handleLocal := r.IntN(2) == 0
			e := &ipRejEnv{w: w, clock: faketime.NewManualClock()}
			e.s = stack.New(stack.Options{
				NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocolWithOptions(ipv6.Options{})},
				Clock:            e.clock,
				HandleLocal:      handleLocal,
				RandSource:       &splitMixSource{s: uint64(sc)},
				SecureRNG:        &ip4Reader{s: splitMixSource{s: uint64(sc) + 1000}},
			})
			e.links = []*chanLink{
				{addr: tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, 1}), mtu: 1500},
				{addr: tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, 2}), mtu: 1500},
			}
			for i, l := range e.links {
				if err := e.s.CreateNIC(tcpip.NICID(i+1), l); err != nil {
					panic(err)
				}
			}
			addrs, netProto, plen := ipRejAddrs4, ipv4.ProtocolNumber, 24
			if v6 {
				addrs, netProto, plen = ipRejAddrs6, ipv6.ProtocolNumber, 64
			}
			for i := 0; i < 2; i++ {
				if err := e.s.AddProtocolAddress(tcpip.NICID(i+1), tcpip.ProtocolAddress{Protocol: netProto, AddressWithPrefix: tcpip.AddressWithPrefix{Address: addrs[i], PrefixLen: plen}}, stack.AddressProperties{}); err != nil {
					panic(err)
				}
			}
			e.s.SetRouteTable([]tcpip.Route{
				{Destination: tcpip.AddressWithPrefix{Address: addrs[0], PrefixLen: plen}.Subnet(), NIC: 1},
				{Destination: tcpip.AddressWithPrefix{Address: addrs[1], PrefixLen: plen}.Subnet(), NIC: 2},
			})
			if fwd {
				for nic := tcpip.NICID(1); nic <= 2; nic++ {
					if _, err := e.s.SetNICForwarding(nic, netProto, true); err != nil {
						panic(err)
					}
				}
			}
			var target stack.Target
			if v6 {
				h := e.s.NetworkProtocolInstance(netProto).(stack.RejectIPv6WithHandler)
				target = &stack.RejectIPv6Target{Handler: h, RejectWith: stack.RejectIPv6WithICMPType(rejectWith)}
			} else {
				h := e.s.NetworkProtocolInstance(netProto).(stack.RejectIPv4WithHandler)
				target = &stack.RejectIPv4Target{Handler: h, RejectWith: stack.RejectIPv4WithICMPType(rejectWith)}
			}
			e.s.IPTables().ReplaceTable(stack.FilterID, ipRejTable(hook, netProto, target, checkTCP), v6)
			fmt.Fprintf(w, "rjstack %d %t %d %d %t %t %t => %s\n", sc, v6, hook, rejectWith, checkTCP, fwd, handleLocal, e.flush())
			for k := 0; k < 25; k++ {
				proto := []uint8{6, 6, 6, 17, 1}[r.IntN(5)]
				if v6 && proto == 1 {
					proto = 58
				}
				frag := []int{0, 0, 0, 0, 1, 2}[r.IntN(6)]
				bad := r.IntN(6) == 0
				var line string
				if r.IntN(3) != 0 {
					// Inbound on NIC 1, to this host or through it.
					src := addrs[[]int{2, 2, 2, 4, 5, 6}[r.IntN(6)]]
					dst := addrs[[]int{0, 0, 3, 3, 4, 5, 7, 8}[r.IntN(8)]]
					b := ipRejPacket(r, v6, src, dst, proto, frag, bad)
					pt := tcpip.PacketType([]int{0, 0, 0, 0, 1, 2}[r.IntN(6)])
					pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
					pkt.PktType = pt
					e.links[0].disp.DeliverNetworkPacket(netProto, pkt)
					pkt.DecRef()
					line = fmt.Sprintf("rjin %d %s =>", pt, tcpHex(b))
				} else {
					// Outbound from this host, with the header included.
					dst := addrs[[]int{2, 3, 4, 8}[r.IntN(4)]]
					src := addrs[[]int{0, 0, 1}[r.IntN(3)]]
					b := ipRejPacket(r, v6, src, dst, proto, frag, bad)
					res := "noroute"
					rt, err := e.s.FindRoute(0, tcpip.Address{}, dst, netProto, false)
					if err == nil {
						pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: int(rt.MaxHeaderLength()), Payload: buffer.MakeWithData(b)})
						res = coreErr(rt.WriteHeaderIncludedPacket(pkt))
						pkt.DecRef()
						rt.Release()
					}
					line = fmt.Sprintf("rjout %s => %s", tcpHex(b), res)
				}
				e.clock.RunImmediatelyScheduledJobs()
				fmt.Fprintf(w, "%s %s\n", line, e.flush())
			}
			e.s.Destroy()
		}
	})
}
