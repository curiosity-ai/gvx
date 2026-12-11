package main

// Golden data for the bridge of pkg/tcpip/stack (bridge.go,
// bridge_forward_xplat.go, and bridge_netfilter_xplat.go). Each scenario
// builds a real Go stack with a bridge NIC (br0, 10.0.0.1 and fd00::1), four
// Ethernet ports on channel links (three enslaved at the start), and a router
// NIC (eth9, 10.9.0.1 and fd09::1) toward a remote host. A UDP endpoint on the
// bridge listens on port 8080 for each family.
//
// The driver draws operations: frames injected on a port or from the remote
// host, sends from the bridge, port flags, port MAC changes, enslaving and
// freeing ports, the br_netfilter switches, and iptables tables (DNAT to the
// bridge, to a host on the bridge, or behind the router, and a FORWARD drop).
// Every operation line carries all of its inputs. After each operation the
// driver records every frame written on each link in NIC order, every
// datagram the UDP endpoints read, and the FDB port of each host MAC.
// tests/Gvx.Tests/BridgeTests.cs replays the file.
//
// Determinism: every peer address, the virtual one included, has a static
// neighbor entry, so no frame waits for link resolution, and each link keeps its own queue, so the map
// order in which Go floods a frame is not visible.

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strings"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/checksum"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/link/ethernet"
	"z.gfire.dev/gvx/pkg/tcpip/network/arp"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/udp"
	"z.gfire.dev/gvx/pkg/waiter"
)

func init() { registerGolden("bridge", goldenBridge) }

const (
	brgBridgeNIC = 1
	brgRouterNIC = 2
	brgPortNIC0  = 10
	brgPorts     = 4
	brgUDPPort   = 8080
)

func brgMAC(b ...byte) tcpip.LinkAddress { return tcpip.LinkAddress(b) }

// brgMACs lists the MAC addresses that frames use: four hosts, the bridge, the
// four ports, the broadcast address, and two group addresses.
var brgMACs = []tcpip.LinkAddress{
	brgMAC(2, 0, 0, 0, 2, 0), brgMAC(2, 0, 0, 0, 2, 1), brgMAC(2, 0, 0, 0, 2, 2), brgMAC(2, 0, 0, 0, 2, 3),
	brgMAC(2, 0, 0, 0, 0, 1),
	brgMAC(2, 0, 0, 0, 1, 0), brgMAC(2, 0, 0, 0, 1, 1), brgMAC(2, 0, 0, 0, 1, 2), brgMAC(2, 0, 0, 0, 1, 3),
	brgMAC(0xff, 0xff, 0xff, 0xff, 0xff, 0xff),
	brgMAC(1, 0, 0x5e, 0, 0, 1), brgMAC(0x33, 0x33, 0, 0, 0, 1),
}

var brgRemoteMAC = brgMAC(2, 0, 0, 0, 0, 0x55)

func brgV6(prefix uint16, last byte) tcpip.Address {
	var b [16]byte
	b[0], b[1] = byte(prefix>>8), byte(prefix)
	b[15] = last
	return tcpip.AddrFrom16(b)
}

// brgIPs lists the addresses of each family: the bridge, host 0, host 1, a
// virtual address, the remote host, and (IPv4 only) the broadcast address.
var brgIPs = [2][]tcpip.Address{
	{tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), tcpip.AddrFrom4([4]byte{10, 0, 0, 3}),
		tcpip.AddrFrom4([4]byte{10, 0, 0, 100}), tcpip.AddrFrom4([4]byte{10, 9, 0, 5}), tcpip.AddrFrom4([4]byte{10, 0, 0, 255})},
	{brgV6(0xfd00, 1), brgV6(0xfd00, 2), brgV6(0xfd00, 3), brgV6(0xfd00, 100), brgV6(0xfd09, 5)},
}

var brgRouterIPs = [2]tcpip.Address{tcpip.AddrFrom4([4]byte{10, 9, 0, 1}), brgV6(0xfd09, 1)}

type brgWorld struct {
	w     *bufio.Writer
	s     *stack.Stack
	br    *stack.BridgeEndpoint
	links map[tcpip.NICID]*channel.Endpoint
	nics  []tcpip.NICID
	eps   [2]tcpip.Endpoint
	wqs   [2]*waiter.Queue
	clock *faketime.ManualClock
	gone  bool
	lines []string
}

func brgProto(v6 int) tcpip.NetworkProtocolNumber {
	if v6 == 1 {
		return header.IPv6ProtocolNumber
	}
	return header.IPv4ProtocolNumber
}

func newBrgWorld(w *bufio.Writer, seed uint64) *brgWorld {
	clock := faketime.NewManualClock()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{arp.NewProtocol, ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
		Clock:              clock,
		RandSource:         &splitMixSource{s: seed},
		SecureRNG:          &ip4Reader{s: splitMixSource{s: seed + 1000}},
	})
	t := &brgWorld{w: w, s: s, clock: clock, links: map[tcpip.NICID]*channel.Endpoint{}}
	t.br = stack.NewBridgeEndpoint(1500)
	t.br.SetLinkAddress(brgMACs[4])
	if err := s.CreateNICWithOptions(brgBridgeNIC, t.br, stack.NICOptions{Name: "br0"}); err != nil {
		panic(err)
	}
	for i := 0; i < brgPorts; i++ {
		id := tcpip.NICID(brgPortNIC0 + i)
		l := channel.New(64, 1500, brgMACs[5+i])
		t.links[id] = l
		t.nics = append(t.nics, id)
		if err := s.CreateNICWithOptions(id, ethernet.New(l), stack.NICOptions{Name: fmt.Sprintf("port%d", i)}); err != nil {
			panic(err)
		}
		if i < 3 {
			if err := s.SetNICCoordinator(id, brgBridgeNIC); err != nil {
				panic(err)
			}
		}
	}
	rl := channel.New(64, 1500, brgMAC(2, 0, 0, 0, 0, 0x90))
	t.links[brgRouterNIC] = rl
	t.nics = append([]tcpip.NICID{brgRouterNIC}, t.nics...)
	if err := s.CreateNICWithOptions(brgRouterNIC, ethernet.New(rl), stack.NICOptions{Name: "eth9"}); err != nil {
		panic(err)
	}
	for v6 := 0; v6 < 2; v6++ {
		pl := 24
		if v6 == 1 {
			pl = 64
		}
		for _, a := range []struct {
			nic  tcpip.NICID
			addr tcpip.Address
		}{{brgBridgeNIC, brgIPs[v6][0]}, {brgRouterNIC, brgRouterIPs[v6]}} {
			pa := tcpip.ProtocolAddress{Protocol: brgProto(v6), AddressWithPrefix: tcpip.AddressWithPrefix{Address: a.addr, PrefixLen: pl}}
			if err := s.AddProtocolAddress(a.nic, pa, stack.AddressProperties{}); err != nil {
				panic(err)
			}
		}
		for _, n := range []struct {
			nic  tcpip.NICID
			addr tcpip.Address
			mac  tcpip.LinkAddress
		}{{brgBridgeNIC, brgIPs[v6][1], brgMACs[0]}, {brgBridgeNIC, brgIPs[v6][2], brgMACs[1]}, {brgBridgeNIC, brgIPs[v6][3], brgMACs[2]}, {brgRouterNIC, brgIPs[v6][4], brgRemoteMAC}} {
			if err := s.AddStaticNeighbor(n.nic, brgProto(v6), n.addr, n.mac); err != nil {
				panic(err)
			}
		}
		if err := s.SetForwardingDefaultAndAllNICs(brgProto(v6), true); err != nil {
			panic(err)
		}
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: tcpip.AddressWithPrefix{Address: brgIPs[0][0], PrefixLen: 24}.Subnet(), NIC: brgBridgeNIC},
		{Destination: tcpip.AddressWithPrefix{Address: brgRouterIPs[0], PrefixLen: 24}.Subnet(), NIC: brgRouterNIC},
		{Destination: tcpip.AddressWithPrefix{Address: brgIPs[1][0], PrefixLen: 64}.Subnet(), NIC: brgBridgeNIC},
		{Destination: tcpip.AddressWithPrefix{Address: brgRouterIPs[1], PrefixLen: 64}.Subnet(), NIC: brgRouterNIC},
	})
	for v6 := 0; v6 < 2; v6++ {
		wq := &waiter.Queue{}
		ep, err := s.NewEndpoint(udp.ProtocolNumber, brgProto(v6), wq)
		if err != nil {
			panic(err)
		}
		if v6 == 1 {
			ep.SocketOptions().SetV6Only(true)
		}
		if err := ep.Bind(tcpip.FullAddress{Port: brgUDPPort}); err != nil {
			panic(err)
		}
		t.eps[v6], t.wqs[v6] = ep, wq
	}
	return t
}

func (t *brgWorld) add(format string, args ...any) {
	t.lines = append(t.lines, fmt.Sprintf(format, args...))
}

// brgPayload returns n deterministic payload bytes.
func brgPayload(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + n)
	}
	return b
}

// brgIPPacket builds an IP packet of the family with a UDP datagram or an
// ICMP echo request. bad flips the IPv4 header checksum.
func brgIPPacket(v6 int, kind string, src, dst tcpip.Address, sport, dport uint16, payload []byte, bad bool) []byte {
	var l4 []byte
	var proto tcpip.TransportProtocolNumber
	switch kind {
	case "udp":
		proto = header.UDPProtocolNumber
		l4 = make([]byte, header.UDPMinimumSize+len(payload))
		u := header.UDP(l4)
		u.Encode(&header.UDPFields{SrcPort: sport, DstPort: dport, Length: uint16(len(l4))})
		copy(l4[header.UDPMinimumSize:], payload)
		xsum := header.PseudoHeaderChecksum(proto, src, dst, uint16(len(l4)))
		u.SetChecksum(^checksum.Checksum(l4, xsum))
	case "icmp":
		if v6 == 1 {
			proto = header.ICMPv6ProtocolNumber
			l4 = make([]byte, header.ICMPv6EchoMinimumSize+len(payload))
			h := header.ICMPv6(l4)
			h.SetType(header.ICMPv6EchoRequest)
			h.SetIdent(sport)
			h.SetSequence(dport)
			copy(l4[header.ICMPv6EchoMinimumSize:], payload)
			h.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{Header: h, Src: src, Dst: dst}))
		} else {
			proto = header.ICMPv4ProtocolNumber
			l4 = make([]byte, header.ICMPv4MinimumSize+len(payload))
			h := header.ICMPv4(l4)
			h.SetType(header.ICMPv4Echo)
			h.SetIdent(sport)
			h.SetSequence(dport)
			copy(l4[header.ICMPv4MinimumSize:], payload)
			h.SetChecksum(^checksum.Checksum(l4, 0))
		}
	}
	if v6 == 1 {
		b := make([]byte, header.IPv6MinimumSize+len(l4))
		header.IPv6(b).Encode(&header.IPv6Fields{PayloadLength: uint16(len(l4)), TransportProtocol: proto, HopLimit: 64, SrcAddr: src, DstAddr: dst})
		copy(b[header.IPv6MinimumSize:], l4)
		return b
	}
	b := make([]byte, header.IPv4MinimumSize+len(l4))
	ip := header.IPv4(b)
	ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(b)), Protocol: uint8(proto), TTL: 64, SrcAddr: src, DstAddr: dst})
	ip.SetChecksum(^ip.CalculateChecksum())
	if bad {
		ip.SetChecksum(ip.Checksum() ^ 0x100)
	}
	copy(b[header.IPv4MinimumSize:], l4)
	return b
}

// brgFrame builds an Ethernet frame around body.
func brgFrame(src, dst tcpip.LinkAddress, typ tcpip.NetworkProtocolNumber, body []byte) []byte {
	f := make([]byte, header.EthernetMinimumSize+len(body))
	header.Ethernet(f).Encode(&header.EthernetFields{SrcAddr: src, DstAddr: dst, Type: typ})
	copy(f[header.EthernetMinimumSize:], body)
	return f
}

// brgARP builds an ARP request from srcIP at src for dstIP.
func brgARP(src tcpip.LinkAddress, srcIP, dstIP tcpip.Address) []byte {
	b := make([]byte, header.ARPSize)
	h := header.ARP(b)
	h.SetIPv4OverEthernet()
	h.SetOp(header.ARPRequest)
	copy(h.HardwareAddressSender(), src)
	copy(h.ProtocolAddressSender(), srcIP.AsSlice())
	copy(h.ProtocolAddressTarget(), dstIP.AsSlice())
	return b
}

func (t *brgWorld) inject(id tcpip.NICID, frame []byte) {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
	t.links[id].InjectInbound(0, pkt)
	pkt.DecRef()
}

// brgTable returns the table text (oracle/golden_iptables.go) of a rule kind.
func brgTable(v6 int, kind string) (stack.TableID, string) {
	any4, full4 := "00000000", "ffffffff"
	any, full := any4, full4
	if v6 == 1 {
		any, full = strings.Repeat("00", 16), strings.Repeat("ff", 16)
	}
	empty := fmt.Sprintf("0.0.%s.%s.0.%s.%s.0.-.0.-.0", any, any, any, any)
	toVirtual := fmt.Sprintf("1.17.%s.%s.0.%s.%s.0.-.0.-.0", hex.EncodeToString(brgIPs[v6][3].AsSlice()), full, any, any)
	switch kind {
	case "dnatlocal", "dnathost", "dnatremote":
		dst := map[string]tcpip.Address{"dnatlocal": brgIPs[v6][0], "dnathost": brgIPs[v6][2], "dnatremote": brgIPs[v6][4]}[kind]
		rules := []string{toVirtual + fmt.Sprintf("~-~N%s/%d/1/1", hex.EncodeToString(dst.AsSlice()), brgUDPPort), empty + "~-~A", empty + "~-~A", empty + "~-~A", empty + "~-~A", empty + "~-~E"}
		return stack.NATID, strings.Join(rules, ";") + "|0.2.-1.3.4|1.2.-1.3.4"
	case "natdefault":
		rules := []string{empty + "~-~A", empty + "~-~A", empty + "~-~A", empty + "~-~A", empty + "~-~E"}
		return stack.NATID, strings.Join(rules, ";") + "|0.1.-1.2.3|0.1.-1.2.3"
	case "fwddrop":
		drop := fmt.Sprintf("1.17.%s.%s.0.%s.%s.0.-.0.-.0", hex.EncodeToString(brgIPs[v6][2].AsSlice()), full, any, any)
		rules := []string{empty + "~-~A", drop + "~-~D", empty + "~-~A", empty + "~-~A", empty + "~-~E"}
		return stack.FilterID, strings.Join(rules, ";") + "|-1.0.1.3.-1|-1.0.2.3.-1"
	}
	panic(kind)
}

func (t *brgWorld) exec(f []string) string {
	a := func(i int) int { return iptAtoi(f[i]) }
	switch f[0] {
	case "frame":
		// frame <port> <src mac> <dst mac> <kind> <v6> <src ip> <dst ip> <dport> <len>
		port, v6 := a(1), a(5)
		src, dst := brgMACs[a(2)], brgMACs[a(3)]
		sip, dip := brgIPs[v6][a(6)], brgIPs[v6][a(7)]
		payload := brgPayload(a(9))
		var frame []byte
		switch f[4] {
		case "udp", "icmp", "bad":
			kind := f[4]
			if kind == "bad" {
				kind = "udp"
			}
			frame = brgFrame(src, dst, brgProto(v6), brgIPPacket(v6, kind, sip, dip, 40000, uint16(a(8)), payload, f[4] == "bad"))
		case "arp":
			frame = brgFrame(src, dst, header.ARPProtocolNumber, brgARP(src, brgIPs[0][a(6)], brgIPs[0][a(7)]))
		case "short":
			frame = brgFrame(src, dst, brgProto(v6), payload[:min(len(payload), 10)])
		}
		t.inject(tcpip.NICID(brgPortNIC0+port), frame)
		return "ok"
	case "remote":
		// remote <v6> <dst ip> <sport> <dport> <len>
		v6 := a(1)
		body := brgIPPacket(v6, "udp", brgIPs[v6][4], brgIPs[v6][a(2)], uint16(a(3)), uint16(a(4)), brgPayload(a(5)), false)
		t.inject(brgRouterNIC, brgFrame(brgRemoteMAC, brgMAC(2, 0, 0, 0, 0, 0x90), brgProto(v6), body))
		return "ok"
	case "send":
		// send <v6> <dst ip> <dport> <len>
		v6 := a(1)
		var p strings.Reader
		p.Reset(string(brgPayload(a(4))))
		n, err := t.eps[v6].Write(&p, tcpip.WriteOptions{To: &tcpip.FullAddress{Addr: brgIPs[v6][a(2)], Port: uint16(a(3))}})
		return fmt.Sprintf("%d %s", n, coreErr(err))
	case "flags":
		changed, err := t.s.SetBridgePortFlags(tcpip.NICID(brgPortNIC0+a(1)), f[2] == "1", f[3] == "1", f[4] == "1", f[5] == "1")
		iso, hp, ok := t.s.BridgePortFlags(tcpip.NICID(brgPortNIC0 + a(1)))
		return fmt.Sprintf("%t %s %t/%t/%t", changed, coreErr(err), iso, hp, ok)
	case "mac":
		return coreErr(t.s.SetNICAddress(tcpip.NICID(brgPortNIC0+a(1)), brgMACs[a(2)]))
	case "attach":
		changed, err := t.s.EnsureNICCoordinator(tcpip.NICID(brgPortNIC0+a(1)), brgBridgeNIC)
		return fmt.Sprintf("%t %s", changed, coreErr(err))
	case "detach":
		changed, err := t.s.ClearNICCoordinator(tcpip.NICID(brgPortNIC0 + a(1)))
		return fmt.Sprintf("%t %s", changed, coreErr(err))
	case "nf":
		t.s.SetBridgeNetfilter(brgProto(a(1)), f[2] == "1")
		return fmt.Sprintf("%t/%t", t.s.BridgeNetfilter(header.IPv4ProtocolNumber), t.s.BridgeNetfilter(header.IPv6ProtocolNumber))
	case "table":
		// table <v6> <kind> <id> <spec>
		v6 := a(1) == 1
		t.s.IPTables().ForceReplaceTable(stack.TableID(a(3)), iptParseTable(f[4], v6), v6)
		return "ok"
	case "validate":
		isBridge, err := t.s.ValidateCoordinatorTarget(brgBridgeNIC)
		isBridge2, err2 := t.s.ValidateNICCoordinator(tcpip.NICID(brgPortNIC0+a(1)), brgBridgeNIC)
		return fmt.Sprintf("%t %s %t %s", isBridge, coreErr(err), isBridge2, coreErr(err2))
	case "rmbridge":
		t.gone = true
		return coreErr(t.s.RemoveNIC(brgBridgeNIC))
	}
	panic("unknown op " + f[0])
}

// run executes one operation line and records its effects.
func (t *brgWorld) run(op string) {
	fmt.Fprintf(t.w, "op %s\n", op)
	t.lines = t.lines[:0]
	res := t.exec(strings.Fields(op))
	fmt.Fprintf(t.w, " = %s\n", res)
	for _, id := range t.nics {
		for {
			pkt := t.links[id].Read()
			if pkt == nil {
				break
			}
			v := pkt.ToView()
			t.add(" out %d %x", id, v.AsSlice())
			v.Release()
			pkt.DecRef()
		}
	}
	for v6, ep := range t.eps {
		for {
			var b strings.Builder
			res, err := ep.Read(&b, tcpip.ReadOptions{NeedRemoteAddr: true})
			if err != nil {
				break
			}
			t.add(" rx%d %x %s:%d", v6, b.String(), res.RemoteAddr.Addr, res.RemoteAddr.Port)
		}
	}
	var fdb []string
	for _, m := range brgMACs[:4] {
		e := t.br.FindFDBEntry(m)
		fdb = append(fdb, fmt.Sprint(e.PortLinkAddress()))
	}
	t.add(" fdb %s", strings.Join(fdb, ","))
	for _, l := range t.lines {
		fmt.Fprintln(t.w, l)
	}
}

func goldenBridge(dir string) error {
	r := rand.New(rand.NewPCG(5150, 77))
	return createText(filepath.Join(dir, "bridge.txt"), func(w *bufio.Writer) {
		for sc := 0; sc < 10; sc++ {
			brgScenario(w, r, sc)
		}
	})
}

// brgPickFrame draws a frame from a port.
func brgPickFrame(r *rand.Rand) string {
	port := r.IntN(brgPorts)
	src := []int{0, 0, 1, 1, 2, 3, 4, 5, 11}[r.IntN(9)]
	dst := []int{0, 1, 2, 3, 4, 4, 5, 6, 9, 10, 11}[r.IntN(11)]
	kind := []string{"udp", "udp", "udp", "icmp", "arp", "bad", "short"}[r.IntN(7)]
	v6 := r.IntN(3) / 2
	ips := 6
	if v6 == 1 {
		ips = 5
	}
	sip := 1 + r.IntN(2)
	dip := []int{0, 1, 2, 3, 3, 4, r.IntN(ips)}[r.IntN(7)]
	if kind == "arp" {
		v6 = 0
		dip = r.IntN(3)
	}
	dport := []int{brgUDPPort, 80, 80, 9}[r.IntN(4)]
	return fmt.Sprintf("frame %d %d %d %s %d %d %d %d %d", port, src, dst, kind, v6, sip, dip, dport, r.IntN(40))
}

func brgScenario(w *bufio.Writer, r *rand.Rand, sc int) {
	fmt.Fprintf(w, "scenario %d\n", sc)
	t := newBrgWorld(w, uint64(sc))
	nOps := 120 + r.IntN(80)
	for k := 0; k < nOps; k++ {
		var op string
		switch c := r.IntN(100); {
		case c < 50:
			op = brgPickFrame(r)
		case c < 56:
			v6 := r.IntN(2)
			op = fmt.Sprintf("remote %d %d %d %d %d", v6, []int{1, 2, 0, 3}[r.IntN(4)], brgUDPPort, 40000, r.IntN(20))
		case c < 64:
			v6 := r.IntN(2)
			op = fmt.Sprintf("send %d %d %d %d", v6, []int{1, 2, 4, 3}[r.IntN(4)], []int{40000, 9}[r.IntN(2)], r.IntN(30))
		case c < 70:
			op = fmt.Sprintf("flags %d %d %d %d %d", r.IntN(brgPorts), r.IntN(2), r.IntN(2), r.IntN(2), r.IntN(2))
		case c < 73:
			op = fmt.Sprintf("mac %d %d", r.IntN(brgPorts), []int{5, 6, 7, 8, 3, 4}[r.IntN(6)])
		case c < 77:
			op = fmt.Sprintf("attach %d", r.IntN(brgPorts))
		case c < 80:
			op = fmt.Sprintf("detach %d", r.IntN(brgPorts))
		case c < 84:
			op = fmt.Sprintf("nf %d %d", r.IntN(2), r.IntN(3)/2^1)
		case c < 94:
			v6 := r.IntN(2)
			kind := []string{"dnatlocal", "dnathost", "dnatremote", "dnathost", "natdefault", "fwddrop"}[r.IntN(6)]
			id, spec := brgTable(v6, kind)
			op = fmt.Sprintf("table %d %s %d %s", v6, kind, id, spec)
		default:
			op = fmt.Sprintf("validate %d", r.IntN(brgPorts))
		}
		t.run(op)
	}
	if sc%3 == 2 {
		t.run("rmbridge")
		for k := 0; k < 4; k++ {
			t.run(brgPickFrame(r))
		}
		t.run("flags 0 1 1 0 0")
	}
	for _, ep := range t.eps {
		ep.Close()
	}
	t.s.Close()
	t.s.Wait()
	fmt.Fprintln(w, "end")
}
