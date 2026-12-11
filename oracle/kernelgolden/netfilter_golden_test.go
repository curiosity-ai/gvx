package kernelgolden

// netfilter_golden_test.go writes the golden data of
// pkg/sentry/socket/netfilter. It drives the iptables socket options of
// real netstack sockets in a real kernel whose root network namespace
// starts with netfilter.DefaultLinuxTables. Each table goes in through
// IPT_SO_SET_REPLACE or IP6T_SO_SET_REPLACE as bytes built here, comes back
// through GET_INFO and GET_ENTRIES, and then judges packets: packets run
// through the hooks directly ("check"), and real traffic goes through the
// channel NIC ("inject", "drain"). tests/Gvx.Tests/NetfilterGoldenTests.cs
// replays the script lines of the golden file.

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/socket/netfilter"
	"z.gfire.dev/gvx/pkg/sentry/socket/netstack"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/checksum"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/network/arp"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/icmp"
	"z.gfire.dev/gvx/pkg/tcpip/transport/raw"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
	"z.gfire.dev/gvx/pkg/tcpip/transport/udp"
)

// nfNetNS builds the network namespace of sockNetNS with the netfilter
// default tables. It returns the stack too.
func nfNetNS(t *testing.T, userNS *auth.UserNamespace) (*inet.Namespace, *stack.Stack, *channel.Endpoint) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol, arp.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
		HandleLocal:        true,
		RawFactory:         raw.EndpointFactory{},
		DefaultIPTables:    netfilter.DefaultLinuxTables,
	})
	sack := tcpip.TCPSACKEnabled(true)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		t.Fatalf("SACK: %v", err)
	}
	ttl := tcpip.DefaultTTLOption(netstack.DefaultTTL)
	if err := s.SetNetworkProtocolOption(ipv4.ProtocolNumber, &ttl); err != nil {
		t.Fatalf("TTL: %v", err)
	}
	if err := s.SetNetworkProtocolOption(ipv6.ProtocolNumber, &ttl); err != nil {
		t.Fatalf("TTL: %v", err)
	}
	if err := s.CreateNICWithOptions(1, loopback.New(), stack.NICOptions{Name: "lo"}); err != nil {
		t.Fatalf("lo: %v", err)
	}
	ch := channel.New(256, 1500, "\x02\x00\x00\x00\x00\x01")
	if err := s.CreateNICWithOptions(2, ch, stack.NICOptions{Name: "eth0"}); err != nil {
		t.Fatalf("eth0: %v", err)
	}
	for _, a := range []struct {
		nic  tcpip.NICID
		addr tcpip.ProtocolAddress
	}{
		{1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{127, 0, 0, 1}), PrefixLen: 8}}},
		{1, tcpip.ProtocolAddress{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom16([16]byte{15: 1}), PrefixLen: 128}}},
		{2, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), PrefixLen: 24}}},
	} {
		if err := s.AddProtocolAddress(a.nic, a.addr, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress: %v", err)
		}
	}
	lo4, _ := tcpip.NewSubnet(tcpip.AddrFrom4([4]byte{127, 0, 0, 0}), tcpip.MaskFromBytes([]byte{255, 0, 0, 0}))
	eth4, _ := tcpip.NewSubnet(tcpip.AddrFrom4([4]byte{10, 0, 0, 0}), tcpip.MaskFromBytes([]byte{255, 255, 255, 0}))
	s.SetRouteTable([]tcpip.Route{
		{Destination: lo4, NIC: 1},
		{Destination: tcpip.AddrFrom16([16]byte{15: 1}).WithPrefix().Subnet(), NIC: 1},
		{Destination: eth4, NIC: 2},
	})
	return inet.NewRootNamespace(netstack.NewStack(s, 1), nil, userNS), s, ch
}

// nfFixture adds the stack and the LOG sink to the socket fixture.
type nfFixture struct {
	*sockFixture
	s    *stack.Stack
	logs []string
}

// nfPacket builds a parsed packet as the IP layer leaves it for the hooks.
func nfPacket(v6 bool, nhl, thl int, b []byte) *stack.PacketBuffer {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	if v6 {
		pkt.NetworkProtocolNumber = header.IPv6ProtocolNumber
		pkt.TransportProtocolNumber = tcpip.TransportProtocolNumber(b[6])
	} else {
		pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
		pkt.TransportProtocolNumber = tcpip.TransportProtocolNumber(b[9])
	}
	if _, ok := pkt.NetworkHeader().Consume(nhl); !ok {
		panic("nhl")
	}
	if _, ok := pkt.TransportHeader().Consume(thl); !ok {
		panic("thl")
	}
	return pkt
}

// nfNormalize zeroes the IPv4 identification and header checksum, which
// depend on a random hash key.
func nfNormalize(b []byte) []byte {
	if len(b) >= 20 && b[0]>>4 == 4 {
		b[4], b[5], b[10], b[11] = 0, 0, 0, 0
	}
	return b
}

func (f *nfFixture) op(line string) {
	fs := strings.Fields(line)
	n := func(i int) int64 {
		v, err := strconv.ParseInt(fs[i], 0, 64)
		if err != nil {
			f.t.Fatalf("bad number %q in %q", fs[i], line)
		}
		return v
	}
	var out string
	switch fs[0] {
	case "iptdump", "getoptin":
		fmt.Fprintf(f.w, "> %s\n", line)
		f.run(1, func(t *kernel.Task) {
			_, s := f.sock(t, int(n(1)))
			if fs[0] == "getoptin" {
				// getoptin <fd> <level> <name> <len> <input hex>
				in, _ := hex.DecodeString(fs[5])
				t.CopyOutBytes(f.scratch, in)
				v, err := s.GetSockOpt(t, int(n(2)), int(n(3)), f.scratch, int(n(4)))
				if err != nil {
					out = sockErr(err)
					return
				}
				b := make([]byte, v.SizeBytes())
				v.MarshalBytes(b)
				out = hex.EncodeToString(b)
				return
			}
			// iptdump <fd> <v6> <table>: GET_INFO, then GET_ENTRIES with
			// the size GET_INFO reported.
			level := linux.SOL_IP
			if n(2) != 0 {
				level = linux.SOL_IPV6
			}
			var name [linux.XT_TABLE_MAXNAMELEN]byte
			if fs[3] != "-" {
				copy(name[:], fs[3])
			}
			t.CopyOutBytes(f.scratch, name[:])
			v, err := s.GetSockOpt(t, level, linux.IPT_SO_GET_INFO, f.scratch, linux.SizeOfIPTGetinfo)
			if err != nil {
				out = "info " + sockErr(err)
				return
			}
			info := make([]byte, v.SizeBytes())
			v.MarshalBytes(info)
			size := binary.LittleEndian.Uint32(info[80:])
			req := make([]byte, linux.SizeOfIPTGetEntries)
			copy(req, name[:])
			binary.LittleEndian.PutUint32(req[32:], size)
			t.CopyOutBytes(f.scratch, req)
			e, err := s.GetSockOpt(t, level, linux.IPT_SO_GET_ENTRIES, f.scratch, linux.SizeOfIPTGetEntries+int(size))
			if err != nil {
				out = "info " + hex.EncodeToString(info) + " entries " + sockErr(err)
				return
			}
			entries := make([]byte, e.SizeBytes())
			e.MarshalBytes(entries)
			out = "info " + hex.EncodeToString(info) + " entries " + hex.EncodeToString(entries)
		})
	case "check":
		// check <path> <v6> <nhl> <thl> <in> <out> <hex>
		fmt.Fprintf(f.w, "> %s\n", line)
		b, _ := hex.DecodeString(fs[7])
		pkt := nfPacket(n(2) != 0, int(n(3)), int(n(4)), b)
		inName, outName := fs[5], fs[6]
		if inName == "-" {
			inName = ""
		}
		if outName == "-" {
			outName = ""
		}
		it := f.s.IPTables()
		var res []string
		ok := true
		step := func(name string, fn func() bool) {
			if !ok {
				return
			}
			ok = fn()
			res = append(res, fmt.Sprintf("%s:%t:m=%d:cm=%d", name, ok, pkt.Mark, pkt.ConnMark()))
		}
		switch fs[1] {
		case "in":
			step("pre", func() bool { return it.CheckPrerouting(pkt, nil, inName) })
			step("input", func() bool { return it.CheckInput(pkt, inName) })
		case "fwd":
			step("pre", func() bool { return it.CheckPrerouting(pkt, nil, inName) })
			step("fwd", func() bool { return it.CheckForward(pkt, inName, outName) })
			step("post", func() bool { return it.CheckPostrouting(pkt, nil, nil, outName) })
		case "out":
			step("out", func() bool { return it.CheckOutput(pkt, nil, outName) })
			step("post", func() bool { return it.CheckPostrouting(pkt, nil, nil, outName) })
		default:
			f.t.Fatalf("bad path in %q", line)
		}
		pkt.DecRef()
		out = strings.Join(res, " ")
	case "inject":
		// inject <v6> <hex>: deliver an IP packet on eth0.
		fmt.Fprintf(f.w, "> %s\n", line)
		b, _ := hex.DecodeString(fs[2])
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
		proto := header.IPv4ProtocolNumber
		if n(1) != 0 {
			proto = header.IPv6ProtocolNumber
		}
		f.ch.InjectInbound(proto, pkt)
		pkt.DecRef()
		out = "ok"
	case "drain":
		// drain: the IPv4 packets eth0 sent, with the ID and checksum
		// zeroed. IPv6 router solicitations go out at random times; they are
		// skipped.
		fmt.Fprintf(f.w, "> %s\n", line)
		var res []string
		for {
			pkt := f.ch.Read()
			if pkt == nil {
				break
			}
			if pkt.NetworkProtocolNumber == header.IPv4ProtocolNumber {
				res = append(res, hex.EncodeToString(nfNormalize(pkt.ToView().AsSlice())))
			}
			pkt.DecRef()
		}
		out = strconv.Itoa(len(res))
		if len(res) > 0 {
			out += " " + strings.Join(res, " ")
		}
	case "logs":
		fmt.Fprintf(f.w, "> %s\n", line)
		out = strconv.Itoa(len(f.logs))
		for _, l := range f.logs {
			out += " | " + l
		}
		f.logs = nil
	default:
		f.sockOp(line)
		return
	}
	fmt.Fprintf(f.w, "= %s\n", out)
}

func TestGoldenNetfilter(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_NETFILTER")
	if dir == "" {
		t.Skip("GVX_GOLDEN_NETFILTER is not set")
	}
	file, err := os.Create(filepath.Join(dir, "netfilter.txt"))
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(file)
	var ch *channel.Endpoint
	var s *stack.Stack
	kf := newKernelFixtureOpts(t, w, kernelFixtureOpts{netns: func(userNS *auth.UserNamespace) *inet.Namespace {
		ns, st, c := nfNetNS(t, userNS)
		ch, s = c, st
		return ns
	}})
	f := &nfFixture{sockFixture: &sockFixture{kernelFixture: kf, ch: ch, ports: make(map[uint16]int)}, s: s}
	netfilter.SetStackLog(s, func(level int, line string) {
		f.logs = append(f.logs, fmt.Sprintf("%d %s", level, line))
	})
	defer netfilter.SetStackLog(s, nil)
	f.scratch = f.mmap(1)
	for _, line := range nfScript() {
		f.op(line)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

// ---- iptables blob builders ----

// Standard verdicts as iptables writes them.
const (
	nfAccept int32 = -linux.NF_ACCEPT - 1
	nfDrop   int32 = -linux.NF_DROP - 1
	nfReturn int32 = linux.NF_RETURN
)

// nfRule is one ipt_entry or ip6t_entry. jump names a rule index for a
// standard jump target (or -1); when it is set, target is ignored.
type nfRule struct {
	src, smask, dst, dmask []byte
	proto                  uint16
	in, out                string
	flags, inv             uint8
	matches                [][]byte
	target                 []byte
	jump                   int
	isGoto                 bool
}

func nfR(target []byte, matches ...[]byte) nfRule {
	return nfRule{target: target, matches: matches, jump: -1}
}

func (r nfRule) p(proto uint16) nfRule { r.proto = proto; return r }
func (r nfRule) srcIP(a, m []byte) nfRule {
	r.src, r.smask = a, m
	return r
}
func (r nfRule) dstIP(a, m []byte) nfRule {
	r.dst, r.dmask = a, m
	return r
}
func (r nfRule) iface(in, out string) nfRule {
	r.in, r.out = in, out
	return r
}
func (r nfRule) invert(inv uint8) nfRule { r.inv = inv; return r }
func (r nfRule) fl(flags uint8) nfRule   { r.flags = flags; return r }
func (r nfRule) to(rule int, isGoto bool) nfRule {
	r.jump, r.isGoto = rule, isGoto
	return r
}

func nfAlign(n int) int { return (n + 7) &^ 7 }

// nfMatch builds an xt_entry_match with the data padded to 8 bytes.
func nfMatch(name string, rev uint8, data []byte) []byte {
	size := nfAlign(linux.SizeOfXTEntryMatch + len(data))
	b := make([]byte, size)
	binary.LittleEndian.PutUint16(b, uint16(size))
	copy(b[2:31], name)
	b[31] = rev
	copy(b[32:], data)
	return b
}

// nfTarget builds an xt_entry_target with the data padded to 8 bytes.
func nfTarget(name string, rev uint8, data []byte) []byte {
	size := nfAlign(linux.SizeOfXTEntryTarget + len(data))
	b := make([]byte, size)
	binary.LittleEndian.PutUint16(b, uint16(size))
	copy(b[2:31], name)
	b[31] = rev
	copy(b[32:], data)
	return b
}

// nfTargetSized builds an xt_entry_target of exactly size bytes.
func nfTargetSized(name string, rev uint8, size int, data []byte) []byte {
	b := make([]byte, size)
	binary.LittleEndian.PutUint16(b, uint16(size))
	copy(b[2:31], name)
	b[31] = rev
	copy(b[32:], data)
	return b
}

func nfStd(verdict int32) []byte {
	d := make([]byte, 8)
	binary.LittleEndian.PutUint32(d, uint32(verdict))
	return nfTargetSized("", 0, linux.SizeOfXTStandardTarget, d)
}

func nfErr(name string) []byte {
	d := make([]byte, 32)
	copy(d, name)
	return nfTargetSized("ERROR", 0, linux.SizeOfXTErrorTarget, d)
}

func u16(v uint16) []byte { return binary.LittleEndian.AppendUint16(nil, v) }
func u32(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }
func be16(v uint16) []byte {
	return binary.BigEndian.AppendUint16(nil, v)
}
func cat(parts ...[]byte) []byte {
	var b []byte
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}
func zeros(n int) []byte { return make([]byte, n) }
func name(s string, n int) []byte {
	b := make([]byte, n)
	copy(b, s)
	return b
}

// nfBlob builds an ipt_replace or ip6t_replace. hooks and under hold rule
// indexes, or -1 for hooks the table does not have.
func nfBlob(v6 bool, table string, rules []nfRule, hooks, under [5]int) []byte {
	entrySize := linux.SizeOfIPTEntry
	if v6 {
		entrySize = linux.SizeOfIP6TEntry
	}
	// First pass: offsets.
	offsets := make([]int, len(rules)+1)
	sizes := make([]int, len(rules))
	for i, r := range rules {
		ms := 0
		for _, m := range r.matches {
			ms += len(m)
		}
		ts := len(r.target)
		if r.jump >= 0 {
			ts = linux.SizeOfXTStandardTarget
		}
		sizes[i] = entrySize + ms + ts
		offsets[i+1] = offsets[i] + sizes[i]
	}
	var body []byte
	for i, r := range rules {
		e := make([]byte, entrySize)
		var ipLen, tgtOff, nextOff int
		if v6 {
			copy(e[0:16], r.src)
			copy(e[16:32], r.dst)
			copy(e[32:48], r.smask)
			copy(e[48:64], r.dmask)
			copy(e[64:80], r.in)
			copy(e[80:96], r.out)
			if r.in != "" {
				copy(e[96:112], strings.Repeat("\xff", len(r.in)+1))
			}
			if r.out != "" {
				copy(e[112:128], strings.Repeat("\xff", len(r.out)+1))
			}
			binary.LittleEndian.PutUint16(e[128:], r.proto)
			flags := r.flags
			if r.proto != 0 {
				flags |= linux.IP6T_F_PROTO
			}
			if r.isGoto {
				flags |= linux.IP6T_F_GOTO
			}
			e[131] = flags
			e[132] = r.inv
			ipLen = 136
			tgtOff, nextOff = 140, 142
		} else {
			copy(e[0:4], r.src)
			copy(e[4:8], r.dst)
			copy(e[8:12], r.smask)
			copy(e[12:16], r.dmask)
			copy(e[16:32], r.in)
			copy(e[32:48], r.out)
			if r.in != "" {
				copy(e[48:64], strings.Repeat("\xff", len(r.in)+1))
			}
			if r.out != "" {
				copy(e[64:80], strings.Repeat("\xff", len(r.out)+1))
			}
			binary.LittleEndian.PutUint16(e[80:], r.proto)
			flags := r.flags
			if r.isGoto {
				flags |= 0x02
			}
			e[82] = flags
			e[83] = r.inv
			ipLen = 84
			tgtOff, nextOff = 88, 90
		}
		_ = ipLen
		ms := 0
		for _, m := range r.matches {
			ms += len(m)
		}
		binary.LittleEndian.PutUint16(e[tgtOff:], uint16(entrySize+ms))
		binary.LittleEndian.PutUint16(e[nextOff:], uint16(sizes[i]))
		body = append(body, e...)
		for _, m := range r.matches {
			body = append(body, m...)
		}
		if r.jump >= 0 {
			body = append(body, nfStd(int32(offsets[r.jump]))...)
		} else {
			body = append(body, r.target...)
		}
	}
	h := make([]byte, linux.SizeOfIPTReplace)
	copy(h[0:32], table)
	var valid uint32
	for i := 0; i < 5; i++ {
		if hooks[i] >= 0 {
			valid |= 1 << i
			binary.LittleEndian.PutUint32(h[44+4*i:], uint32(offsets[hooks[i]]))
			binary.LittleEndian.PutUint32(h[64+4*i:], uint32(offsets[under[i]]))
		}
	}
	binary.LittleEndian.PutUint32(h[32:], valid)
	binary.LittleEndian.PutUint32(h[36:], uint32(len(rules)))
	binary.LittleEndian.PutUint32(h[40:], uint32(len(body)))
	binary.LittleEndian.PutUint32(h[84:], uint32(len(rules)))
	return append(h, body...)
}

// ---- packet builders ----

var (
	nfA10_1  = []byte{10, 0, 0, 1}
	nfA10_2  = []byte{10, 0, 0, 2}
	nfA10_3  = []byte{10, 0, 0, 3}
	nfMask32 = []byte{255, 255, 255, 255}
	nfB6_1   = []byte{0: 0xfd, 15: 1}
	nfB6_2   = []byte{0: 0xfd, 15: 2}
	nfMask6  = []byte{255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255}
)

// nfV4 builds an IPv4 packet with a TCP, UDP, or ICMP header and payload.
func nfV4(proto uint8, src, dst []byte, sport, dport uint16, tcpFlags uint8, payload []byte) (b []byte, nhl, thl int) {
	switch proto {
	case 6:
		thl = header.TCPMinimumSize
	case 17:
		thl = header.UDPMinimumSize
	default:
		thl = header.ICMPv4MinimumSize
	}
	b = make([]byte, header.IPv4MinimumSize+thl+len(payload))
	ip := header.IPv4(b)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(b)),
		ID:          7,
		TTL:         64,
		Protocol:    proto,
		SrcAddr:     tcpip.AddrFrom4Slice(src),
		DstAddr:     tcpip.AddrFrom4Slice(dst),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	tr := b[header.IPv4MinimumSize:]
	copy(tr[thl:], payload)
	switch proto {
	case 6:
		header.TCP(tr).Encode(&header.TCPFields{SrcPort: sport, DstPort: dport, SeqNum: 1000, DataOffset: header.TCPMinimumSize, Flags: header.TCPFlags(tcpFlags), WindowSize: 4096})
		xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, tcpip.AddrFrom4Slice(src), tcpip.AddrFrom4Slice(dst), uint16(len(tr)))
		header.TCP(tr).SetChecksum(^checksum.Checksum(tr, xsum))
	case 17:
		header.UDP(tr).Encode(&header.UDPFields{SrcPort: sport, DstPort: dport, Length: uint16(len(tr))})
		xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, tcpip.AddrFrom4Slice(src), tcpip.AddrFrom4Slice(dst), uint16(len(tr)))
		header.UDP(tr).SetChecksum(^checksum.Checksum(tr, xsum))
	default:
		// ICMP: type in sport, code in dport, id 0x1234, seq 1.
		tr[0], tr[1] = byte(sport), byte(dport)
		binary.BigEndian.PutUint16(tr[4:], 0x1234)
		binary.BigEndian.PutUint16(tr[6:], 1)
		binary.BigEndian.PutUint16(tr[2:], ^checksum.Checksum(tr, 0))
	}
	return b, header.IPv4MinimumSize, thl
}

// nfV6 builds an IPv6 packet with a TCP, UDP, or ICMPv6 header and payload.
func nfV6(proto uint8, src, dst []byte, sport, dport uint16, tcpFlags uint8, payload []byte) (b []byte, nhl, thl int) {
	switch proto {
	case 6:
		thl = header.TCPMinimumSize
	case 17:
		thl = header.UDPMinimumSize
	default:
		thl = header.ICMPv6MinimumSize
	}
	b = make([]byte, header.IPv6MinimumSize+thl+len(payload))
	sa, da := tcpip.AddrFrom16Slice(src), tcpip.AddrFrom16Slice(dst)
	header.IPv6(b).Encode(&header.IPv6Fields{
		PayloadLength:     uint16(thl + len(payload)),
		TransportProtocol: tcpip.TransportProtocolNumber(proto),
		HopLimit:          64,
		SrcAddr:           sa,
		DstAddr:           da,
	})
	tr := b[header.IPv6MinimumSize:]
	copy(tr[thl:], payload)
	xsum := header.PseudoHeaderChecksum(tcpip.TransportProtocolNumber(proto), sa, da, uint16(len(tr)))
	switch proto {
	case 6:
		header.TCP(tr).Encode(&header.TCPFields{SrcPort: sport, DstPort: dport, SeqNum: 1000, DataOffset: header.TCPMinimumSize, Flags: header.TCPFlags(tcpFlags), WindowSize: 4096})
		header.TCP(tr).SetChecksum(^checksum.Checksum(tr, xsum))
	case 17:
		header.UDP(tr).Encode(&header.UDPFields{SrcPort: sport, DstPort: dport, Length: uint16(len(tr))})
		header.UDP(tr).SetChecksum(^checksum.Checksum(tr, xsum))
	default:
		tr[0], tr[1] = byte(sport), byte(dport)
		binary.BigEndian.PutUint16(tr[4:], 0x1234)
		binary.BigEndian.PutUint16(tr[6:], 1)
		binary.BigEndian.PutUint16(tr[2:], ^checksum.Checksum(tr, xsum))
	}
	return b, header.IPv6MinimumSize, thl
}

func nfCheck(path string, v6 bool, in, out string, b []byte, nhl, thl int) string {
	v := 0
	if v6 {
		v = 1
	}
	return fmt.Sprintf("check %s %d %d %d %s %s %s", path, v, nhl, thl, in, out, hex.EncodeToString(b))
}

func nfInject(v6 bool, b []byte) string {
	v := 0
	if v6 {
		v = 1
	}
	return fmt.Sprintf("inject %d %s", v, hex.EncodeToString(b))
}

func nfSet(fd int, v6 bool, blob []byte) string {
	level := linux.SOL_IP
	if v6 {
		level = linux.SOL_IPV6
	}
	return fmt.Sprintf("setopt %d %d %d %s", fd, level, linux.IPT_SO_SET_REPLACE, hex.EncodeToString(blob))
}

func nfRev(fd int, v6, target bool, ext string, rev uint8) string {
	level, opt := linux.SOL_IP, linux.IPT_SO_GET_REVISION_MATCH
	if target {
		opt = linux.IPT_SO_GET_REVISION_TARGET
	}
	if v6 {
		level, opt = linux.SOL_IPV6, linux.IP6T_SO_GET_REVISION_MATCH
		if target {
			opt = linux.IP6T_SO_GET_REVISION_TARGET
		}
	}
	b := make([]byte, linux.SizeOfXTGetRevision)
	copy(b, ext)
	b[29] = rev
	return fmt.Sprintf("getoptin %d %d %d %d %s", fd, level, opt, linux.SizeOfXTGetRevision, hex.EncodeToString(b))
}

// ---- extension payloads ----

func nfTCP(sp0, sp1, dp0, dp1 uint16, flagMask, flagCmp, inv uint8) []byte {
	return nfMatch("tcp", 0, cat(u16(sp0), u16(sp1), u16(dp0), u16(dp1), []byte{0, flagMask, flagCmp, inv}))
}

func nfUDP(sp0, sp1, dp0, dp1 uint16) []byte {
	return nfMatch("udp", 0, cat(u16(sp0), u16(sp1), u16(dp0), u16(dp1), []byte{0, 0}))
}

// nfNATv0 is an nf_nat_ipv4_multi_range_compat target body.
func nfNATv0(tname string, flags uint32, ip []byte, port uint16) []byte {
	return nfTargetSized(tname, 0, linux.SizeOfXTNATTargetV0, cat(u32(1), u32(flags), ip, ip, be16(port), be16(port)))
}

// nfNATv1 is an nf_nat_range target body (revision 1); v2 adds base_proto.
func nfNATv1(tname string, rev uint8, flags uint32, ip []byte, port uint16) []byte {
	a := name(string(ip), 16)
	body := cat(u32(flags), a, a, be16(port), be16(port))
	if rev == 2 {
		return nfTargetSized(tname, 2, linux.SizeOfXTNATTargetV2, cat(body, zeros(4)))
	}
	return nfTargetSized(tname, rev, linux.SizeOfXTNATTargetV1, body)
}

func nfLog(level uint8, prefix string) []byte {
	return nfTargetSized("LOG", 0, linux.SizeOfXTEntryTarget+32, cat([]byte{level, 0}, name(prefix, 30)))
}

// nfScript returns the operations. fd 0 is an IPv4 UDP socket, fd 1 an
// IPv6 UDP socket, fd 2 an IPv4 UDP socket bound to 10.0.0.2:5000, fd 3
// one bound to port 9000, fd 4 one bound to 10.0.0.2:6100 for sending.
func nfScript() []string {
	const (
		ipv4   = false
		ipv6v  = true
		hookNo = -1
	)
	none := [5]int{-1, -1, -1, -1, -1}
	_ = none
	var lines []string
	add := func(l ...string) { lines = append(lines, l...) }

	add("socket 2 2 0", "socket 10 2 0", "socket 2 2 0", "socket 2 2 0", "socket 2 2 0",
		"bind 2 in:10.0.0.2:5000", "bind 3 in:0.0.0.0:9000", "bind 4 in:10.0.0.2:6100")

	// The default tables, both families, and unknown ones.
	for _, tb := range []string{"filter", "nat", "mangle", "raw", "security", "-"} {
		add("iptdump 0 0 "+tb, "iptdump 1 1 "+tb)
	}
	// Short and mismatched GET_ENTRIES and GET_INFO requests.
	add("getoptin 0 0 64 80 66696c746572", "getoptin 0 0 65 40 "+hex.EncodeToString(name("filter", 40)),
		"getoptin 0 0 65 39 00", "getoptin 1 41 65 48 "+hex.EncodeToString(name("filter", 40)))

	// Revisions.
	for _, m := range []struct {
		ext string
		rev uint8
	}{{"tcp", 0}, {"tcp", 1}, {"udp", 0}, {"owner", 0}, {"owner", 1}, {"owner", 2}, {"multiport", 1}, {"conntrack", 3},
		{"conntrack", 4}, {"addrtype", 1}, {"set", 4}, {"recent", 1}, {"limit", 0}, {"icmp6", 0}, {"nosuch", 0}, {"mark", 1}} {
		add(nfRev(0, ipv4, false, m.ext, m.rev))
	}
	for _, tg := range []struct {
		ext string
		v6  bool
		rev uint8
	}{{"", false, 0}, {"ERROR", false, 0}, {"SNAT", false, 2}, {"SNAT", false, 3}, {"DNAT", true, 2}, {"REDIRECT", true, 0},
		{"REDIRECT", false, 1}, {"MASQUERADE", false, 0}, {"REJECT", true, 0}, {"CONNMARK", false, 2}, {"SET", true, 3},
		{"LOG", false, 0}, {"NFLOG", true, 0}, {"MARK", false, 2}, {"CT", false, 0}, {"nosuch", false, 0}} {
		fd := 0
		if tg.v6 {
			fd = 1
		}
		add(nfRev(fd, tg.v6, true, tg.ext, tg.rev))
	}

	// ---- IPv4 filter table ----
	// INPUT: 0..5, FORWARD: 6, OUTPUT: 7..9, MYCHAIN: 10..13, ERROR: 14.
	filter4 := []nfRule{
		nfR(nfStd(nfDrop), nfUDP(0, 0xffff, 5000, 5000)).p(17).srcIP(nfA10_1, nfMask32),
		nfR(nfLog(4, "ping "), nfMatch("icmp", 0, []byte{8, 0, 0xff, 0})).p(1),
		nfR(nil, nfMatch("comment", 0, name("jump to mychain", 256))).to(11, false),
		nfR(nfStd(nfDrop), nfTCP(0, 0xffff, 22, 22, 0x12, 0x02, 0)).p(6),
		nfR(nfStd(nfAccept)).iface("lo", ""),
		nfR(nfStd(nfAccept)),
		nfR(nfStd(nfDrop)),
		nfR(nfStd(nfDrop), nfMatch("owner", 0, cat(u32(0), u32(0), zeros(24), []byte{1, 0})), nfUDP(0, 0xffff, 6000, 6000)).p(17),
		nfR(nfStd(nfAccept), nfMatch("mark", 1, cat(u32(5), u32(0xff), zeros(4)))),
		nfR(nfStd(nfAccept)),
		nfR(nfErr("MYCHAIN")),
		nfR(nfStd(nfDrop), nfMatch("multiport", 1, cat([]byte{1, 3}, u16(7000), u16(7010), u16(7100), zeros(24), []byte{1, 0, 0}, zeros(12), []byte{0}))).p(17),
		nfR(nfStd(nfDrop), nfUDP(0, 0xffff, 7200, 7300)).p(17).srcIP(nfA10_3, nfMask32).invert(linux.IPT_INV_SRCIP),
		nfR(nfStd(nfReturn)),
		nfR(nfErr("ERROR")),
	}
	add(nfSet(0, ipv4, nfBlob(false, "filter", filter4, [5]int{-1, 0, 6, 7, -1}, [5]int{-1, 5, 6, 9, -1})))
	add("iptdump 0 0 filter")
	for _, c := range []struct {
		proto      uint8
		src        []byte
		sport, dpt uint16
		flags      uint8
		in         string
	}{
		{17, nfA10_1, 1234, 5000, 0, "eth0"},
		{17, nfA10_3, 1234, 5000, 0, "eth0"},
		{17, nfA10_3, 1234, 7005, 0, "eth0"},
		{17, nfA10_3, 1234, 7100, 0, "eth0"},
		{17, nfA10_3, 1234, 7250, 0, "eth0"},
		{17, nfA10_1, 1234, 7250, 0, "eth0"},
		{6, nfA10_1, 4000, 22, 0x02, "eth0"},
		{6, nfA10_1, 4000, 22, 0x12, "eth0"},
		{1, nfA10_1, 8, 0, 0, "eth0"},
		{1, nfA10_1, 0, 0, 0, "lo"},
	} {
		b, nhl, thl := nfV4(c.proto, c.src, nfA10_2, c.sport, c.dpt, c.flags, []byte("hello"))
		add(nfCheck("in", ipv4, c.in, "-", b, nhl, thl), "logs")
	}
	b, nhl, thl := nfV4(17, nfA10_2, nfA10_1, 1234, 6000, 0, nil)
	add(nfCheck("out", ipv4, "-", "eth0", b, nhl, thl), nfCheck("fwd", ipv4, "eth0", "eth0", b, nhl, thl))
	b, nhl, thl = nfV4(17, nfA10_2, nfA10_1, 1234, 6001, 0, nil)
	add(nfCheck("out", ipv4, "-", "eth0", b, nhl, thl))

	// Real traffic through eth0 with the filter table.
	b, _, _ = nfV4(17, nfA10_1, nfA10_2, 1234, 5000, 0, []byte("dropped"))
	add(nfInject(ipv4, b), "recv 2 0 64")
	b, _, _ = nfV4(17, nfA10_3, nfA10_2, 1234, 5000, 0, []byte("passed"))
	add(nfInject(ipv4, b), "recv 2 0 64")
	b, _, _ = nfV4(1, nfA10_1, nfA10_2, 8, 0, 0, []byte("ping"))
	add(nfInject(ipv4, b), "drain", "logs")
	add("send 4 0 6f776e6572 in:10.0.0.1:6000", "drain", "send 4 0 6f6b in:10.0.0.1:6001", "drain")

	// Mangle table: MARK, CONNMARK, connmark, conntrack, and statistic.
	// PREROUTING 0..2, INPUT 3..5, FORWARD 6, OUTPUT 7, POSTROUTING 8, ERROR 9.
	mangle4 := []nfRule{
		nfR(nfTargetSized("MARK", 2, linux.SizeOfXTMarkTarget, cat(u32(5), u32(0xff))), nfUDP(0, 0xffff, 8000, 8000)).p(17),
		nfR(nfTargetSized("CONNMARK", 2, linux.SizeOfXTEntryTarget+16, cat(u32(0), u32(0xffff), u32(0xffff), []byte{0, 0, 1, 0})), nfMatch("mark", 1, cat(u32(5), u32(0xff), zeros(4)))),
		nfR(nfStd(nfAccept)),
		nfR(nfStd(nfDrop), nfMatch("connmark", 1, cat(u32(5), u32(0xff), zeros(4))), nfMatch("conntrack", 3, cat(zeros(146), u16(1), u16(0), u16(linux.XT_CONNTRACK_STATE_ESTABLISHED), zeros(12)))),
		nfR(nfStd(nfDrop), nfMatch("statistic", 0, cat(u16(1), u16(0), u32(2), u32(0), u32(0), zeros(8)))).p(17).dstIP(nfA10_2, nfMask32).srcIP(nfA10_3, nfMask32),
		nfR(nfStd(nfAccept)),
		nfR(nfStd(nfAccept)),
		nfR(nfStd(nfAccept)),
		nfR(nfStd(nfAccept)),
		nfR(nfErr("ERROR")),
	}
	add(nfSet(0, ipv4, nfBlob(false, "mangle", mangle4, [5]int{0, 3, 6, 7, 8}, [5]int{2, 5, 6, 7, 8})))
	add("iptdump 0 0 mangle")
	for i := 0; i < 2; i++ {
		b, nhl, thl = nfV4(17, nfA10_1, nfA10_2, 1234, 8000, 0, nil)
		add(nfCheck("in", ipv4, "eth0", "-", b, nhl, thl))
	}
	for i := 0; i < 4; i++ {
		b, nhl, thl = nfV4(17, nfA10_3, nfA10_2, uint16(2000+i), 8001, 0, nil)
		add(nfCheck("in", ipv4, "eth0", "-", b, nhl, thl))
	}

	// Raw table: CT and NFLOG.
	raw4 := []nfRule{
		nfR(nfTargetSized("CT", 0, linux.SizeOfXTCTTargetInfoV0, cat(u16(0), u16(3)))),
		nfR(nfStd(nfAccept)),
		nfR(nfTargetSized("NFLOG", 0, linux.SizeOfXTEntryTarget+80, cat(u32(0), u32(0), u16(1), u16(0), name("nf", 64)))),
		nfR(nfStd(nfAccept)),
		nfR(nfErr("ERROR")),
	}
	add(nfSet(0, ipv4, nfBlob(false, "raw", raw4, [5]int{0, -1, -1, 2, -1}, [5]int{1, -1, -1, 3, -1})))
	add("iptdump 0 0 raw")

	// NAT table: DNAT revisions, REDIRECT, SNAT revisions, MASQUERADE.
	// PREROUTING 0..3, INPUT 4..5, OUTPUT 6..7, POSTROUTING 8..11, ERROR 12.
	nat4 := []nfRule{
		nfR(nfNATv0("DNAT", 3, []byte{10, 0, 0, 9}, 8080), nfTCP(0, 0xffff, 80, 80, 0, 0, 0)).p(6),
		nfR(nfNATv1("DNAT", 1, 3, []byte{10, 0, 0, 9}, 8081), nfTCP(0, 0xffff, 81, 81, 0, 0, 0)).p(6),
		nfR(nfTargetSized("REDIRECT", 0, linux.SizeOfXTRedirectTarget, cat(u32(1), u32(2), zeros(8), be16(9000), be16(9000))), nfUDP(0, 0xffff, 5555, 5555)).p(17),
		nfR(nfStd(nfAccept)),
		nfR(nfNATv1("SNAT", 1, 1, nfA10_2, 0)).p(6),
		nfR(nfStd(nfAccept)),
		nfR(nfNATv1("DNAT", 2, 2, []byte{127, 0, 0, 1}, 8082)).p(6).dstIP([]byte{10, 0, 0, 8}, nfMask32),
		nfR(nfStd(nfAccept)),
		nfR(nfNATv0("SNAT", 3, nfA10_2, 4000)).p(6).iface("", "eth0"),
		nfR(nfNATv1("SNAT", 2, 1, nfA10_2, 0)).p(17).dstIP([]byte{10, 0, 0, 7}, nfMask32),
		nfR(nfTargetSized("MASQUERADE", 0, linux.SizeOfXTNATTargetV0, cat(u32(1), u32(2), zeros(8), be16(1024), be16(2047)))).p(17).iface("", "eth0"),
		nfR(nfStd(nfAccept)),
		nfR(nfErr("ERROR")),
	}
	add(nfSet(0, ipv4, nfBlob(false, "nat", nat4, [5]int{0, 4, -1, 6, 8}, [5]int{3, 5, -1, 7, 11})))
	add("iptdump 0 0 nat")
	b, _, _ = nfV4(17, nfA10_1, nfA10_2, 1234, 5555, 0, []byte("redirected"))
	add(nfInject(ipv4, b), "recv 3 0 64")

	// Extensions: addrtype, physdev, rpfilter, recent, limit, goto.
	// INPUT 0..8, FORWARD 9, OUTPUT 10, CH 11..13, ERROR 14.
	recent := func(checkSet uint8, rev uint8) []byte {
		d := cat(u32(0), u32(0), []byte{checkSet, 0}, name("seen", 200), []byte{0, 0})
		if rev == 1 {
			d = cat(d, nfMask32, zeros(12))
		}
		return nfMatch("recent", rev, d)
	}
	ext4 := []nfRule{
		nfR(nfStd(nfAccept), nfMatch("addrtype", 1, cat(u16(linux.XT_ADDRTYPE_LOCAL), u16(0), u32(0)))).srcIP([]byte{127, 0, 0, 0}, []byte{255, 0, 0, 0}),
		nfR(nfStd(nfDrop), nfMatch("addrtype", 0, cat(u16(0), u16(linux.XT_ADDRTYPE_BROADCAST), u32(0), u32(0)))),
		nfR(nfStd(nfDrop), nfMatch("rpfilter", 0, []byte{0})).p(17).srcIP([]byte{192, 168, 9, 9}, nfMask32),
		nfR(nil, recent(2, 0)).p(17).to(4, false),
		nfR(nfStd(nfDrop), recent(1, 1)).p(6),
		nfR(nfStd(nfAccept), nfMatch("limit", 0, cat(u32(600000), u32(3), zeros(32)))).p(1),
		nfR(nfStd(nfDrop)).p(1),
		nfR(nil).p(17).srcIP(nfA10_3, nfMask32).to(12, true),
		nfR(nfStd(nfAccept)),
		nfR(nfStd(nfAccept), nfMatch("physdev", 0, cat(name("br0", 16), name("\xff\xff\xff\xff", 16), zeros(32), []byte{0, 1}))),
		nfR(nfStd(nfAccept)),
		nfR(nfErr("CH")),
		nfR(nfStd(nfDrop), nfUDP(0, 0xffff, 9999, 9999)).p(17),
		nfR(nfStd(nfReturn)),
		nfR(nfErr("ERROR")),
	}
	// Fix the forward policy rule index: rule 9 is a conditional physdev
	// rule, so FORWARD gets its own policy at 10 and OUTPUT shares it.
	add(nfSet(0, ipv4, nfBlob(false, "filter", ext4, [5]int{-1, 0, 9, 10, -1}, [5]int{-1, 8, 10, 10, -1})))
	add("iptdump 0 0 filter")
	for _, c := range []struct {
		proto  uint8
		src    []byte
		dst    []byte
		sp, dp uint16
		flags  uint8
	}{
		{17, []byte{127, 0, 0, 5}, nfA10_2, 1, 2, 0},
		{17, nfA10_1, []byte{10, 0, 0, 255}, 1, 2, 0},
		{17, nfA10_1, []byte{255, 255, 255, 255}, 1, 2, 0},
		{6, nfA10_1, nfA10_2, 3000, 80, 0x02},
		{17, nfA10_1, nfA10_2, 3000, 80, 0},
		{6, nfA10_1, nfA10_2, 3000, 80, 0x02},
		{6, []byte{10, 0, 0, 4}, nfA10_2, 3000, 80, 0x02},
		{1, nfA10_1, nfA10_2, 8, 0, 0},
		{1, nfA10_1, nfA10_2, 8, 0, 0},
		{1, nfA10_1, nfA10_2, 8, 0, 0},
		{1, nfA10_1, nfA10_2, 8, 0, 0},
		{17, nfA10_3, nfA10_2, 1, 9999, 0},
		{17, nfA10_3, nfA10_2, 1, 9998, 0},
	} {
		b, nhl, thl := nfV4(c.proto, c.src, c.dst, c.sp, c.dp, c.flags, nil)
		add(nfCheck("in", ipv4, "eth0", "-", b, nhl, thl))
	}
	// Rejected tables. Each blob is valid but for one defect.
	pol := func(extra ...nfRule) []nfRule {
		r := append([]nfRule{}, extra...)
		return append(r, nfR(nfStd(nfAccept)), nfR(nfStd(nfAccept)), nfR(nfStd(nfAccept)), nfR(nfErr("ERROR")))
	}
	k := 0
	hooks := func(extra int) ([5]int, [5]int) {
		return [5]int{-1, 0, extra + 1, extra + 2, -1}, [5]int{-1, extra, extra + 1, extra + 2, -1}
	}
	_ = k
	for _, bad := range []struct {
		table string
		rules []nfRule
	}{
		{"nosuch", pol()},
		{"filter", pol(nfR(nfNATv0("DNAT", 3, nfA10_1, 80)).p(6))},
		{"filter", pol(nfR(nfStd(nfDrop), nfMatch("nosuch", 0, zeros(8))))},
		{"filter", pol(nfR(nfStd(nfDrop), nfMatch("tcp", 0, cat(u16(0), u16(1), u16(0), u16(1), []byte{0, 0, 0, 0}))).p(17))},
		{"filter", pol(nfR(nfStd(nfDrop), nfMatch("multiport", 5, cat([]byte{1, 1}, u16(7000), zeros(28), zeros(16)))).p(17))},
		{"filter", pol(nfR(nfStd(-3)))},
		{"filter", pol(nfR(nfStd(nfDrop), nfMatch("physdev", 0, cat(zeros(32), name("br0", 16), name("\xff\xff\xff", 16), []byte{0, 2}))))},
		{"filter", pol(nfR(nfTargetSized("REJECT", 0, 40, u32(uint32(linux.IPT_TCP_RESET)))).p(17))},
		{"filter", pol(nfR(nfTargetSized("REJECT", 0, 40, u32(uint32(linux.IPT_ICMP_HOST_PROHIBITED)))))},
		{"filter", pol(nfR(nfStd(nfDrop), nfMatch("set", 1, []byte{0, 0, 1, 0, 0, 0, 0, 0})))},
		{"filter", pol(nfR(nfStd(nfDrop), nfMatch("recent", 0, cat(u32(0), u32(0), []byte{3, 0}, name("x", 200), []byte{0, 0}))))},
		{"filter", pol(nfR(nfTargetSized("LOG", 0, 64, cat([]byte{9, 0}, zeros(30)))))},
	} {
		h, u := hooks(len(bad.rules) - 4)
		add(nfSet(0, ipv4, nfBlob(false, bad.table, bad.rules, h, u)))
	}
	// A hook on a user chain, a loop, a user chain at the end, an
	// underflow that is not a policy, a jump to nowhere, and a DNAT in
	// INPUT of the nat table.
	add(nfSet(0, ipv4, nfBlob(false, "filter", []nfRule{
		nfR(nfErr("A")), nfR(nfStd(nfAccept)), nfR(nfStd(nfAccept)), nfR(nfStd(nfAccept)), nfR(nfErr("ERROR")),
	}, [5]int{-1, 0, 2, 3, -1}, [5]int{-1, 1, 2, 3, -1})))
	add(nfSet(0, ipv4, nfBlob(false, "filter", []nfRule{
		nfR(nil).to(5, false), nfR(nfStd(nfAccept)), nfR(nfStd(nfAccept)), nfR(nfStd(nfAccept)),
		nfR(nfErr("A")), nfR(nil).to(8, false), nfR(nfStd(nfReturn)),
		nfR(nfErr("B")), nfR(nil).to(5, false), nfR(nfStd(nfReturn)),
		nfR(nfErr("ERROR")),
	}, [5]int{-1, 0, 2, 3, -1}, [5]int{-1, 1, 2, 3, -1})))
	add(nfSet(0, ipv4, nfBlob(false, "filter", []nfRule{
		nfR(nfStd(nfAccept)), nfR(nfStd(nfAccept)), nfR(nfStd(nfAccept)), nfR(nfErr("A")),
	}, [5]int{-1, 0, 1, 2, -1}, [5]int{-1, 0, 1, 2, -1})))
	add(nfSet(0, ipv4, nfBlob(false, "filter", []nfRule{
		nfR(nfStd(nfAccept)).p(6), nfR(nfStd(nfAccept)), nfR(nfStd(nfAccept)), nfR(nfErr("ERROR")),
	}, [5]int{-1, 0, 1, 2, -1}, [5]int{-1, 0, 1, 2, -1})))
	add(nfSet(0, ipv4, nfBlob(false, "nat", []nfRule{
		nfR(nfStd(nfAccept)), nfR(nfNATv0("DNAT", 3, nfA10_1, 80)).p(6), nfR(nfStd(nfAccept)), nfR(nfStd(nfAccept)), nfR(nfStd(nfAccept)), nfR(nfErr("ERROR")),
	}, [5]int{0, 1, -1, 3, 4}, [5]int{0, 2, -1, 3, 4})))
	// physdev --physdev-out in OUTPUT needs bridged traffic.
	add(nfSet(0, ipv4, nfBlob(false, "filter", []nfRule{
		nfR(nfStd(nfAccept)), nfR(nfStd(nfAccept)),
		nfR(nfStd(nfDrop), nfMatch("physdev", 0, cat(zeros(32), name("br0", 16), name("\xff\xff\xff\xff", 16), []byte{0, 2}))),
		nfR(nfStd(nfAccept)), nfR(nfErr("ERROR")),
	}, [5]int{-1, 0, 1, 2, -1}, [5]int{-1, 0, 1, 3, -1})))
	// Too short for ipt_replace, and truncated entries.
	add("setopt 0 0 64 00")
	good := nfBlob(false, "filter", pol(), [5]int{-1, 0, 1, 2, -1}, [5]int{-1, 0, 1, 2, -1})
	add(nfSet(0, ipv4, good[:len(good)-8]))
	add("iptdump 0 0 filter")
	_ = hookNo

	// ---- IPv6 ----
	filter6 := []nfRule{
		nfR(nfStd(nfDrop), nfUDP(0, 0xffff, 5000, 5000)).p(17).srcIP(nfB6_1, nfMask6),
		nfR(nfLog(6, "v6 "), nfMatch("icmp6", 0, []byte{128, 0, 255, 0})).p(58),
		nfR(nfTargetSized("REJECT", 0, 40, u32(uint32(linux.IP6T_ICMP6_PORT_UNREACH))), nfUDP(0, 0xffff, 1, 1)).p(17).iface("", "eth9"),
		nfR(nfStd(nfAccept)),
		nfR(nfStd(nfAccept)),
		nfR(nfStd(nfDrop), nfTCP(0, 0xffff, 25, 25, 0, 0, linux.XT_TCP_INV_DSTPT)).p(6).dstIP(nfB6_1, nfMask6),
		nfR(nfStd(nfAccept)),
		nfR(nfErr("ERROR")),
	}
	// The REJECT rule is in INPUT with an OUTPUT interface; netstack keeps it.
	add(nfSet(1, ipv6v, nfBlob(true, "filter", filter6, [5]int{-1, 0, 4, 5, -1}, [5]int{-1, 3, 4, 6, -1})))
	add("iptdump 1 1 filter")
	for _, c := range []struct {
		proto  uint8
		src    []byte
		sp, dp uint16
	}{
		{17, nfB6_1, 1, 5000}, {17, []byte{0: 0xfd, 15: 3}, 1, 5000}, {58, nfB6_1, 128, 0}, {58, nfB6_1, 129, 0},
	} {
		b, nhl, thl := nfV6(c.proto, c.src, nfB6_2, c.sp, c.dp, 0, nil)
		add(nfCheck("in", ipv6v, "eth0", "-", b, nhl, thl), "logs")
	}
	for _, dp := range []uint16{25, 26} {
		b, nhl, thl := nfV6(6, nfB6_2, nfB6_1, 1, dp, 0x02, nil)
		add(nfCheck("out", ipv6v, "-", "eth0", b, nhl, thl))
	}

	nat6 := []nfRule{
		nfR(nfTargetSized("REDIRECT", 0, linux.SizeOfXTNATTargetV1, cat(u32(2), zeros(32), be16(9000), be16(9000)))).p(17),
		nfR(nfNATv1("DNAT", 2, 3, nfB6_1, 8080)).p(6),
		nfR(nfStd(nfAccept)),
		nfR(nfNATv1("SNAT", 1, 1, nfB6_2, 0)).p(6),
		nfR(nfStd(nfAccept)),
		nfR(nfNATv1("DNAT", 1, 3, nfB6_1, 8081)).p(6),
		nfR(nfStd(nfAccept)),
		nfR(nfTargetSized("MASQUERADE", 0, linux.SizeOfXTNATTargetV1, cat(u32(2), zeros(32), be16(1000), be16(1999)))).p(17),
		nfR(nfNATv1("SNAT", 2, 3, nfB6_2, 4000)).p(6),
		nfR(nfStd(nfAccept)),
		nfR(nfErr("ERROR")),
	}
	add(nfSet(1, ipv6v, nfBlob(true, "nat", nat6, [5]int{0, 3, -1, 5, 7}, [5]int{2, 4, -1, 6, 9})))
	add("iptdump 1 1 nat")
	// IPv6 rules through the IPv4 option, and the reverse.
	add(nfSet(0, ipv4, nfBlob(true, "filter", pol(), [5]int{-1, 0, 1, 2, -1}, [5]int{-1, 0, 1, 2, -1})))

	// ---- SO_IP_SET ----
	add("getoptin 0 0 83 8 0001000000000000", "getoptin 0 0 83 2 0000",
		"getoptin 0 0 83 40 06000000070000006e6f6e65"+strings.Repeat("00", 28),
		"getoptin 0 0 83 40 0700000007000000"+"0000"+strings.Repeat("00", 30),
		"getoptin 0 0 83 40 0700000007000000"+"2c01"+strings.Repeat("00", 30),
		"getoptin 0 0 83 44 08000000070000000000000061"+strings.Repeat("00", 31),
		"getoptin 0 0 83 8 0600000005000000", "getoptin 0 0 83 8 0900000007000000")

	// Back to the default policies.
	add(nfSet(0, ipv4, good), "iptdump 0 0 filter")
	return lines
}
