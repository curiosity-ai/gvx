package main

// Golden data for pkg/tcpip/stack stage (d): iptables tables, chains, rules,
// matchers, targets (NAT included), and the connection tracker. Each
// scenario builds a real Go Stack with two NICs, replaces tables with random
// rule sets, and runs packets built with the header package through the
// hooks in the order the IP layer calls them. It records verdicts, rewritten
// bytes, connection info, and conntrack table state. The C# replay is
// tests/Gvx.Tests/IPTablesTests.cs.
//
// Tables travel as text (iptEncodeTable); both sides build them with the
// same parser, so the C# test checks the rule engine, not the generator.

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/checksum"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

func init() { registerGolden("iptables", goldenIPTables) }

func goldenIPTables(dir string) error {
	steps := []struct {
		file string
		fn   func(w *bufio.Writer, r *rand.Rand)
	}{
		{"check.txt", goldenIPTablesCheck},
		{"gro.txt", goldenGRO},
	}
	for i, s := range steps {
		r := rand.New(rand.NewPCG(uint64(700+i), 29))
		if err := createText(filepath.Join(dir, s.file), func(w *bufio.Writer) { s.fn(w, r) }); err != nil {
			return err
		}
	}
	return nil
}

// ---- network protocol with a chosen number, for routes and addresses ----

type iptNetProto struct {
	tnProtocol
	num tcpip.NetworkProtocolNumber
}

func (p *iptNetProto) Number() tcpip.NetworkProtocolNumber { return p.num }
func (p *iptNetProto) NewEndpoint(nic stack.NetworkInterface, d stack.TransportDispatcher) stack.NetworkEndpoint {
	e := &iptNetEP{tnEndpoint: tnEndpoint{nic: nic, disp: d}, num: p.num}
	e.AddressableEndpointState.Init(e, stack.AddressableEndpointStateOptions{HiddenWhileDisabled: false})
	return e
}

type iptNetEP struct {
	tnEndpoint
	num tcpip.NetworkProtocolNumber
}

func (e *iptNetEP) NetworkProtocolNumber() tcpip.NetworkProtocolNumber { return e.num }

// ---- test matchers and targets ----

// iptLog collects what LOG-style targets saw for the current packet.
var iptLog []string

type iptPortMatcher struct{ lo, hi uint16 }

func (m *iptPortMatcher) Match(_ stack.Hook, pkt *stack.PacketBuffer, _, _ string) (bool, bool) {
	th := pkt.TransportHeader().Slice()
	var port uint16
	switch pkt.TransportProtocolNumber {
	case header.TCPProtocolNumber:
		if len(th) < header.TCPMinimumSize {
			return false, true
		}
		port = header.TCP(th).DestinationPort()
	case header.UDPProtocolNumber:
		if len(th) < header.UDPMinimumSize {
			return false, true
		}
		port = header.UDP(th).DestinationPort()
	default:
		return false, false
	}
	return m.lo <= port && port <= m.hi, false
}

type iptHotdropMatcher struct{ n int }

func (m *iptHotdropMatcher) Match(_ stack.Hook, pkt *stack.PacketBuffer, _, _ string) (bool, bool) {
	if pkt.Data().Size() == m.n {
		return false, true
	}
	return true, false
}

type iptStateMatcher struct{ state stack.ConnTrackState }

func (m *iptStateMatcher) Match(_ stack.Hook, pkt *stack.PacketBuffer, _, _ string) (bool, bool) {
	var info stack.ConnTrackInfo
	if !pkt.FillConnTrackInfo(stack.ConnTrackInfoOpts{FillState: true, UseReplyDir: pkt.IsReplyPacket()}, &info) {
		return false, false
	}
	return info.State == m.state, false
}

type iptReplyMatcher struct{}

func (*iptReplyMatcher) Match(_ stack.Hook, pkt *stack.PacketBuffer, _, _ string) (bool, bool) {
	return pkt.IsReplyPacket(), false
}

type iptJumpTarget struct {
	to     int
	isGoto bool
}

func (t *iptJumpTarget) Action(*stack.PacketBuffer, stack.Hook, *stack.Route, stack.AddressableEndpoint) (stack.RuleVerdict, int) {
	if t.isGoto {
		return stack.RuleGoto, t.to
	}
	return stack.RuleJump, t.to
}

type iptContinueTarget struct{}

func (*iptContinueTarget) Action(*stack.PacketBuffer, stack.Hook, *stack.Route, stack.AddressableEndpoint) (stack.RuleVerdict, int) {
	return stack.RuleContinue, 0
}

type iptLogTarget struct{ tag string }

func (t *iptLogTarget) Action(*stack.PacketBuffer, stack.Hook, *stack.Route, stack.AddressableEndpoint) (stack.RuleVerdict, int) {
	panic("ActionOnInterfaces must run instead")
}

func (t *iptLogTarget) ActionOnInterfaces(_ *stack.PacketBuffer, hook stack.Hook, _ *stack.Route, _ stack.AddressableEndpoint, in, out string) (stack.RuleVerdict, int) {
	iptLog = append(iptLog, fmt.Sprintf("%s:%d:%s:%s", t.tag, hook, in, out))
	return stack.RuleContinue, 0
}

type iptMarkTarget struct{ mark uint32 }

func (t *iptMarkTarget) Action(pkt *stack.PacketBuffer, _ stack.Hook, _ *stack.Route, _ stack.AddressableEndpoint) (stack.RuleVerdict, int) {
	pkt.SetConnMark(pkt.ConnMark() + t.mark)
	return stack.RuleContinue, 0
}

// ---- table text format ----
//
// table := rules "|" builtin "|" underflow
// rules := rule (";" rule)*      builtin, underflow := 5 ints joined by "."
// rule  := filter "~" matchers "~" target
// filter := cp.proto.dst.dstmask.dinv.src.srcmask.sinv.in.ininv.out.outinv
//           (addresses in hex, names or "-", bools as 0/1)
// matchers := "-" or m ("," m)*: p<lo>/<hi>, h<n>, s<state>, r
// target: A D E R C J<n> G<n> U<name> L<tag> K<mark> T<zone>
//         N<addr>/<port>/<ca>/<cp> S<addr>/<port>/<ca>/<cp> X<port> M<start>/<size>

func iptB(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func iptName(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func iptAddrHex(a tcpip.Address) string {
	if a.Len() == 0 {
		return "-"
	}
	return hex.EncodeToString(a.AsSlice())
}

func iptParseAddr(s string) tcpip.Address {
	if s == "-" {
		return tcpip.Address{}
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return tcpip.AddrFromSlice(b)
}

func iptAtoi(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		panic(err)
	}
	return n
}

func iptParseTable(spec string, v6 bool) stack.Table {
	proto := header.IPv4ProtocolNumber
	if v6 {
		proto = header.IPv6ProtocolNumber
	}
	parts := strings.Split(spec, "|")
	var t stack.Table
	t.Rules = []stack.Rule{}
	for _, rs := range strings.Split(parts[0], ";") {
		rp := strings.Split(rs, "~")
		f := strings.Split(rp[0], ".")
		var rule stack.Rule
		rule.Filter = stack.IPHeaderFilter{
			CheckProtocol: f[0] == "1", Protocol: tcpip.TransportProtocolNumber(iptAtoi(f[1])),
			Dst: iptParseAddr(f[2]), DstMask: iptParseAddr(f[3]), DstInvert: f[4] == "1",
			Src: iptParseAddr(f[5]), SrcMask: iptParseAddr(f[6]), SrcInvert: f[7] == "1",
		}
		if f[8] != "-" {
			rule.Filter.InputInterface = f[8]
		}
		rule.Filter.InputInterfaceInvert = f[9] == "1"
		if f[10] != "-" {
			rule.Filter.OutputInterface = f[10]
		}
		rule.Filter.OutputInterfaceInvert = f[11] == "1"
		if rp[1] != "-" {
			for _, m := range strings.Split(rp[1], ",") {
				switch m[0] {
				case 'p':
					lh := strings.Split(m[1:], "/")
					rule.Matchers = append(rule.Matchers, &iptPortMatcher{uint16(iptAtoi(lh[0])), uint16(iptAtoi(lh[1]))})
				case 'h':
					rule.Matchers = append(rule.Matchers, &iptHotdropMatcher{iptAtoi(m[1:])})
				case 's':
					rule.Matchers = append(rule.Matchers, &iptStateMatcher{stack.ConnTrackState(iptAtoi(m[1:]))})
				case 'r':
					rule.Matchers = append(rule.Matchers, &iptReplyMatcher{})
				}
			}
		}
		ts := rp[2]
		arg := ts[1:]
		args := strings.Split(arg, "/")
		switch ts[0] {
		case 'A':
			rule.Target = &stack.AcceptTarget{NetworkProtocol: proto}
		case 'D':
			rule.Target = &stack.DropTarget{NetworkProtocol: proto}
		case 'E':
			rule.Target = &stack.ErrorTarget{NetworkProtocol: proto}
		case 'R':
			rule.Target = &stack.ReturnTarget{NetworkProtocol: proto}
		case 'C':
			rule.Target = &iptContinueTarget{}
		case 'J':
			rule.Target = &iptJumpTarget{to: iptAtoi(arg)}
		case 'G':
			rule.Target = &iptJumpTarget{to: iptAtoi(arg), isGoto: true}
		case 'U':
			rule.Target = &stack.UserChainTarget{Name: arg, NetworkProtocol: proto}
		case 'L':
			rule.Target = &iptLogTarget{tag: arg}
		case 'K':
			rule.Target = &iptMarkTarget{mark: uint32(iptAtoi(arg))}
		case 'T':
			rule.Target = &stack.CTTarget{NetworkProtocol: proto, Zone: uint16(iptAtoi(arg))}
		case 'N':
			rule.Target = &stack.DNATTarget{Addr: iptParseAddr(args[0]), Port: uint16(iptAtoi(args[1])), NetworkProtocol: proto, ChangeAddress: args[2] == "1", ChangePort: args[3] == "1"}
		case 'S':
			rule.Target = &stack.SNATTarget{Addr: iptParseAddr(args[0]), Port: uint16(iptAtoi(args[1])), NetworkProtocol: proto, ChangeAddress: args[2] == "1", ChangePort: args[3] == "1"}
		case 'X':
			rule.Target = &stack.RedirectTarget{Port: uint16(iptAtoi(arg)), NetworkProtocol: proto}
		case 'M':
			rule.Target = &stack.MasqueradeTarget{NetworkProtocol: proto, Ports: stack.PortOrIdentRange{Start: uint16(iptAtoi(args[0])), Size: uint32(iptAtoi(args[1]))}}
		default:
			panic(ts)
		}
		t.Rules = append(t.Rules, rule)
	}
	for i, s := range strings.Split(parts[1], ".") {
		t.BuiltinChains[i] = iptAtoi(s)
	}
	for i, s := range strings.Split(parts[2], ".") {
		t.Underflows[i] = iptAtoi(s)
	}
	return t
}

// ---- random tables ----

type iptAddrs struct {
	v6      bool
	locals  []tcpip.Address // nic1, nic2
	remotes []tcpip.Address
	any     tcpip.Address
}

var iptV4 = iptAddrs{
	locals: []tcpip.Address{tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), tcpip.AddrFrom4([4]byte{192, 168, 1, 1})},
	remotes: []tcpip.Address{tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), tcpip.AddrFrom4([4]byte{10, 0, 0, 3}), tcpip.AddrFrom4([4]byte{192, 168, 1, 7}),
		tcpip.AddrFrom4([4]byte{8, 8, 8, 8}), tcpip.AddrFrom4([4]byte{1, 2, 3, 4})},
	any: tcpip.AddrFrom4([4]byte{}),
}

func iptV6Addr(prefix uint16, last byte) tcpip.Address {
	var b [16]byte
	b[0], b[1] = byte(prefix>>8), byte(prefix)
	b[15] = last
	return tcpip.AddrFrom16(b)
}

var iptV6 = iptAddrs{
	v6:      true,
	locals:  []tcpip.Address{iptV6Addr(0xfd00, 1), iptV6Addr(0xfd01, 1)},
	remotes: []tcpip.Address{iptV6Addr(0xfd00, 2), iptV6Addr(0xfd00, 3), iptV6Addr(0xfd01, 7), iptV6Addr(0x2001, 8), iptV6Addr(0x2001, 9)},
	any:     tcpip.AddrFrom16([16]byte{}),
}

func (a *iptAddrs) all() []tcpip.Address {
	return append(append([]tcpip.Address{}, a.locals...), a.remotes...)
}

func iptMask(n, bits int) tcpip.Address {
	b := make([]byte, bits/8)
	for i := 0; i < n; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	return tcpip.AddrFromSlice(b)
}

func iptRandFilter(r *rand.Rand, a *iptAddrs) string {
	bits := 32
	if a.v6 {
		bits = 128
	}
	cp, proto := "0", 0
	if r.IntN(4) == 0 {
		cp = "1"
		proto = []int{6, 17, 1, 58, 6}[r.IntN(5)]
	}
	addr := func() (string, string, string) {
		if r.IntN(3) != 0 {
			return iptAddrHex(a.any), iptAddrHex(a.any), "0"
		}
		all := a.all()
		ad := all[r.IntN(len(all))]
		n := []int{bits, bits, 8, 16, 24}[r.IntN(5)]
		m := iptMask(n, bits)
		masked := make([]byte, len(ad.AsSlice()))
		for i, x := range ad.AsSlice() {
			masked[i] = x & m.AsSlice()[i]
		}
		return hex.EncodeToString(masked), iptAddrHex(m), iptB(r.IntN(4) == 0)
	}
	d, dm, di := addr()
	s, sm, si := addr()
	names := []string{"-", "-", "-", "eth0", "eth1", "eth+", "lo"}
	in, out := names[r.IntN(len(names))], names[r.IntN(len(names))]
	return fmt.Sprintf("%s.%d.%s.%s.%s.%s.%s.%s.%s.%s.%s.%s", cp, proto, d, dm, di, s, sm, si, in, iptB(r.IntN(4) == 0), out, iptB(r.IntN(4) == 0))
}

func iptEmptyFilter(a *iptAddrs) string {
	z := iptAddrHex(a.any)
	return fmt.Sprintf("0.0.%s.%s.0.%s.%s.0.-.0.-.0", z, z, z, z)
}

func iptRandMatchers(r *rand.Rand) string {
	if r.IntN(2) == 0 {
		return "-"
	}
	var ms []string
	for n := 1 + r.IntN(2); n > 0; n-- {
		switch r.IntN(5) {
		case 0, 1:
			lo := []int{22, 80, 443, 1000}[r.IntN(4)]
			ms = append(ms, fmt.Sprintf("p%d/%d", lo, lo+r.IntN(3)*500))
		case 2:
			ms = append(ms, fmt.Sprintf("h%d", r.IntN(6)))
		case 3:
			ms = append(ms, fmt.Sprintf("s%d", []int{-1, 0, 2, 3}[r.IntN(4)]))
		default:
			ms = append(ms, "r")
		}
	}
	return strings.Join(ms, ",")
}

func iptRandNATTarget(r *rand.Rand, a *iptAddrs, hook int) string {
	all := a.all()
	ad := func() string {
		if r.IntN(6) == 0 {
			return "-"
		}
		return iptAddrHex(all[r.IntN(len(all))])
	}
	port := func() int { return []int{0, 80, 8080, 5000, 1}[r.IntN(5)] }
	// Mostly targets valid for the hook, sometimes any (logged and dropped).
	kind := r.IntN(4)
	if r.IntN(8) != 0 {
		switch hook {
		case int(stack.Prerouting), int(stack.Output):
			kind = []int{0, 2}[r.IntN(2)]
		case int(stack.Input):
			kind = 1
		case int(stack.Postrouting):
			kind = []int{1, 3}[r.IntN(2)]
		}
	}
	switch kind {
	case 0:
		return fmt.Sprintf("N%s/%d/%s/%s", ad(), port(), iptB(r.IntN(5) != 0), iptB(r.IntN(3) != 0))
	case 1:
		return fmt.Sprintf("S%s/%d/%s/%s", ad(), port(), iptB(r.IntN(5) != 0), iptB(r.IntN(3) != 0))
	case 2:
		return fmt.Sprintf("X%d", port())
	default:
		if r.IntN(2) == 0 {
			return "M0/0"
		}
		start := []int{0, 1024, 40000, 65000}[r.IntN(4)]
		return fmt.Sprintf("M%d/%d", start, 1+r.IntN(3)*[]int{1, 7, 300}[r.IntN(3)])
	}
}

var iptTableHooks = [][]int{
	stack.NATID:    {0, 1, 3, 4},
	stack.MangleID: {0, 1, 2, 3, 4},
	stack.FilterID: {1, 2, 3},
	stack.RawID:    {0, 3},
}

func iptRandTable(r *rand.Rand, a *iptAddrs, id stack.TableID) string {
	var rules []string
	builtin := []int{-1, -1, -1, -1, -1}
	under := []int{-1, -1, -1, -1, -1}
	// User chain starts are known only after the builtin chains; jumps are
	// patched afterwards.
	type jump struct {
		rule  int
		chain int
		isGo  bool
	}
	var jumps []jump
	nUser := r.IntN(3)
	addRule := func(hook int, inUser bool) {
		f := iptRandFilter(r, a)
		m := iptRandMatchers(r)
		var t string
		switch k := r.IntN(12); {
		case id == stack.NATID && k < 5:
			t = iptRandNATTarget(r, a, hook)
		case k < 2:
			t = "A"
		case k < 4:
			t = "D"
		case k < 5:
			t = "R"
		case k < 6:
			t = "C"
		case k < 7:
			t = fmt.Sprintf("L%d", r.IntN(10))
		case k < 8:
			t = fmt.Sprintf("K%d", 1+r.IntN(3))
		case k < 9 && id == stack.RawID:
			t = fmt.Sprintf("T%d", r.IntN(3))
		case k < 11 && nUser > 0:
			jumps = append(jumps, jump{len(rules), r.IntN(nUser), r.IntN(3) == 0})
			t = "J?"
		default:
			t = []string{"A", "D", "C"}[r.IntN(3)]
		}
		rules = append(rules, f+"~"+m+"~"+t)
	}
	for _, h := range iptTableHooks[id] {
		builtin[h] = len(rules)
		for n := r.IntN(4); n > 0; n-- {
			addRule(h, false)
		}
		under[h] = len(rules)
		policy := "A"
		if r.IntN(4) == 0 {
			policy = "D"
		}
		rules = append(rules, iptEmptyFilter(a)+"~-~"+policy)
	}
	var starts []int
	for u := 0; u < nUser; u++ {
		rules = append(rules, iptEmptyFilter(a)+"~-~U"+fmt.Sprintf("chain%d", u))
		starts = append(starts, len(rules))
		for n := r.IntN(4); n > 0; n-- {
			addRule(int(stack.Output), true)
		}
		rules = append(rules, iptEmptyFilter(a)+"~-~R")
	}
	rules = append(rules, iptEmptyFilter(a)+"~-~E")
	for _, j := range jumps {
		c := "J"
		if j.isGo {
			c = "G"
		}
		rules[j.rule] = strings.Replace(rules[j.rule], "~J?", fmt.Sprintf("~%s%d", c, starts[j.chain]), 1)
	}
	join := func(xs []int) string {
		var s []string
		for _, x := range xs {
			s = append(s, strconv.Itoa(x))
		}
		return strings.Join(s, ".")
	}
	return strings.Join(rules, ";") + "|" + join(builtin) + "|" + join(under)
}

// iptDefaultSpec encodes the default table of id, so a replace with it is a no-op.
func iptDefaultSpec(a *iptAddrs, id stack.TableID) string {
	var rules []string
	z := iptEmptyFilter(a)
	builtin := []string{"-1", "-1", "-1", "-1", "-1"}
	for i, h := range iptTableHooks[id] {
		rules = append(rules, z+"~-~A")
		builtin[h] = strconv.Itoa(i)
	}
	rules = append(rules, z+"~-~E")
	b := strings.Join(builtin, ".")
	return strings.Join(rules, ";") + "|" + b + "|" + b
}

// ---- packets ----

type iptFlow struct {
	v6         bool
	proto      tcpip.TransportProtocolNumber
	src, dst   tcpip.Address
	sport      uint16
	dport      uint16
	icmpType   uint8
	tcpFlags   header.TCPFlags
	seq, ack   uint32
	payload    []byte
	badCsum    bool
	embed      []byte // the packet an ICMP error carries
	tcpOptions bool
}

func iptChecksum(proto tcpip.TransportProtocolNumber, src, dst tcpip.Address, b []byte) uint16 {
	x := header.PseudoHeaderChecksum(proto, src, dst, uint16(len(b)))
	return ^checksum.Checksum(b, x)
}

// iptBuild returns the packet bytes, the network header length, and the
// transport header length.
func iptBuild(f *iptFlow) ([]byte, int, int) {
	var trans []byte
	switch f.proto {
	case header.TCPProtocolNumber:
		hl := header.TCPMinimumSize
		if f.tcpOptions {
			hl += 4
		}
		trans = make([]byte, hl+len(f.payload))
		header.TCP(trans).Encode(&header.TCPFields{SrcPort: f.sport, DstPort: f.dport, SeqNum: f.seq, AckNum: f.ack, DataOffset: uint8(hl), Flags: f.tcpFlags, WindowSize: 1000 + f.sport%7})
		if f.tcpOptions {
			copy(trans[20:], []byte{1, 1, 1, 0})
		}
		copy(trans[hl:], f.payload)
		header.TCP(trans).SetChecksum(iptChecksum(f.proto, f.src, f.dst, trans))
	case header.UDPProtocolNumber:
		trans = make([]byte, header.UDPMinimumSize+len(f.payload))
		header.UDP(trans).Encode(&header.UDPFields{SrcPort: f.sport, DstPort: f.dport, Length: uint16(len(trans))})
		copy(trans[8:], f.payload)
		header.UDP(trans).SetChecksum(iptChecksum(f.proto, f.src, f.dst, trans))
	case header.ICMPv4ProtocolNumber:
		body := f.payload
		if f.embed != nil {
			body = f.embed
		}
		trans = make([]byte, header.ICMPv4MinimumSize+len(body))
		icmp := header.ICMPv4(trans)
		icmp.SetType(header.ICMPv4Type(f.icmpType))
		if f.embed == nil {
			icmp.SetIdent(f.sport)
			icmp.SetSequence(f.dport)
		}
		copy(trans[8:], body)
		icmp.SetChecksum(^checksum.Checksum(trans, 0))
	case header.ICMPv6ProtocolNumber:
		body := f.payload
		if f.embed != nil {
			body = f.embed
		}
		trans = make([]byte, header.ICMPv6MinimumSize+len(body))
		icmp := header.ICMPv6(trans)
		icmp.SetType(header.ICMPv6Type(f.icmpType))
		if f.embed == nil {
			icmp.SetIdent(f.sport)
			icmp.SetSequence(f.dport)
		}
		copy(trans[8:], body)
		icmp.SetChecksum(iptChecksum(f.proto, f.src, f.dst, trans))
	}
	if f.badCsum && len(trans) > 0 {
		trans[len(trans)-1] ^= 0x5a
	}
	thl := len(trans) - len(f.payload)
	if f.embed != nil {
		thl = 8
	}
	if f.v6 {
		b := make([]byte, header.IPv6MinimumSize+len(trans))
		header.IPv6(b).Encode(&header.IPv6Fields{PayloadLength: uint16(len(trans)), TransportProtocol: f.proto, HopLimit: 64, SrcAddr: f.src, DstAddr: f.dst})
		copy(b[40:], trans)
		return b, header.IPv6MinimumSize, thl
	}
	b := make([]byte, header.IPv4MinimumSize+len(trans))
	ip := header.IPv4(b)
	ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(b)), TTL: 64, Protocol: uint8(f.proto), SrcAddr: f.src, DstAddr: f.dst, ID: 7})
	ip.SetChecksum(^ip.CalculateChecksum())
	copy(b[20:], trans)
	return b, header.IPv4MinimumSize, thl
}

// iptParse reads a flow back from packet bytes.
func iptParse(b []byte, v6 bool) iptFlow {
	f := iptFlow{v6: v6}
	var trans []byte
	if v6 {
		ip := header.IPv6(b)
		f.src, f.dst, f.proto = ip.SourceAddress(), ip.DestinationAddress(), tcpip.TransportProtocolNumber(ip.NextHeader())
		trans = b[40:]
	} else {
		ip := header.IPv4(b)
		f.src, f.dst, f.proto = ip.SourceAddress(), ip.DestinationAddress(), ip.TransportProtocol()
		trans = b[ip.HeaderLength():]
	}
	switch f.proto {
	case header.TCPProtocolNumber:
		t := header.TCP(trans)
		f.sport, f.dport, f.seq, f.ack, f.tcpFlags = t.SourcePort(), t.DestinationPort(), t.SequenceNumber(), t.AckNumber(), t.Flags()
		f.payload = trans[t.DataOffset():]
	case header.UDPProtocolNumber:
		u := header.UDP(trans)
		f.sport, f.dport = u.SourcePort(), u.DestinationPort()
		f.payload = trans[8:]
	default:
		f.icmpType = trans[0]
		f.sport = uint16(trans[4])<<8 | uint16(trans[5])
		f.dport = uint16(trans[6])<<8 | uint16(trans[7])
		f.payload = trans[8:]
	}
	return f
}

// ---- scenario ----

type iptWorld struct {
	s      *stack.Stack
	clock  *faketime.ManualClock
	routes map[string]*stack.Route
	sent   []iptSent
}

type iptSent struct {
	b  []byte
	v6 bool
}

func iptNetProtoNum(v6 bool) tcpip.NetworkProtocolNumber {
	if v6 {
		return header.IPv6ProtocolNumber
	}
	return header.IPv4ProtocolNumber
}

func iptNewWorld(seed uint64) *iptWorld {
	clock := faketime.NewManualClock()
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			func(*stack.Stack) stack.NetworkProtocol { return &iptNetProto{num: header.IPv4ProtocolNumber} },
			func(*stack.Stack) stack.NetworkProtocol { return &iptNetProto{num: header.IPv6ProtocolNumber} },
		},
		Clock:      clock,
		RandSource: &splitMixSource{s: seed},
		SecureRNG:  bytes.NewReader(make([]byte, 64)),
	})
	w := &iptWorld{s: s, clock: clock, routes: map[string]*stack.Route{}}
	for id := tcpip.NICID(1); id <= 2; id++ {
		l := &chanLink{addr: tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, byte(id)}), mtu: 1500}
		if id == 1 {
			l.caps = stack.CapabilityTXChecksumOffload
		}
		if err := s.CreateNICWithOptions(id, l, stack.NICOptions{Name: fmt.Sprintf("eth%d", id-1)}); err != nil {
			panic(err)
		}
		for _, a := range []*iptAddrs{&iptV4, &iptV6} {
			if err := s.AddProtocolAddress(id, tcpip.ProtocolAddress{Protocol: iptNetProtoNum(a.v6), AddressWithPrefix: tcpip.AddressWithPrefix{Address: a.locals[id-1], PrefixLen: map[bool]int{false: 24, true: 64}[a.v6]}}, stack.AddressProperties{}); err != nil {
				panic(err)
			}
		}
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: tcpip.AddressWithPrefix{Address: iptV4.remotes[0], PrefixLen: 24}.Subnet(), NIC: 1},
		{Destination: tcpip.AddressWithPrefix{Address: iptV4.any, PrefixLen: 0}.Subnet(), NIC: 2, Gateway: iptV4.remotes[2]},
		{Destination: tcpip.AddressWithPrefix{Address: iptV6.remotes[0], PrefixLen: 64}.Subnet(), NIC: 1},
		{Destination: tcpip.AddressWithPrefix{Address: iptV6.any, PrefixLen: 0}.Subnet(), NIC: 2, Gateway: iptV6.remotes[2]},
	})
	for _, a := range []*iptAddrs{&iptV4, &iptV6} {
		for nic := 1; nic <= 2; nic++ {
			remote := a.remotes[0]
			if nic == 2 {
				remote = a.remotes[3]
			}
			rt, err := s.FindRoute(tcpip.NICID(nic), a.locals[nic-1], remote, iptNetProtoNum(a.v6), false)
			if err != nil {
				panic(err)
			}
			w.routes[fmt.Sprintf("%t%d", a.v6, nic)] = rt
		}
	}
	return w
}

func (w *iptWorld) addressEP(nic int, v6 bool) stack.AddressableEndpoint {
	ep, err := w.s.GetNetworkEndpoint(tcpip.NICID(nic), iptNetProtoNum(v6))
	if err != nil {
		panic(err)
	}
	return ep.(stack.AddressableEndpoint)
}

func iptTupleStr(t stack.ConntrackTuple) string {
	return fmt.Sprintf("%d.%d.%s.%s.%d.%d", t.NetProto, t.TransProto, iptAddrHex(t.Src), iptAddrHex(t.Dst), t.SrcPort, t.DstPort)
}

func iptEntryStr(e stack.ConntrackEntry) string {
	return fmt.Sprintf("%d/%s/%s/%d/%d/%t/%d/%d", e.ID, iptTupleStr(e.Original), iptTupleStr(e.Reply), e.Status, int64(e.Timeout), e.HasTCPState, e.TCPState, e.Mark)
}

func iptInfo(pkt *stack.PacketBuffer) string {
	if !pkt.IsConnTrackConfigured() {
		return "-"
	}
	var info stack.ConnTrackInfo
	pkt.FillConnTrackInfo(stack.ConnTrackInfoOpts{FillState: true, FillPseudoID: true, FillExpiration: true, UseReplyDir: pkt.IsReplyPacket()}, &info)
	return fmt.Sprintf("%t,%t,%t,%t,%t,%d,%d,%s,%s,%d,%d,%d,%d,%d,%d", pkt.IsReplyPacket(), pkt.IsNATConfigured(stack.SNAT), pkt.IsNATConfigured(stack.DNAT),
		pkt.IsNATApplied(stack.SNAT), pkt.IsNATApplied(stack.DNAT), info.State, info.Direction, iptAddrHex(info.SrcAddr), iptAddrHex(info.DstAddr),
		info.SrcPort, info.DstPort, info.TransProto, int64(info.Expiration), info.PseudoID, pkt.ConnMark())
}

// iptRun runs a packet through the hooks of a path and returns the result text.
func (w *iptWorld) iptRun(path string, inNIC, outNIC, route int, v6 bool, b []byte, nhl, thl int, rxValid, gso bool) string {
	it := w.s.IPTables()
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	defer pkt.DecRef()
	pkt.NetworkProtocolNumber = iptNetProtoNum(v6)
	if _, ok := pkt.NetworkHeader().Consume(nhl); !ok {
		panic("nhl")
	}
	if _, ok := pkt.TransportHeader().Consume(thl); !ok {
		panic("thl")
	}
	pkt.TransportProtocolNumber = iptParse(b, v6).proto
	pkt.RXChecksumValidated = rxValid
	if gso {
		pkt.GSOOptions = stack.GSO{Type: stack.GSOTCPv4, NeedsCsum: true}
	}
	var r *stack.Route
	if route != 0 {
		r = w.routes[fmt.Sprintf("%t%d", v6, route)]
	}
	inName, outName := fmt.Sprintf("eth%d", inNIC-1), fmt.Sprintf("eth%d", outNIC-1)
	iptLog = nil
	var res []string
	ok := true
	step := func(name string, f func() bool) {
		if !ok {
			return
		}
		ok = f()
		res = append(res, fmt.Sprintf("%s:%t:%s", name, ok, iptInfo(pkt)))
	}
	switch path {
	case "in":
		step("P", func() bool { return it.CheckPrerouting(pkt, w.addressEP(inNIC, v6), inName) })
		step("I", func() bool { return it.CheckInput(pkt, inName) })
	case "fwd":
		step("P", func() bool { return it.CheckPrerouting(pkt, w.addressEP(inNIC, v6), inName) })
		step("F", func() bool { return it.CheckForward(pkt, inName, outName) })
		step("O", func() bool { return it.CheckPostrouting(pkt, r, w.addressEP(outNIC, v6), outName) })
	default:
		step("L", func() bool { return it.CheckOutput(pkt, r, outName) })
		step("O", func() bool { return it.CheckPostrouting(pkt, r, w.addressEP(outNIC, v6), outName) })
	}
	v := pkt.ToView()
	out := v.AsSlice()
	if ok {
		w.sent = append(w.sent, iptSent{append([]byte(nil), out...), v6})
	}
	logs := "-"
	if len(iptLog) > 0 {
		logs = strings.Join(iptLog, ",")
	}
	s := strings.Join(res, " ") + " " + tcpHex(out) + " " + logs
	v.Release()
	return s
}

var iptTCPFlags = []header.TCPFlags{
	header.TCPFlagSyn, header.TCPFlagSyn | header.TCPFlagAck, header.TCPFlagAck, header.TCPFlagAck | header.TCPFlagPsh,
	header.TCPFlagFin | header.TCPFlagAck, header.TCPFlagRst, header.TCPFlagRst | header.TCPFlagAck, 0, header.TCPFlagSyn | header.TCPFlagFin,
}

func (w *iptWorld) randFlow(r *rand.Rand) iptFlow {
	v6 := r.IntN(3) == 0
	a := &iptV4
	if v6 {
		a = &iptV6
	}
	all := a.all()
	f := iptFlow{v6: v6, src: all[r.IntN(len(all))], dst: all[r.IntN(len(all))]}
	f.sport = []uint16{1000, 1001, 40000, 300, 700, 22}[r.IntN(6)]
	f.dport = []uint16{80, 443, 22, 8080, 5000}[r.IntN(5)]
	f.payload = rbytes(r, r.IntN(6))
	switch k := r.IntN(10); {
	case k < 5:
		f.proto = header.TCPProtocolNumber
		f.tcpFlags = iptTCPFlags[r.IntN(len(iptTCPFlags))]
		if r.IntN(2) == 0 {
			f.tcpFlags = header.TCPFlagSyn
		}
		f.seq, f.ack = uint32(r.IntN(3))*1000, uint32(r.IntN(3))*1000
		f.tcpOptions = r.IntN(5) == 0
	case k < 8:
		f.proto = header.UDPProtocolNumber
	default:
		if v6 {
			f.proto = header.ICMPv6ProtocolNumber
			f.icmpType = []uint8{128, 129, 135}[r.IntN(3)]
		} else {
			f.proto = header.ICMPv4ProtocolNumber
			f.icmpType = []uint8{8, 0, 13}[r.IntN(3)]
		}
	}
	f.badCsum = r.IntN(15) == 0
	return f
}

func (w *iptWorld) replyFlow(r *rand.Rand) (iptFlow, bool) {
	if len(w.sent) == 0 {
		return iptFlow{}, false
	}
	s := w.sent[len(w.sent)-1-r.IntN(min(len(w.sent), 4))]
	f := iptParse(s.b, s.v6)
	f.src, f.dst = f.dst, f.src
	f.payload = rbytes(r, r.IntN(4))
	switch f.proto {
	case header.TCPProtocolNumber, header.UDPProtocolNumber:
		f.sport, f.dport = f.dport, f.sport
		if f.proto == header.TCPProtocolNumber {
			switch {
			case f.tcpFlags == header.TCPFlagSyn:
				f.tcpFlags = header.TCPFlagSyn | header.TCPFlagAck
			case r.IntN(4) == 0:
				f.tcpFlags = iptTCPFlags[r.IntN(len(iptTCPFlags))]
			default:
				f.tcpFlags = header.TCPFlagAck
			}
			f.seq, f.ack = f.ack, f.seq+1
		}
	case header.ICMPv4ProtocolNumber:
		f.icmpType ^= 8
	case header.ICMPv6ProtocolNumber:
		if f.icmpType == 128 {
			f.icmpType = 129
		} else if f.icmpType == 129 {
			f.icmpType = 128
		}
	}
	return f, true
}

func (w *iptWorld) errorFlow(r *rand.Rand) (iptFlow, bool) {
	if len(w.sent) == 0 {
		return iptFlow{}, false
	}
	s := w.sent[len(w.sent)-1-r.IntN(min(len(w.sent), 4))]
	inner := iptParse(s.b, s.v6)
	f := iptFlow{v6: s.v6, dst: inner.src}
	a := &iptV4
	if s.v6 {
		a = &iptV6
	}
	f.src = inner.dst
	if r.IntN(3) == 0 {
		all := a.all()
		f.src = all[r.IntN(len(all))]
	}
	n := 28
	if s.v6 {
		n = 48
	}
	n = min(n-r.IntN(2)*4, len(s.b))
	f.embed = append([]byte(nil), s.b[:n]...)
	if s.v6 {
		f.proto = header.ICMPv6ProtocolNumber
		f.icmpType = []uint8{1, 2, 3, 4}[r.IntN(4)]
	} else {
		f.proto = header.ICMPv4ProtocolNumber
		f.icmpType = []uint8{3, 11, 12}[r.IntN(3)]
	}
	return f, true
}

func goldenIPTablesCheck(w *bufio.Writer, r *rand.Rand) {
	for sc := 0; sc < 40; sc++ {
		seed := r.Uint64() >> 1
		wd := iptNewWorld(seed)
		fmt.Fprintf(w, "world %d => %d\n", seed, wd.s.Seed())
		for k := 0; k < 120; k++ {
			switch op := r.IntN(40); {
			case op < 4:
				v6 := r.IntN(3) == 0
				a := &iptV4
				if v6 {
					a = &iptV6
				}
				id := stack.TableID(r.IntN(int(stack.NumTables)))
				if r.IntN(3) == 0 {
					id = stack.NATID
				}
				spec := iptRandTable(r, a, id)
				if r.IntN(8) == 0 {
					spec = iptDefaultSpec(a, id)
				}
				force := r.IntN(6) == 0
				t := iptParseTable(spec, v6)
				if force {
					wd.s.IPTables().ForceReplaceTable(id, t, v6)
				} else {
					wd.s.IPTables().ReplaceTable(id, t, v6)
				}
				got := wd.s.IPTables().GetTable(id, v6)
				fmt.Fprintf(w, "table %t %d %t %s => %t %d %d\n", v6, id, force, spec, wd.s.IPTables().Modified(), got.ValidHooks(), len(got.Rules))
			case op < 30:
				var f iptFlow
				ok := true
				switch k := r.IntN(10); {
				case k < 5:
					f = wd.randFlow(r)
				case k < 9:
					f, ok = wd.replyFlow(r)
				default:
					f, ok = wd.errorFlow(r)
				}
				if !ok {
					continue
				}
				b, nhl, thl := iptBuild(&f)
				path := []string{"in", "fwd", "out"}[r.IntN(3)]
				in, out := 1+r.IntN(2), 1+r.IntN(2)
				route := r.IntN(3)
				rx := r.IntN(4) == 0
				gso := path == "out" && f.proto == header.TCPProtocolNumber && r.IntN(4) == 0
				res := wd.iptRun(path, in, out, route, f.v6, b, nhl, thl, rx, gso)
				fmt.Fprintf(w, "pkt %s %d %d %d %t %d %d %t %t %s => %s\n", path, in, out, route, f.v6, nhl, thl, rx, gso, tcpHex(b), res)
			case op < 33:
				d := time.Duration(r.IntN(4)) * []time.Duration{time.Millisecond * 300, time.Second, 7 * time.Second, 40 * time.Second}[r.IntN(4)]
				wd.clock.Advance(d)
				fmt.Fprintf(w, "advance %d => %d\n", d, wd.s.ConntrackCount())
			case op < 35:
				var es []string
				for _, e := range wd.s.ConntrackEntries() {
					es = append(es, iptEntryStr(e))
				}
				if len(es) == 0 {
					es = []string{"-"}
				}
				fmt.Fprintf(w, "entries => %d %s\n", wd.s.ConntrackCount(), strings.Join(es, " "))
			case op < 36:
				t := []stack.ConntrackTimeout{stack.ConntrackTimeoutTCPSynSent, stack.ConntrackTimeoutTCPEstablished, stack.ConntrackTimeoutUDP,
					stack.ConntrackTimeoutUDPStream, stack.ConntrackTimeoutICMP, stack.ConntrackTimeoutTCPUnacknowledged, stack.ConntrackTimeoutTCPClose}[r.IntN(7)]
				d := time.Duration(1+r.IntN(60)) * time.Second
				wd.s.SetConntrackTimeout(t, d)
				fmt.Fprintf(w, "timeout %d %d => %d\n", t, d, wd.s.ConntrackTimeout(t))
			case op < 37:
				max := r.IntN(8) - 1
				if max < 0 {
					wd.s.SetConntrackLimit(nil)
				} else {
					wd.s.SetConntrackLimit(stack.NewConntrackLimit(uint32(max)))
				}
				fmt.Fprintf(w, "limit %d => %d\n", max, wd.s.ConntrackCount())
			case op < 38:
				// Look up and maybe delete a tuple of a recent packet. The
				// table has no buckets (and lookups divide by zero) until a
				// table write.
				if len(wd.sent) == 0 || !wd.s.IPTables().Modified() {
					continue
				}
				s := wd.sent[len(wd.sent)-1-r.IntN(min(len(wd.sent), 4))]
				f := iptParse(s.b, s.v6)
				t := stack.ConntrackTuple{NetProto: iptNetProtoNum(s.v6), TransProto: f.proto, Src: f.src, Dst: f.dst, SrcPort: f.sport, DstPort: f.dport}
				if f.proto == header.ICMPv4ProtocolNumber || f.proto == header.ICMPv6ProtocolNumber {
					t.DstPort = 0
				}
				del := r.IntN(2) == 0
				var e stack.ConntrackEntry
				var found bool
				if del {
					e, found = wd.s.ConntrackDeleteTuple(t, nil)
				} else {
					e, found = wd.s.ConntrackLookup(t)
				}
				fmt.Fprintf(w, "lookup %t %s => %t %s\n", del, iptTupleStr(t), found, iptEntryStr(e))
			case op < 39:
				p := []tcpip.TransportProtocolNumber{6, 17, 1, 58}[r.IntN(4)]
				n := wd.s.ConntrackDelete(func(e stack.ConntrackEntry) bool { return e.Original.TransProto == p })
				fmt.Fprintf(w, "deleteall %d => %d\n", p, n)
			default:
				if len(wd.sent) == 0 {
					continue
				}
				s := wd.sent[len(wd.sent)-1]
				f := iptParse(s.b, s.v6)
				id := stack.TransportEndpointID{LocalAddress: f.dst, LocalPort: f.dport, RemoteAddress: f.src, RemotePort: f.sport}
				addr, port, err := wd.s.IPTables().OriginalDst(id, iptNetProtoNum(s.v6), f.proto)
				fmt.Fprintf(w, "origdst %s %d %s %d %t %d => %s %s %d\n", iptAddrHex(f.dst), f.dport, iptAddrHex(f.src), f.sport, s.v6, f.proto, coreErr(err), iptAddrHex(addr), port)
			}
		}
		for _, rt := range wd.routes {
			rt.Release()
		}
		wd.s.Destroy()
	}
}
