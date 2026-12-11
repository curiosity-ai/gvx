package main

// Golden data for pkg/tcpip/nftables. The generator writes a script of
// "op args => result" lines and runs each op on the real package as it
// writes it; tests/Gvx.Tests/NftablesGoldenTests.cs replays the script on the
// port. Rules arrive as netlink expression bytes built here, or as the text
// of the rule interpreter. Packets come from the header package. A final
// rule that copies the four data registers into the transport header of a
// probe packet exposes register state after each evaluation.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/buffer"
	gvxrand "z.gfire.dev/gvx/pkg/rand"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/checksum"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/nftables"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

func init() { registerGolden("nftables", goldenNftables) }

// nftRandReader is the deterministic byte stream of the nftables RNG; the C#
// test has a twin.
type nftRandReader struct{ n uint32 }

func (r *nftRandReader) Read(p []byte) (int, error) {
	for i := range p {
		r.n = r.n*1103515245 + 12345
		p[i] = byte(r.n >> 16)
	}
	return len(p), nil
}

type nftEnv struct {
	w   *bufio.Writer
	nf  *nftables.NFTables
	s   *stack.Stack
	clk *faketime.ManualClock
}

func nftErr(err *syserr.AnnotatedError) string {
	if err == nil {
		return "ok"
	}
	return "err " + err.Error()
}

// ---- netlink encoding ----

func nftNla(t uint16, payload []byte) []byte {
	l := 4 + len(payload)
	b := make([]byte, (l+3)&^3)
	binary.LittleEndian.PutUint16(b, uint16(l))
	binary.LittleEndian.PutUint16(b[2:], t)
	copy(b[4:], payload)
	return b
}

func nftCat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func nftU32of(v int32) uint32 { return uint32(v) }

func nftStr(t uint16, s string) []byte { return nftNla(t, append([]byte(s), 0)) }

func nftU32(t uint16, v uint32) []byte { return nftNla(t, binary.BigEndian.AppendUint32(nil, v)) }

func nftU64(t uint16, v uint64) []byte { return nftNla(t, binary.BigEndian.AppendUint64(nil, v)) }

func nftNest(t uint16, parts ...[]byte) []byte { return nftNla(t|linux.NLA_F_NESTED, nftCat(parts...)) }

func nftData(b []byte) []byte { return nftNla(linux.NFTA_DATA_VALUE, b) }

func nftVerdict(code int32, chain string) []byte {
	in := nftU32(linux.NFTA_VERDICT_CODE, uint32(code))
	if chain != "" {
		in = nftCat(in, nftStr(linux.NFTA_VERDICT_CHAIN, chain))
	}
	return nftNest(linux.NFTA_DATA_VERDICT, in)
}

func nftExpr(name string, data ...[]byte) []byte {
	return nftNest(linux.NFTA_LIST_ELEM, nftStr(linux.NFTA_EXPR_NAME, name), nftNest(linux.NFTA_EXPR_DATA, data...))
}

func eImm(reg uint32, data []byte) []byte {
	return nftExpr("immediate", nftU32(linux.NFTA_IMMEDIATE_DREG, reg), nftNest(linux.NFTA_IMMEDIATE_DATA, nftData(data)))
}

func eVerdict(code int32, chain string) []byte {
	return nftExpr("immediate", nftU32(linux.NFTA_IMMEDIATE_DREG, linux.NFT_REG_VERDICT), nftNest(linux.NFTA_IMMEDIATE_DATA, nftVerdict(code, chain)))
}

func eCmp(op, reg uint32, data []byte) []byte {
	return nftExpr("cmp", nftU32(linux.NFTA_CMP_SREG, reg), nftU32(linux.NFTA_CMP_OP, op), nftNest(linux.NFTA_CMP_DATA, nftData(data)))
}

func ePayload(base, off, blen, dreg uint32) []byte {
	return nftExpr("payload", nftU32(linux.NFTA_PAYLOAD_DREG, dreg), nftU32(linux.NFTA_PAYLOAD_BASE, base),
		nftU32(linux.NFTA_PAYLOAD_OFFSET, off), nftU32(linux.NFTA_PAYLOAD_LEN, blen))
}

func ePayloadSet(base, off, blen, sreg, ctype, coff, cflags uint32) []byte {
	return nftExpr("payload", nftU32(linux.NFTA_PAYLOAD_SREG, sreg), nftU32(linux.NFTA_PAYLOAD_BASE, base),
		nftU32(linux.NFTA_PAYLOAD_OFFSET, off), nftU32(linux.NFTA_PAYLOAD_LEN, blen), nftU32(linux.NFTA_PAYLOAD_CSUM_TYPE, ctype),
		nftU32(linux.NFTA_PAYLOAD_CSUM_OFFSET, coff), nftU32(linux.NFTA_PAYLOAD_CSUM_FLAGS, cflags))
}

func eMeta(key, dreg uint32) []byte {
	return nftExpr("meta", nftU32(linux.NFTA_META_KEY, key), nftU32(linux.NFTA_META_DREG, dreg))
}

func eMetaSet(key, sreg uint32) []byte {
	return nftExpr("meta", nftU32(linux.NFTA_META_KEY, key), nftU32(linux.NFTA_META_SREG, sreg))
}

func eBitwise(sreg, dreg, blen uint32, mask, xor []byte) []byte {
	return nftExpr("bitwise", nftU32(linux.NFTA_BITWISE_SREG, sreg), nftU32(linux.NFTA_BITWISE_DREG, dreg), nftU32(linux.NFTA_BITWISE_LEN, blen),
		nftNest(linux.NFTA_BITWISE_MASK, nftData(mask)), nftNest(linux.NFTA_BITWISE_XOR, nftData(xor)))
}

func eShift(sreg, dreg, blen, op, shift uint32) []byte {
	return nftExpr("bitwise", nftU32(linux.NFTA_BITWISE_SREG, sreg), nftU32(linux.NFTA_BITWISE_DREG, dreg), nftU32(linux.NFTA_BITWISE_LEN, blen),
		nftU32(linux.NFTA_BITWISE_OP, op), nftNest(linux.NFTA_BITWISE_DATA, nftData(binary.NativeEndian.AppendUint32(nil, shift))))
}

func eCounter(b, p uint64) []byte {
	return nftExpr("counter", nftU64(linux.NFTA_COUNTER_BYTES, b), nftU64(linux.NFTA_COUNTER_PACKETS, p))
}

func eLookup(set string, sreg uint32, dreg int64, flags int64) []byte {
	parts := [][]byte{nftStr(linux.NFTA_LOOKUP_SET, set), nftU32(linux.NFTA_LOOKUP_SREG, sreg)}
	if dreg >= 0 {
		parts = append(parts, nftU32(linux.NFTA_LOOKUP_DREG, uint32(dreg)))
	}
	if flags >= 0 {
		parts = append(parts, nftU32(linux.NFTA_LOOKUP_FLAGS, uint32(flags)))
	}
	return nftExpr("lookup", parts...)
}

func eFib(dreg, result, flags uint32) []byte {
	return nftExpr("fib", nftU32(linux.NFTA_FIB_DREG, dreg), nftU32(linux.NFTA_FIB_RESULT, result), nftU32(linux.NFTA_FIB_FLAGS, flags))
}

func eCt(key, dreg uint32, dir int) []byte {
	parts := [][]byte{nftU32(linux.NFTA_CT_KEY, key), nftU32(linux.NFTA_CT_DREG, dreg)}
	if dir >= 0 {
		parts = append(parts, nftNla(linux.NFTA_CT_DIRECTION, []byte{byte(dir)}))
	}
	return nftExpr("ct", parts...)
}

func eNat(nt, family uint32, amin, amax, pmin, pmax int64, flags int64) []byte {
	parts := [][]byte{nftU32(linux.NFTA_NAT_TYPE, nt), nftU32(linux.NFTA_NAT_FAMILY, family)}
	for _, a := range []struct {
		t uint16
		v int64
	}{{linux.NFTA_NAT_REG_ADDR_MIN, amin}, {linux.NFTA_NAT_REG_ADDR_MAX, amax}, {linux.NFTA_NAT_REG_PROTO_MIN, pmin}, {linux.NFTA_NAT_REG_PROTO_MAX, pmax}, {linux.NFTA_NAT_FLAGS, flags}} {
		if a.v >= 0 {
			parts = append(parts, nftU32(a.t, uint32(a.v)))
		}
	}
	return nftExpr("nat", parts...)
}

func eMasq(flags, pmin, pmax int64) []byte {
	var parts [][]byte
	if flags >= 0 {
		parts = append(parts, nftU32(linux.NFTA_MASQ_FLAGS, uint32(flags)))
	}
	if pmin >= 0 {
		parts = append(parts, nftU32(linux.NFTA_MASQ_REG_PROTO_MIN, uint32(pmin)))
	}
	if pmax >= 0 {
		parts = append(parts, nftU32(linux.NFTA_MASQ_REG_PROTO_MAX, uint32(pmax)))
	}
	return nftExpr("masq", parts...)
}

func eXt(kind, name string, rev uint32, info []byte) []byte {
	if kind == "match" {
		return nftExpr("match", nftStr(linux.NFTA_MATCH_NAME, name), nftU32(linux.NFTA_MATCH_REV, rev), nftNla(linux.NFTA_MATCH_INFO, info))
	}
	return nftExpr("target", nftStr(linux.NFTA_TARGET_NAME, name), nftU32(linux.NFTA_TARGET_REV, rev), nftNla(linux.NFTA_TARGET_INFO, info))
}

// eProbe copies the four 16-byte registers into the transport header.
func eProbe() []byte {
	var b []byte
	for i := uint32(0); i < 4; i++ {
		b = append(b, ePayloadSet(linux.NFT_PAYLOAD_TRANSPORT_HEADER, i*16, 16, linux.NFT_REG_1+i, 0, 0, 0)...)
	}
	return b
}

// ---- packets ----

func nftIPv4(proto uint8, src, dst [4]byte, payloadLen int, flagsFrag uint16) []byte {
	b := make([]byte, header.IPv4MinimumSize)
	h := header.IPv4(b)
	h.Encode(&header.IPv4Fields{TOS: 0x10, TotalLength: uint16(header.IPv4MinimumSize + payloadLen), ID: 0x1234, TTL: 64, Protocol: proto,
		SrcAddr: tcpip.AddrFrom4(src), DstAddr: tcpip.AddrFrom4(dst)})
	binary.BigEndian.PutUint16(b[6:], flagsFrag)
	h.SetChecksum(^h.CalculateChecksum())
	return b
}

func nftIPv6(proto uint8, src, dst [16]byte, payloadLen int) []byte {
	b := make([]byte, header.IPv6MinimumSize)
	header.IPv6(b).Encode(&header.IPv6Fields{TrafficClass: 0x2c, FlowLabel: 0x12345, PayloadLength: uint16(payloadLen), TransportProtocol: tcpip.TransportProtocolNumber(proto),
		HopLimit: 64, SrcAddr: tcpip.AddrFrom16(src), DstAddr: tcpip.AddrFrom16(dst)})
	return b
}

func nftTCP(sp, dp uint16, flags header.TCPFlags, src, dst tcpip.Address, payload []byte) []byte {
	b := make([]byte, header.TCPMinimumSize)
	t := header.TCP(b)
	t.Encode(&header.TCPFields{SrcPort: sp, DstPort: dp, SeqNum: 1000, AckNum: 0, DataOffset: header.TCPMinimumSize, Flags: flags, WindowSize: 65535})
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, src, dst, uint16(len(b)+len(payload)))
	xsum = checksum.Checksum(payload, xsum)
	t.SetChecksum(^t.CalculateChecksum(xsum))
	return b
}

func nftUDP(sp, dp uint16, src, dst tcpip.Address, payload []byte, zeroSum bool) []byte {
	b := make([]byte, header.UDPMinimumSize)
	u := header.UDP(b)
	u.Encode(&header.UDPFields{SrcPort: sp, DstPort: dp, Length: uint16(len(b) + len(payload))})
	if !zeroSum {
		xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, src, dst, uint16(len(b)+len(payload)))
		xsum = checksum.Checksum(payload, xsum)
		u.SetChecksum(^u.CalculateChecksum(xsum))
	}
	return b
}

func nftICMPv4(typ header.ICMPv4Type, ident uint16) []byte {
	b := make([]byte, header.ICMPv4MinimumSize)
	h := header.ICMPv4(b)
	h.SetType(typ)
	h.SetIdent(ident)
	h.SetSequence(7)
	h.SetChecksum(^checksum.Checksum(b, 0))
	return b
}

// nftPkt describes a packet as spec tokens: ll, nh, th, pl hex; net 4/6/0;
// tp transport number; nic, mark, type.
type nftPktSpec struct {
	ll, nh, th, pl []byte
	net            int
	tp, nic, mark  uint32
	typ            uint8
}

func (p nftPktSpec) String() string {
	return fmt.Sprintf("ll=%s nh=%s th=%s pl=%s net=%d tp=%d nic=%d mark=%d type=%d", tcpHex(p.ll), tcpHex(p.nh), tcpHex(p.th), tcpHex(p.pl), p.net, p.tp, p.nic, p.mark, p.typ)
}

func nftParseSpec(f []string) nftPktSpec {
	var p nftPktSpec
	for _, kv := range f {
		k, v, _ := strings.Cut(kv, "=")
		switch k {
		case "ll", "nh", "th", "pl":
			b, _ := hex.DecodeString(strings.TrimPrefix(v, "-"))
			switch k {
			case "ll":
				p.ll = b
			case "nh":
				p.nh = b
			case "th":
				p.th = b
			case "pl":
				p.pl = b
			}
		case "net":
			p.net, _ = strconv.Atoi(v)
		case "tp", "nic", "mark", "type":
			n, _ := strconv.ParseUint(v, 10, 32)
			switch k {
			case "tp":
				p.tp = uint32(n)
			case "nic":
				p.nic = uint32(n)
			case "mark":
				p.mark = uint32(n)
			case "type":
				p.typ = uint8(n)
			}
		}
	}
	return p
}

func (p nftPktSpec) build() *stack.PacketBuffer {
	data := nftCat(p.ll, p.nh, p.th, p.pl)
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
	if len(p.ll) > 0 {
		pkt.LinkHeader().Consume(len(p.ll))
	}
	if len(p.nh) > 0 {
		pkt.NetworkHeader().Consume(len(p.nh))
	}
	switch p.net {
	case 4:
		pkt.NetworkProtocolNumber = header.IPv4ProtocolNumber
	case 6:
		pkt.NetworkProtocolNumber = header.IPv6ProtocolNumber
	}
	if len(p.th) > 0 {
		pkt.TransportHeader().Consume(len(p.th))
	}
	pkt.TransportProtocolNumber = tcpip.TransportProtocolNumber(p.tp)
	pkt.InputNICID = tcpip.NICID(p.nic)
	pkt.Mark = p.mark
	pkt.PktType = tcpip.PacketType(p.typ)
	return pkt
}

func nftPktBytes(pkt *stack.PacketBuffer) string {
	return fmt.Sprintf("%s/%s/%s/%s", tcpHex(pkt.LinkHeader().Slice()), tcpHex(pkt.NetworkHeader().Slice()),
		tcpHex(pkt.TransportHeader().Slice()), tcpHex(pkt.Data().AsRange().ToSlice()))
}

// ---- the script ----

func nftU(s string) uint64 {
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		panic(err)
	}
	return v
}

func nftI(s string) int64 {
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		panic(err)
	}
	return v
}

func nftUnhex(s string) []byte {
	if s == "-" {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func nftAttrs(s string) map[uint16]nlmsg.BytesView {
	m, ok := nftables.NfParse(nlmsg.AttrsView(nftUnhex(s)))
	if !ok {
		panic("bad attrs")
	}
	return m
}

func nftMsgs(ms *nlmsg.MessageSet) string {
	var parts []string
	for _, m := range ms.Messages {
		parts = append(parts, tcpHex(m.Finalize()))
	}
	return fmt.Sprintf("multi=%t %s", ms.Multi, orDash(strings.Join(parts, ",")))
}

func nftVerdictStr(v nftables.Verdict) string {
	if v.Chain != nil {
		return fmt.Sprintf("%d:%s", int32(v.Code), v.Chain.GetName())
	}
	return strconv.Itoa(int(int32(v.Code)))
}

func (e *nftEnv) newState(seed uint32) {
	e.clk = faketime.NewManualClock()
	e.clk.Advance(1_700_000_000_123_456_789)
	e.s = stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			func(*stack.Stack) stack.NetworkProtocol { return &tnProtocol{num: header.IPv4ProtocolNumber} },
			func(*stack.Stack) stack.NetworkProtocol { return &tnProtocol{num: header.IPv6ProtocolNumber} },
		},
		Clock:      e.clk,
		RandSource: &splitMixSource{s: 7},
		SecureRNG:  bytes.NewReader(bytes.Repeat([]byte{7}, 64)),
	})
	names := []string{"lo", "eth0", "veth-with-a-very-long-name"}
	for i, n := range names {
		id := tcpip.NICID(i + 1)
		l := &chanLink{addr: tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, byte(id)}), mtu: 1500}
		if i == 0 {
			l.caps = stack.CapabilityLoopback
		}
		if err := e.s.CreateNICWithOptions(id, l, stack.NICOptions{Name: n}); err != nil {
			panic(err)
		}
	}
	addrs := []struct {
		nic tcpip.NICID
		a   tcpip.Address
		p   int
	}{
		{1, tcpip.AddrFrom4([4]byte{127, 0, 0, 1}), 8},
		{2, tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), 24},
		{3, tcpip.AddrFrom4([4]byte{192, 168, 1, 1}), 24},
		{1, tcpip.AddrFrom16([16]byte{15: 1}), 128},
		{2, tcpip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}), 64},
	}
	for _, a := range addrs {
		proto := header.IPv4ProtocolNumber
		if a.a.Len() == 16 {
			proto = header.IPv6ProtocolNumber
		}
		if err := e.s.AddProtocolAddress(a.nic, tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: tcpip.AddressWithPrefix{Address: a.a, PrefixLen: a.p}}, stack.AddressProperties{}); err != nil {
			panic(err)
		}
	}
	e.s.SetRouteTable([]tcpip.Route{
		{Destination: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{127, 0, 0, 0}), PrefixLen: 8}.Subnet(), NIC: 1},
		{Destination: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{192, 168, 1, 0}), PrefixLen: 24}.Subnet(), NIC: 3},
		{Destination: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{}), PrefixLen: 0}.Subnet(), Gateway: tcpip.AddrFrom4([4]byte{10, 0, 0, 254}), NIC: 2},
		{Destination: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8}), PrefixLen: 64}.Subnet(), NIC: 2},
	})
	e.nf = nftables.NewNFTables(e.s, e.clk, gvxrand.RNG{Reader: &nftRandReader{n: seed}})
}

func nftFam(s string) stack.AddressFamily { return stack.AddressFamily(nftI(s)) }

// run executes one script line and writes it with its result.
func (e *nftEnv) run(line string) {
	res := e.exec(strings.Fields(line))
	fmt.Fprintf(e.w, "%s => %s\n", line, res)
}

func (e *nftEnv) table(f, name string) (*nftables.Table, string) {
	t, err := e.nf.GetTable(nftFam(f), name, 0)
	if err != nil {
		return nil, nftErr(err)
	}
	return t, ""
}

func (e *nftEnv) chain(f, tname, cname string) (*nftables.Chain, string) {
	t, res := e.table(f, tname)
	if t == nil {
		return nil, res
	}
	c, err := t.GetChain(cname)
	if err != nil {
		return nil, nftErr(err)
	}
	return c, ""
}

func (e *nftEnv) exec(f []string) string {
	switch f[0] {
	case "new":
		e.newState(uint32(nftU(f[1])))
		return "ok"
	case "advance":
		e.clk.Advance(time.Duration(nftI(f[1])))
		return "ok"
	case "table":
		t, err := e.nf.AddTable(nftFam(f[1]), f[2], f[3] == "1")
		if err != nil {
			return nftErr(err)
		}
		return fmt.Sprintf("ok %d", t.GetHandle())
	case "tabledel":
		ok, err := e.nf.DeleteTable(nftFam(f[1]), f[2])
		return fmt.Sprintf("%t %s", ok, nftErr(err))
	case "dormant":
		t, res := e.table(f[1], f[2])
		if t == nil {
			return res
		}
		t.SetDormant(f[3] == "1")
		flags, err := t.GetLinuxFlagSet()
		return fmt.Sprintf("%d %s %t", flags, nftErr(err), t.IsDormant())
	case "owner":
		t, res := e.table(f[1], f[2])
		if t == nil {
			return res
		}
		err := t.SetOwner(uint32(nftU(f[3])))
		uf, _ := t.GetLinuxUserFlagSet()
		return fmt.Sprintf("%s %d %t %d", nftErr(err), uf, t.HasOwner(), t.GetOwner())
	case "gettable":
		t, err := e.nf.GetTable(nftFam(f[1]), f[2], uint32(nftU(f[3])))
		if err != nil {
			return nftErr(err)
		}
		return fmt.Sprintf("ok %s %d", t.GetName(), t.GetHandle())
	case "tablebyhandle":
		t, err := e.nf.GetTableByHandle(nftFam(f[1]), nftU(f[2]), uint32(nftU(f[3])))
		if err != nil {
			return nftErr(err)
		}
		return fmt.Sprintf("ok %s", t.GetName())
	case "chain":
		// chain fam table name dup flags policy udata [bctype hook prio|stdname]
		t, res := e.table(f[1], f[2])
		if t == nil {
			return res
		}
		var info *nftables.BaseChainInfo
		if len(f) > 8 {
			hook := stack.NFHook(nftU(f[9]))
			var prio nftables.Priority
			if n, err := strconv.ParseInt(f[10], 10, 64); err == nil {
				prio = nftables.NewIntPriority(int(n))
			} else {
				p, err := nftables.NewStandardPriority(f[10], nftFam(f[1]), hook)
				if err != nil {
					return nftErr(err)
				}
				prio = p
			}
			info = nftables.NewBaseChainInfo(nftables.BaseChainType(nftI(f[8])), hook, prio, "", false)
		}
		c, err := e.nf.AddChainToTable(t, f[3], info, "", f[4] == "1", uint32(nftU(f[5])), nftUnhex(f[7]), uint8(nftU(f[6])))
		if err != nil {
			return nftErr(err)
		}
		return fmt.Sprintf("ok %d %t %t", c.GetHandle(), c.IsBaseChain(), c.HasUserData())
	case "chaindel":
		t, res := e.table(f[1], f[2])
		if t == nil {
			return res
		}
		ok, err := e.nf.DeleteChainFromTable(t, f[3])
		return fmt.Sprintf("%t %s %d", ok, nftErr(err), t.ChainCount())
	case "chainrename":
		t, res := e.table(f[1], f[2])
		if t == nil {
			return res
		}
		c, err := t.GetChain(f[3])
		if err != nil {
			return nftErr(err)
		}
		return nftErr(t.RenameChain(c, f[4]))
	case "chainpolicy":
		c, res := e.chain(f[1], f[2], f[3])
		if c == nil {
			return res
		}
		return nftErr(c.SetPolicy(uint8(nftU(f[4]))))
	case "chaincounter":
		c, res := e.chain(f[1], f[2], f[3])
		if c == nil {
			return res
		}
		cnt, err := nftables.ParseChainCounter(nlmsg.BytesView(nftUnhex(f[4])))
		if err != nil {
			return nftErr(err)
		}
		c.SetCounter(cnt)
		return "ok"
	case "rule", "irule":
		// rule fam table chain index hex
		c, res := e.chain(f[1], f[2], f[3])
		if c == nil {
			return res
		}
		var r *nftables.Rule
		if f[0] == "irule" {
			var err *syserr.AnnotatedError
			r, err = nftables.InterpretRule(string(nftUnhex(f[5])))
			if err != nil {
				return nftErr(err)
			}
		} else {
			infos, err := nftables.ParseNestedExprs(nlmsg.AttrsView(nftUnhex(f[5])), 128)
			if err != nil {
				return nftErr(err)
			}
			r = &nftables.Rule{}
			for _, info := range infos {
				if err := r.AddOpFromExprInfo(e.nf, c.GetTable(), info); err != nil {
					return nftErr(err)
				}
			}
		}
		if err := c.RegisterRule(r, int(nftI(f[4]))); err != nil {
			return nftErr(err)
		}
		return fmt.Sprintf("ok %d", r.GetHandle())
	case "ruledel":
		// ruledel fam msgtype portid attrs
		ms := nlmsg.NewMessageSet(int32(nftI(f[3])), 1)
		err := e.nf.DeleteRule(nftAttrs(f[4]), nftFam(f[1]), linux.NfTableMsgType(nftU(f[2])), ms)
		return nftErr(err)
	case "rulebyhandle":
		c, res := e.chain(f[1], f[2], f[3])
		if c == nil {
			return res
		}
		r, err := c.GetRuleByHandle(nftU(f[4]))
		if err != nil {
			return nftErr(err)
		}
		idx, err := c.GetRuleIndex(r)
		return fmt.Sprintf("ok %d %d %s", r.GetHandle(), idx, nftErr(err))
	case "dump":
		c, res := e.chain(f[1], f[2], f[3])
		if c == nil {
			return res
		}
		var parts []string
		if cnt := c.Counter(); cnt != nil {
			b, p := cnt.Value()
			parts = append(parts, fmt.Sprintf("counter=%d/%d", b, p))
		}
		parts = append(parts, fmt.Sprintf("use=%d", c.GetChainUse()))
		for _, r := range c.GetRules() {
			ops := []string{fmt.Sprintf("#%d", r.GetHandle())}
			for _, op := range r.GetOperations() {
				d, err := op.Dump()
				s := tcpHex(d)
				if d == nil {
					s = "nil"
				}
				if err != nil {
					s = nftErr(err)
				}
				ops = append(ops, op.GetExprName()+":"+s)
			}
			parts = append(parts, strings.Join(ops, ","))
		}
		return strings.Join(parts, " ")
	case "eval", "check":
		// eval fam hook outnic spec...
		pkt := nftParseSpec(f[4:]).build()
		defer pkt.DecRef()
		fam, hook, out := nftFam(f[1]), stack.NFHook(nftU(f[2])), tcpip.NICID(nftU(f[3]))
		if f[0] == "check" {
			var ok bool
			switch hook {
			case stack.NFPrerouting:
				ok = e.nf.CheckPrerouting(pkt, nil, fam)
			case stack.NFInput:
				ok = e.nf.CheckInput(pkt, nil, fam)
			case stack.NFForward:
				ok = e.nf.CheckForward(pkt, nil, out, fam)
			case stack.NFOutput:
				ok = e.nf.CheckOutput(pkt, nil, out, fam)
			case stack.NFPostrouting:
				ok = e.nf.CheckPostrouting(pkt, nil, out, fam)
			case stack.NFIngress:
				ok = e.nf.CheckIngress(pkt, nil, fam)
			case stack.NFEgress:
				ok = e.nf.CheckEgress(pkt, nil, out, fam)
			}
			return fmt.Sprintf("%t %s", ok, nftPktBytes(pkt))
		}
		v, err := e.nf.EvaluateHook(fam, hook, pkt, nil, out)
		if err != nil {
			return nftErr(err)
		}
		return fmt.Sprintf("%s %s type=%d", nftVerdictStr(v), nftPktBytes(pkt), pkt.PktType)
	case "newset":
		ms := nlmsg.NewMessageSet(int32(nftI(f[3])), 1)
		return nftErr(e.nf.NewSet(nftAttrs(f[4]), nftFam(f[1]), uint16(nftU(f[2])), ms))
	case "newelems":
		ms := nlmsg.NewMessageSet(0, 1)
		return nftErr(e.nf.NewSetElements(nlmsg.AttrsView(nftUnhex(f[3])), nftFam(f[1]), uint16(nftU(f[2])), ms))
	case "delelems":
		ms := nlmsg.NewMessageSet(0, 1)
		return nftErr(e.nf.DeleteSetElements(nlmsg.AttrsView(nftUnhex(f[4])), nftFam(f[1]), uint16(nftU(f[2])), linux.NfTableMsgType(nftU(f[3])), ms))
	case "getset", "getelems":
		ms := nlmsg.NewMessageSet(0, 1)
		var err *syserr.AnnotatedError
		if f[0] == "getset" {
			err = e.nf.GetSet(nftAttrs(f[3]), nftFam(f[1]), uint16(nftU(f[2])), ms)
		} else {
			err = e.nf.GetSetElements(nftAttrs(f[3]), nftFam(f[1]), uint16(nftU(f[2])), ms)
		}
		if err != nil {
			return nftErr(err)
		}
		return nftMsgs(ms)
	case "compat":
		// compat fam type seq attrs
		ms := nlmsg.NewMessageSet(0, 1)
		hdr := linux.NetlinkMessageHeader{Type: uint16(nftU(f[2])), Seq: uint32(nftU(f[3]))}
		if err := e.nf.ProcessCompatMessage(hdr, ms, nftAttrs(f[4]), nftFam(f[1])); err != nil {
			return nftErr(err)
		}
		return nftMsgs(ms)
	case "copy":
		e.nf = e.nf.DeepCopy()
		return "ok"
	case "flush":
		return nftErr(e.nf.Flush(nftFam(f[1]), nftAttrs(f[3]), uint32(nftU(f[2]))))
	case "flushaf":
		return nftErr(e.nf.FlushAddressFamily(nftFam(f[1])))
	case "prune":
		e.nf.PruneUnused()
		return "ok"
	case "commit":
		var chains []*nftables.Chain
		for _, name := range f[3:] {
			c, res := e.chain(f[1], f[2], name)
			if c == nil {
				return res
			}
			chains = append(chains, c)
		}
		return nftErr(e.nf.CanCommitChains(chains))
	case "chainid":
		t, res := e.table(f[1], f[2])
		if t == nil {
			return res
		}
		c, err := t.GetChain(f[3])
		if err != nil {
			return nftErr(err)
		}
		t.RegisterChainID(uint32(nftU(f[4])), c)
		return "ok"
	case "stdprio":
		p, err := nftables.NewStandardPriority(f[1], nftFam(f[2]), stack.NFHook(nftU(f[3])))
		if err != nil {
			return nftErr(err)
		}
		return fmt.Sprintf("%d %s", p.GetValue(), p.String())
	case "linuxhook":
		h, err := nftables.StackHook(nftFam(f[1]), uint32(nftU(f[3])))
		return fmt.Sprintf("%t %d %s", nftables.ValidLinuxHook(nftFam(f[1]), nftables.BaseChainType(nftI(f[2])), uint32(nftU(f[3]))), h, nftErr(err))
	case "parseexpr":
		infos, err := nftables.ParseNestedExprs(nlmsg.AttrsView(nftUnhex(f[2])), int(nftI(f[1])))
		if err != nil {
			return nftErr(err)
		}
		var names []string
		for _, i := range infos {
			names = append(names, i.ExprName+":"+tcpHex(i.ExprData))
		}
		return orDash(strings.Join(names, ","))
	case "genid":
		e.nf.SetGenID(uint32(nftU(f[1])))
		return fmt.Sprintf("%d %d", e.nf.GetGenID(), e.nf.TableCount())
	}
	panic("unknown op " + f[0])
}

// ---- scenarios ----

const (
	nfIP     = "1"
	nfIP6    = "2"
	nfInet   = "3"
	nfArp    = "4"
	nfBridge = "5"
	nfNetdev = "6"
)

var (
	nftSrc4 = [4]byte{10, 0, 0, 2}
	nftDst4 = [4]byte{10, 0, 0, 1}
	nftSrc6 = [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 2}
	nftDst6 = [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}
)

func nftTCP4(sp, dp uint16, flags header.TCPFlags, nic uint32) nftPktSpec {
	pl := []byte("hello")
	th := nftTCP(sp, dp, flags, tcpip.AddrFrom4(nftSrc4), tcpip.AddrFrom4(nftDst4), pl)
	return nftPktSpec{nh: nftIPv4(6, nftSrc4, nftDst4, len(th)+len(pl), 0), th: th, pl: pl, net: 4, tp: 6, nic: nic}
}

func nftUDP4(sp, dp uint16, src, dst [4]byte, zero bool) nftPktSpec {
	pl := []byte{1, 2, 3, 4, 5, 6, 7}
	th := nftUDP(sp, dp, tcpip.AddrFrom4(src), tcpip.AddrFrom4(dst), pl, zero)
	return nftPktSpec{nh: nftIPv4(17, src, dst, len(th)+len(pl), 0), th: th, pl: pl, net: 4, tp: 17, nic: 2}
}

func nftTCP6(sp, dp uint16) nftPktSpec {
	pl := []byte("v6data")
	th := nftTCP(sp, dp, header.TCPFlagSyn, tcpip.AddrFrom16(nftSrc6), tcpip.AddrFrom16(nftDst6), pl)
	return nftPktSpec{nh: nftIPv6(6, nftSrc6, nftDst6, len(th)+len(pl)), th: th, pl: pl, net: 6, tp: 6, nic: 2}
}

// nftProbe is an IPv4 packet whose 64-byte transport header receives the registers.
func nftProbe(nic uint32) nftPktSpec {
	th := make([]byte, 64)
	for i := range th {
		th[i] = byte(i)
	}
	return nftPktSpec{nh: nftIPv4(253, nftSrc4, nftDst4, 64, 0), th: th, net: 4, tp: 253, nic: nic, mark: 0xabcdef01}
}

func h(b []byte) string { return tcpHex(b) }

func (e *nftEnv) scenarios() {
	r := rand.New(rand.NewPCG(2026, 12))
	_ = r
	// Validation helpers.
	e.run("new 1")
	for _, fam := range []string{"0", nfIP, nfIP6, nfInet, nfArp, nfBridge, nfNetdev, "7"} {
		for hook := 0; hook <= 7; hook++ {
			for _, name := range []string{"raw", "filter", "dstnat", "srcnat", "out", "security", "mangle", "bogus"} {
				if fam == "7" || hook == 7 {
					if name != "filter" {
						continue
					}
				}
				e.run(fmt.Sprintf("stdprio %s %s %d", name, fam, hook))
			}
		}
		for bc := 0; bc < 3; bc++ {
			for _, lh := range []int{0, 1, 2, 3, 4, 5, 6} {
				e.run(fmt.Sprintf("linuxhook %s %d %d", fam, bc, lh))
			}
		}
	}

	// Tables and chains.
	e.run("table 1 filter 1")
	e.run("table 1 filter 1")
	e.run("table 1 filter 0")
	e.run("table 9 bad 0")
	e.run("table 3 inet 0")
	e.run("gettable 1 filter 0")
	e.run("gettable 1 nope 0")
	e.run("gettable 2 nope 0")
	e.run("tablebyhandle 1 1 0")
	e.run("tablebyhandle 1 7 0")
	e.run("owner 1 filter 77")
	e.run("owner 1 filter 78")
	e.run("gettable 1 filter 78")
	e.run("gettable 1 filter 77")
	e.run("dormant 1 filter 1")
	e.run("dormant 1 filter 0")
	e.run("chain 1 filter input 0 0 1 - 0 1 0")
	e.run("chain 1 filter input 1 0 1 - 0 1 0")
	e.run("chain 1 filter input 0 0 1 - 0 1 0")
	e.run("chain 1 filter fwd 0 0 1 abcd 0 2 filter")
	e.run("chain 1 filter natin 0 0 1 - 1 2 0")
	e.run("chain 1 filter routeout 0 0 1 - 2 3 -150")
	e.run("chain 1 filter routein 0 0 1 - 2 1 -150")
	e.run("chain 1 filter badtype 0 0 1 - 5 1 0")
	e.run("chain 1 filter badhook 0 0 1 - 0 7 0")
	e.run("chain 1 filter egress 0 0 1 - 0 6 0")
	e.run("chain 1 filter user 0 0 1 -")
	e.run("chain 1 filter anon 0 4 1 -")
	e.run("chainpolicy 1 filter input 0")
	e.run("chainpolicy 1 filter input 5")
	e.run("chainpolicy 1 filter user 0")
	e.run("chainrename 1 filter user user2")
	e.run("chainrename 1 filter user2 input")
	e.run("chainrename 1 filter user2 user2")
	e.run("chainrename 1 filter user2 user")
	e.run("commit 1 filter anon")
	e.run("commit 1 filter user input")
	e.run("chaindel 1 filter routeout")
	e.run("chaindel 1 filter nothere")
	e.run("prune")
	e.run("chaindel 1 filter anon")
	e.run("chain 6 dev ingress 0 0 1 - 0 5 0")
	e.run("table 6 dev 0")
	e.run("chain 6 dev ingress 0 0 1 - 0 5 0")
	e.run("chain 6 dev egress 0 0 0 - 0 6 filter")
	e.run("chain 5 br x 0 0 1 -")
	e.run("table 4 arp 0")
	e.run("chain 4 arp in 0 0 1 - 0 1 filter")
	e.run("chain 4 arp out 0 0 1 - 0 3 0")
	e.run("chain 4 arp pre 0 0 1 - 0 0 0")
	e.run("genid 42")

	// Evaluate with no chains on other families.
	p := nftTCP4(1234, 80, header.TCPFlagSyn, 2)
	e.run("eval 2 1 0 " + p.String())
	e.run("eval 3 1 0 " + p.String())
	e.run("eval 1 7 0 " + p.String())
	e.run("eval 9 1 0 " + p.String())
	e.run("eval 5 1 0 " + p.String())
	e.run("eval 4 1 0 " + p.String())
	e.run("eval 6 5 0 " + p.String())

	e.scenarioVM(r)
	e.scenarioSets(r)
	e.scenarioJumps()
	e.scenarioMetaFibCt()
	e.scenarioNat()
	e.scenarioCompat()
	e.scenarioInterp(r)
	e.scenarioErrors(r)
	e.scenarioRandom(r)
}

// rule adds a rule from concatenated expressions.
func (e *nftEnv) rule(fam, tab, chain string, idx int, exprs ...[]byte) {
	e.run(fmt.Sprintf("rule %s %s %s %d %s", fam, tab, chain, idx, h(nftCat(exprs...))))
}

func (e *nftEnv) freshChain(fam, policy string) {
	e.run("new 7")
	e.run(fmt.Sprintf("table %s t 0", fam))
	e.run(fmt.Sprintf("chain %s t c 0 0 %s - 0 1 0", fam, policy))
	e.run(fmt.Sprintf("chain %s t probe 0 0 1 - 0 1 100", fam))
}

func (e *nftEnv) scenarioVM(r *rand.Rand) {
	// Immediate, compare, payload, bitwise, shifts, with register probes.
	probe := nftProbe(2)
	e.freshChain(nfIP, "1")
	e.rule(nfIP, "t", "c", -1,
		eImm(linux.NFT_REG_1, []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}),
		eImm(linux.NFT_REG32_08, []byte{0xaa, 0xbb, 0xcc, 0xdd}),
		eImm(linux.NFT_REG32_13, []byte{0x11, 0x22, 0x33}),
		ePayload(linux.NFT_PAYLOAD_NETWORK_HEADER, 12, 8, linux.NFT_REG_4),
		ePayload(linux.NFT_PAYLOAD_NETWORK_HEADER, 9, 1, linux.NFT_REG32_09),
	)
	e.rule(nfIP, "t", "c", -1, eProbe())
	e.run("eval 1 1 0 " + probe.String())
	e.run("dump 1 t c")

	for _, shift := range []uint32{0, 1, 7, 8, 13, 31, 32} {
		for _, blen := range []uint32{1, 3, 4, 5, 8, 16} {
			for _, op := range []uint32{linux.NFT_BITWISE_LSHIFT, linux.NFT_BITWISE_RSHIFT} {
				e.freshChain(nfIP, "1")
				e.rule(nfIP, "t", "c", -1,
					eImm(linux.NFT_REG_1, []byte{0x81, 0x42, 0x24, 0x18, 0xf0, 0x0f, 0x55, 0xaa, 1, 2, 3, 4, 5, 6, 7, 0x80}),
					eShift(linux.NFT_REG_1, linux.NFT_REG_2, blen, op, shift),
					eShift(linux.NFT_REG_1, linux.NFT_REG_1, blen, op, shift),
				)
				e.rule(nfIP, "t", "c", -1, eProbe())
				e.run("eval 1 1 0 " + probe.String())
			}
		}
	}
	e.run("dump 1 t c")
	for _, blen := range []uint32{1, 4, 6, 16, 17} {
		e.freshChain(nfIP, "1")
		mask := patternBytes(int(blen), uint64(blen))
		xor := patternBytes(int(blen), uint64(blen)+100)
		e.rule(nfIP, "t", "c", -1,
			eImm(linux.NFT_REG_1, []byte{0x81, 0x42, 0x24, 0x18, 0xf0, 0x0f, 0x55, 0xaa, 1, 2, 3, 4, 5, 6, 7, 0x80}),
			eBitwise(linux.NFT_REG_1, linux.NFT_REG_3, blen, mask, xor),
			eBitwise(linux.NFT_REG_1, linux.NFT_REG32_01, blen, mask, xor),
		)
		e.rule(nfIP, "t", "c", -1, eProbe())
		e.run("eval 1 1 0 " + probe.String())
		e.run("dump 1 t c")
	}
	// Comparisons of all operators against equal, lower, and higher data.
	for op := uint32(0); op <= 6; op++ {
		for _, d := range [][]byte{{0x0a, 0x00, 0x00, 0x02}, {0x0a, 0x00, 0x00, 0x01}, {0x0a, 0x00, 0x00, 0x03}, {0x0b}} {
			e.freshChain(nfIP, "0")
			e.rule(nfIP, "t", "c", -1, ePayload(linux.NFT_PAYLOAD_NETWORK_HEADER, 12, uint32(len(d)), linux.NFT_REG32_00),
				eCmp(op, linux.NFT_REG32_00, d), eVerdict(linux.NF_ACCEPT, ""))
			e.run("eval 1 1 0 " + nftTCP4(1000, 22, header.TCPFlagSyn, 2).String())
		}
	}
	// Payload loads from each base, including out-of-range loads and fragments.
	frag := nftTCP4(1000, 22, header.TCPFlagSyn, 2)
	frag.nh = nftIPv4(6, nftSrc4, nftDst4, len(frag.th)+len(frag.pl), 0x2000)
	frag2 := nftTCP4(1000, 22, header.TCPFlagSyn, 2)
	frag2.nh = nftIPv4(6, nftSrc4, nftDst4, len(frag2.th)+len(frag2.pl), 0x0010)
	withLL := nftTCP4(1000, 22, header.TCPFlagSyn, 2)
	withLL.ll = []byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0}
	for _, base := range []uint32{0, 1, 2, 3, 4} {
		for _, off := range []uint32{0, 2, 12, 18, 30} {
			e.freshChain(nfIP, "0")
			e.rule(nfIP, "t", "c", -1, ePayload(base, off, 4, linux.NFT_REG_2), eVerdict(linux.NF_ACCEPT, ""))
			e.rule(nfIP, "t", "c", -1, eProbe())
			for _, pk := range []nftPktSpec{withLL, frag, frag2, nftTCP6(5, 6)} {
				e.run("eval 1 1 0 " + pk.String())
			}
		}
	}
	// Payload writes with checksum updates.
	for _, base := range []uint32{linux.NFT_PAYLOAD_NETWORK_HEADER, linux.NFT_PAYLOAD_TRANSPORT_HEADER} {
		for _, off := range []uint32{0, 1, 2, 3, 12, 15, 16, 17} {
			for _, blen := range []uint32{1, 2, 3, 4} {
				for _, cs := range [][3]uint32{{0, 0, 0}, {1, 10, 0}, {1, 6, 0}, {1, 16, 0}, {0, 0, 1}, {1, 10, 1}, {2, 0, 0}, {1, 60, 0}} {
					if blen == 3 && off > 3 && cs[0] == 1 && cs[1] != 10 {
						continue
					}
					e.freshChain(nfIP, "1")
					e.rule(nfIP, "t", "c", -1, eImm(linux.NFT_REG_1, []byte{0xde, 0xad, 0xbe, 0xef, 0x12, 0x34, 0x56, 0x78, 9, 9, 9, 9, 9, 9, 9, 9}),
						ePayloadSet(base, off, blen, linux.NFT_REG_1, cs[0], cs[1], cs[2]))
					for _, pk := range []nftPktSpec{nftTCP4(1000, 22, header.TCPFlagSyn, 2), nftUDP4(53, 5353, nftSrc4, nftDst4, false), nftUDP4(53, 5353, nftSrc4, nftDst4, true)} {
						e.run("eval 1 1 0 " + pk.String())
					}
				}
			}
		}
	}
	e.run("dump 1 t c")
	// Counters and chain counters.
	e.freshChain(nfIP, "1")
	e.rule(nfIP, "t", "c", -1, eCounter(100, 5), eCounter(0, 0))
	e.run("chaincounter 1 t c " + h(nftCat(nftU64(linux.NFTA_COUNTER_PACKETS, 3), nftU64(linux.NFTA_COUNTER_BYTES, 1000))))
	e.run("chaincounter 1 t c " + h(nftU64(linux.NFTA_COUNTER_PACKETS, 3)))
	e.run("chaincounter 1 t c " + h(nftU32(linux.NFTA_COUNTER_PACKETS, 3)))
	for i := 0; i < 3; i++ {
		e.run("eval 1 1 0 " + nftTCP4(1000, uint16(22+i), header.TCPFlagSyn, 2).String())
	}
	e.run("dump 1 t c")
}

func setAttrs(table, name string, keyLen uint32, flags uint16, dataType int64, dataLen int64, extra ...[]byte) string {
	parts := [][]byte{nftStr(linux.NFTA_SET_TABLE, table), nftStr(linux.NFTA_SET_NAME, name), nftU32(linux.NFTA_SET_ID, 1),
		nftU32(linux.NFTA_SET_KEY_TYPE, 7), nftU32(linux.NFTA_SET_KEY_LEN, keyLen)}
	if flags != 0 {
		parts = append(parts, nftU32(linux.NFTA_SET_FLAGS, uint32(flags)))
	}
	if dataType >= 0 {
		parts = append(parts, nftU32(linux.NFTA_SET_DATA_TYPE, uint32(dataType)))
	}
	if dataLen >= 0 {
		parts = append(parts, nftU32(linux.NFTA_SET_DATA_LEN, uint32(dataLen)))
	}
	parts = append(parts, extra...)
	return h(nftCat(parts...))
}

func elemList(table, set string, elems ...[]byte) string {
	var list []byte
	for _, el := range elems {
		list = append(list, nftNest(linux.NFTA_LIST_ELEM, el)...)
	}
	return h(nftCat(nftStr(linux.NFTA_SET_ELEM_LIST_TABLE, table), nftStr(linux.NFTA_SET_ELEM_LIST_SET, set), nftNest(linux.NFTA_SET_ELEM_LIST_ELEMENTS, list)))
}

func elemKV(key, data []byte) []byte {
	b := nftNest(linux.NFTA_SET_ELEM_KEY, nftData(key))
	if data != nil {
		b = append(b, nftNest(linux.NFTA_SET_ELEM_DATA, nftData(data))...)
	}
	return b
}

func elemKVerdict(key []byte, code int32, chain string) []byte {
	return nftCat(nftNest(linux.NFTA_SET_ELEM_KEY, nftData(key)), nftNest(linux.NFTA_SET_ELEM_DATA, nftVerdict(code, chain)))
}

func (e *nftEnv) scenarioSets(r *rand.Rand) {
	e.freshChain(nfIP, "1")
	e.run("chain 1 t target 0 0 1 -")
	e.rule(nfIP, "t", "target", -1, eImm(linux.NFT_REG32_15, []byte{0x77, 0x66, 0x55, 0x44}))
	create := strconv.Itoa(linux.NLM_F_CREATE)
	excl := strconv.Itoa(linux.NLM_F_CREATE | linux.NLM_F_EXCL)
	// Set creation errors and variants.
	e.run("newset 1 " + create + " 0 " + setAttrs("t", "plain", 4, 0, -1, -1))
	e.run("newset 1 0 0 " + setAttrs("t", "m", 4, linux.NFT_SET_MAP, linux.NFT_DATA_VALUE, 4))
	e.run("newset 1 " + create + " 0 " + setAttrs("t", "m", 4, linux.NFT_SET_MAP, -1, -1))
	e.run("newset 1 " + create + " 0 " + setAttrs("t", "m", 4, linux.NFT_SET_MAP, linux.NFT_DATA_VALUE, -1))
	e.run("newset 1 " + create + " 0 " + setAttrs("t", "m", 4, linux.NFT_SET_MAP, linux.NFT_DATA_VALUE, 65))
	e.run("newset 1 " + create + " 0 " + setAttrs("t", "m", 0, linux.NFT_SET_MAP, linux.NFT_DATA_VALUE, 4))
	e.run("newset 1 " + create + " 0 " + setAttrs("t", "m", 4, 1<<15, linux.NFT_DATA_VALUE, 4))
	e.run("newset 1 " + create + " 0 " + setAttrs("t", "m", 4, linux.NFT_SET_MAP|linux.NFT_SET_OBJECT, linux.NFT_DATA_VALUE, 4))
	e.run("newset 1 " + create + " 0 " + setAttrs("t", "m", 4, linux.NFT_SET_ANONYMOUS|linux.NFT_SET_TIMEOUT, -1, -1))
	e.run("newset 1 " + create + " 0 " + setAttrs("t", "m", 4, linux.NFT_SET_CONSTANT|linux.NFT_SET_TIMEOUT, -1, -1))
	e.run("newset 1 " + create + " 0 " + setAttrs("t", "m", 4, 0, 5, -1))
	e.run("newset 1 " + create + " 0 " + setAttrs("t", "m", 4, linux.NFT_SET_MAP, 0xffffff01, 4))
	e.run("newset 1 " + create + " 0 " + setAttrs("t", "m", 4, linux.NFT_SET_MAP, linux.NFT_DATA_VALUE, 4, nftU32(linux.NFTA_SET_OBJ_TYPE, 1)))
	e.run("newset 1 " + create + " 0 " + setAttrs("t", "m", 4, linux.NFT_SET_MAP, linux.NFT_DATA_VALUE, 4, nftU64(linux.NFTA_SET_TIMEOUT, 1000)))
	e.run("newset 1 " + create + " 0 " + setAttrs("t", "m", 4, linux.NFT_SET_MAP, linux.NFT_DATA_VALUE, 4, nftU32(linux.NFTA_SET_GC_INTERVAL, 10)))
	e.run("newset 1 " + create + " 0 " + setAttrs("t", "m", 4, linux.NFT_SET_MAP, linux.NFT_DATA_VALUE, 4, nftU32(linux.NFTA_SET_POLICY, 9)))
	e.run("newset 1 " + create + " 0 " + setAttrs("t", "m", 4, linux.NFT_SET_MAP|linux.NFT_SET_CONCAT, linux.NFT_DATA_VALUE, 4))
	e.run("newset 9 " + create + " 0 " + setAttrs("t", "m", 4, linux.NFT_SET_MAP, linux.NFT_DATA_VALUE, 4))
	e.run("newset 1 " + create + " 0 " + setAttrs("nope", "m", 4, linux.NFT_SET_MAP, linux.NFT_DATA_VALUE, 4))
	// A value map, a verdict map, and a concat map with description and expressions.
	e.run("newset 1 " + create + " 0 " + setAttrs("t", "vmap", 4, linux.NFT_SET_MAP, linux.NFT_DATA_VALUE, 4,
		nftU32(linux.NFTA_SET_POLICY, linux.NFT_SET_POL_MEMORY), nftNla(linux.NFTA_SET_USERDATA, []byte{1, 2, 3}),
		nftNest(linux.NFTA_SET_DESC, nftU32(linux.NFTA_SET_DESC_SIZE, 3))))
	e.run("newset 1 " + create + " 0 " + setAttrs("t", "vmap", 4, linux.NFT_SET_MAP, linux.NFT_DATA_VALUE, 4,
		nftU32(linux.NFTA_SET_POLICY, linux.NFT_SET_POL_MEMORY)))
	e.run("newset 1 " + excl + " 0 " + setAttrs("t", "vmap", 4, linux.NFT_SET_MAP, linux.NFT_DATA_VALUE, 4))
	e.run("newset 1 " + strconv.Itoa(linux.NLM_F_CREATE|linux.NLM_F_REPLACE) + " 0 " + setAttrs("t", "vmap", 4, linux.NFT_SET_MAP, linux.NFT_DATA_VALUE, 4))
	e.run("newset 1 " + create + " 0 " + setAttrs("t", "vmap", 4, linux.NFT_SET_MAP, linux.NFT_DATA_VALUE, 4))
	e.run("newset 1 " + create + " 0 " + setAttrs("t", "verd", 2, linux.NFT_SET_MAP, int64(linux.NFT_DATA_VERDICT), -1,
		nftNest(linux.NFTA_SET_EXPR, nftStr(linux.NFTA_EXPR_NAME, "counter"))))
	concatDesc := nftNest(linux.NFTA_SET_DESC, nftNest(linux.NFTA_SET_DESC_CONCAT,
		nftNest(linux.NFTA_LIST_ELEM, nftU32(linux.NFTA_SET_FIELD_LEN, 4)), nftNest(linux.NFTA_LIST_ELEM, nftU32(linux.NFTA_SET_FIELD_LEN, 2))))
	e.run("newset 1 " + create + " 0 " + setAttrs("t", "cc", 8, linux.NFT_SET_MAP|linux.NFT_SET_CONCAT, linux.NFT_DATA_VALUE, 16, concatDesc,
		nftNest(linux.NFTA_SET_EXPRESSIONS, nftNest(linux.NFTA_LIST_ELEM, nftStr(linux.NFTA_EXPR_NAME, "counter")),
			nftNest(linux.NFTA_LIST_ELEM, nftStr(linux.NFTA_EXPR_NAME, "counter"), nftNest(linux.NFTA_EXPR_DATA, nftU64(linux.NFTA_COUNTER_BYTES, 9))))))
	e.run("newset 1 " + create + " 0 " + setAttrs("t", "cc2", 6, linux.NFT_SET_MAP|linux.NFT_SET_CONCAT, linux.NFT_DATA_VALUE, 16, concatDesc))
	e.run("newset 1 " + create + " 0 " + setAttrs("t", "to", 4, linux.NFT_SET_MAP|linux.NFT_SET_TIMEOUT, linux.NFT_DATA_VALUE, 4,
		nftU64(linux.NFTA_SET_TIMEOUT, 5000), nftU32(linux.NFTA_SET_GC_INTERVAL, 100)))
	for _, s := range []string{"vmap", "verd", "cc", "to", "nope"} {
		e.run("getset 1 0 " + h(nftCat(nftStr(linux.NFTA_SET_TABLE, "t"), nftStr(linux.NFTA_SET_NAME, s))))
	}
	e.run("getset 1 0 " + h(nftStr(linux.NFTA_SET_NAME, "vmap")))
	e.run("getset 1 0 " + h(nftCat(nftStr(linux.NFTA_SET_TABLE, "t"))))
	e.run("getset 1 0 " + h(nftCat(nftStr(linux.NFTA_SET_TABLE, "q"), nftStr(linux.NFTA_SET_NAME, "vmap"))))
	// Elements.
	k := func(b ...byte) []byte { return b }
	e.run("newelems 1 0 " + elemList("t", "vmap", elemKV(k(10, 0, 0, 2), k(0xa, 0xb, 0xc, 0xd)), elemKV(k(10, 0, 0, 3), k(1, 1, 1, 1))))
	e.run("newelems 1 0 " + elemList("t", "vmap", elemKV(k(10, 0, 0, 2), k(0xa, 0xb, 0xc, 0xd))))
	e.run("newelems 1 0 " + elemList("t", "vmap", elemKV(k(10, 0, 0, 2), k(0xa, 0xb, 0xc, 0xe))))
	e.run("newelems 1 " + strconv.Itoa(linux.NLM_F_EXCL) + " " + elemList("t", "vmap", elemKV(k(10, 0, 0, 2), k(0xa, 0xb, 0xc, 0xe))))
	e.run("newelems 1 0 " + elemList("t", "vmap", elemKV(k(10, 0, 0, 4), k(2, 2, 2, 2))))
	e.run("newelems 1 0 " + elemList("t", "vmap", elemKV(k(10, 0, 0, 5), k(2, 2, 2, 2))))
	e.run("newelems 1 0 " + elemList("t", "vmap", elemKV(k(10, 0, 0), k(2, 2, 2, 2))))
	e.run("newelems 1 0 " + elemList("t", "vmap", elemKV(k(10, 0, 0, 6), k(2, 2, 2))))
	e.run("newelems 1 0 " + elemList("t", "vmap", nftU32(linux.NFTA_SET_ELEM_FLAGS, uint32(linux.NFT_SET_ELEM_CATCHALL))))
	e.run("newelems 1 0 " + elemList("t", "vmap", nftCat(nftU32(linux.NFTA_SET_ELEM_FLAGS, uint32(linux.NFT_SET_ELEM_CATCHALL)), nftNest(linux.NFTA_SET_ELEM_DATA, nftData(k(9, 9, 9, 9))))))
	e.run("newelems 1 0 " + elemList("t", "vmap", nftCat(nftU32(linux.NFTA_SET_ELEM_FLAGS, uint32(linux.NFT_SET_ELEM_CATCHALL)), nftNest(linux.NFTA_SET_ELEM_DATA, nftData(k(9, 9, 9, 8))))))
	e.run("newelems 1 0 " + elemList("t", "vmap", nftCat(nftU32(linux.NFTA_SET_ELEM_FLAGS, uint32(linux.NFT_SET_ELEM_INTERVAL_END)), nftNest(linux.NFTA_SET_ELEM_KEY, nftData(k(1, 2, 3, 4))))))
	e.run("newelems 1 0 " + elemList("t", "vmap", nftCat(nftU32(linux.NFTA_SET_ELEM_FLAGS, 0x10), nftNest(linux.NFTA_SET_ELEM_KEY, nftData(k(1, 2, 3, 4))))))
	e.run("newelems 1 0 " + elemList("t", "vmap", nftCat(elemKV(k(1, 2, 3, 4), k(1, 1, 1, 1)), nftU64(linux.NFTA_SET_ELEM_TIMEOUT, 5))))
	e.run("newelems 1 0 " + elemList("t", "vmap", nftCat(elemKV(k(1, 2, 3, 4), k(1, 1, 1, 1)), nftStr(linux.NFTA_SET_ELEM_OBJREF, "o"))))
	e.run("newelems 1 0 " + elemList("t", "vmap", nftNest(linux.NFTA_SET_ELEM_KEY, nftData(k(1, 2, 3, 4)))))
	e.run("newelems 1 0 " + elemList("t", "nope", elemKV(k(1, 2, 3, 4), k(1, 1, 1, 1))))
	e.run("newelems 1 0 " + elemList("t", "to", nftCat(elemKV(k(1, 2, 3, 4), k(1, 1, 1, 1)), nftU64(linux.NFTA_SET_ELEM_EXPIRATION, 10))))
	e.run("newelems 1 0 " + elemList("t", "to", nftCat(elemKV(k(1, 2, 3, 5), k(1, 1, 1, 1)), nftU64(linux.NFTA_SET_ELEM_TIMEOUT, 7), nftU64(linux.NFTA_SET_ELEM_EXPIRATION, 10))))
	e.run("newelems 1 0 " + elemList("t", "to", nftCat(elemKV(k(1, 2, 3, 6), k(1, 1, 1, 1)), nftU64(linux.NFTA_SET_ELEM_TIMEOUT, 70), nftU64(linux.NFTA_SET_ELEM_EXPIRATION, 10), nftNla(linux.NFTA_SET_ELEM_USERDATA, k(5, 5)))))
	e.run("newelems 1 0 " + elemList("t", "verd", elemKVerdict(k(0, 22), linux.NF_DROP, ""), elemKVerdict(k(0, 80), linux.NFT_JUMP, "target"),
		elemKVerdict(k(0, 81), linux.NFT_GOTO, "missing"), elemKVerdict(k(1, 187), linux.NF_ACCEPT, "")))
	e.run("newelems 1 0 " + elemList("t", "verd", elemKVerdict(k(1, 187), linux.NF_ACCEPT, ""), elemKVerdict(k(0, 53), linux.NFT_RETURN, "")))
	e.run("newelems 1 0 " + elemList("t", "verd", nftCat(elemKVerdict(k(0, 25), linux.NF_DROP, ""), nftNest(linux.NFTA_SET_ELEM_EXPR, nftStr(linux.NFTA_EXPR_NAME, "counter")))))
	e.run("newelems 1 0 " + elemList("t", "verd", nftCat(elemKVerdict(k(0, 26), linux.NF_DROP, ""), nftNest(linux.NFTA_SET_ELEM_EXPR, nftStr(linux.NFTA_EXPR_NAME, "meta")))))
	e.run("newelems 1 0 " + elemList("t", "cc", nftCat(elemKV(k(10, 0, 0, 2, 0, 0x50, 0, 0), patternBytes(16, 5)), nftNest(linux.NFTA_SET_ELEM_EXPRESSIONS,
		nftNest(linux.NFTA_LIST_ELEM, nftStr(linux.NFTA_EXPR_NAME, "counter")), nftNest(linux.NFTA_LIST_ELEM, nftStr(linux.NFTA_EXPR_NAME, "counter"), nftNest(linux.NFTA_EXPR_DATA, nftU64(linux.NFTA_COUNTER_PACKETS, 4)))))))
	e.run("newelems 1 0 " + elemList("t", "cc", elemKV(k(10, 0, 0, 3, 0, 0x50, 0, 0), patternBytes(16, 6))))
	// Lookups.
	e.rule(nfIP, "t", "c", -1, ePayload(1, 12, 4, linux.NFT_REG32_00), eLookup("vmap", linux.NFT_REG32_00, linux.NFT_REG32_04, -1))
	e.rule(nfIP, "t", "c", -1, ePayload(2, 0, 4, linux.NFT_REG_1), eLookup("vmap", linux.NFT_REG_1, -1, -1))
	e.rule(nfIP, "t", "c", -1, eLookup("vmap", linux.NFT_REG32_00, -1, int64(linux.NFT_LOOKUP_F_INV)))
	e.rule(nfIP, "t", "c", -1, eLookup("vmap", linux.NFT_REG32_00, linux.NFT_REG32_15, 0))
	e.rule(nfIP, "t", "c", -1, eLookup("vmap", linux.NFT_REG32_00, linux.NFT_REG32_14, 2))
	e.rule(nfIP, "t", "c", -1, eLookup("nope", linux.NFT_REG32_00, linux.NFT_REG32_14, 0))
	e.rule(nfIP, "t", "c", -1, ePayload(1, 12, 4, linux.NFT_REG_1), ePayload(2, 0, 2, linux.NFT_REG32_01), eLookup("cc", linux.NFT_REG_1, linux.NFT_REG_3, 0))
	e.rule(nfIP, "t", "c", -1, ePayload(2, 2, 2, linux.NFT_REG32_00), eLookup("verd", linux.NFT_REG32_00, linux.NFT_REG_VERDICT, -1))
	e.rule(nfIP, "t", "c", -1, eProbe())
	e.run("dump 1 t c")
	for _, dp := range []uint16{22, 80, 81, 443, 25, 53, 9999} {
		for _, src := range [][4]byte{{10, 0, 0, 2}, {10, 0, 0, 3}, {10, 0, 0, 9}} {
			pk := nftTCP4(0x50, dp, header.TCPFlagSyn, 2)
			pk.nh = nftIPv4(6, src, nftDst4, len(pk.th)+len(pk.pl), 0)
			th := make([]byte, 64)
			copy(th, pk.th)
			pk.th = th
			e.run("eval 1 1 0 " + pk.String())
		}
	}
	e.run("dump 1 t c")
	e.run("dump 1 t target")
	for _, s := range []string{"vmap", "verd", "cc", "to", "nope"} {
		e.run("getelems 1 " + strconv.Itoa(linux.NLM_F_DUMP) + " " + h(nftCat(nftStr(linux.NFTA_SET_ELEM_LIST_TABLE, "t"), nftStr(linux.NFTA_SET_ELEM_LIST_SET, s))))
	}
	e.run("getelems 1 0 " + h(nftCat(nftStr(linux.NFTA_SET_ELEM_LIST_TABLE, "t"), nftStr(linux.NFTA_SET_ELEM_LIST_SET, "vmap"),
		nftNest(linux.NFTA_SET_ELEM_LIST_ELEMENTS, nftNest(linux.NFTA_LIST_ELEM, nftNest(linux.NFTA_SET_ELEM_KEY, nftData(k(10, 0, 0, 3))))))))
	e.run("getelems 1 0 " + h(nftCat(nftStr(linux.NFTA_SET_ELEM_LIST_TABLE, "t"), nftStr(linux.NFTA_SET_ELEM_LIST_SET, "vmap"),
		nftNest(linux.NFTA_SET_ELEM_LIST_ELEMENTS, nftNest(linux.NFTA_LIST_ELEM, nftU32(linux.NFTA_SET_ELEM_FLAGS, uint32(linux.NFT_SET_ELEM_CATCHALL)))))))
	e.run("getelems 1 0 " + h(nftCat(nftStr(linux.NFTA_SET_ELEM_LIST_TABLE, "t"), nftStr(linux.NFTA_SET_ELEM_LIST_SET, "verd"),
		nftNest(linux.NFTA_SET_ELEM_LIST_ELEMENTS, nftNest(linux.NFTA_LIST_ELEM, nftU32(linux.NFTA_SET_ELEM_FLAGS, uint32(linux.NFT_SET_ELEM_CATCHALL)))))))
	e.run("getelems 1 0 " + h(nftCat(nftStr(linux.NFTA_SET_ELEM_LIST_TABLE, "t"), nftStr(linux.NFTA_SET_ELEM_LIST_SET, "vmap"),
		nftNest(linux.NFTA_SET_ELEM_LIST_ELEMENTS, nftNest(linux.NFTA_LIST_ELEM, nftNest(linux.NFTA_SET_ELEM_KEY, nftData(k(10, 0, 0, 99))))))))
	e.run("getelems 1 0 " + h(nftCat(nftStr(linux.NFTA_SET_ELEM_LIST_TABLE, "t"), nftStr(linux.NFTA_SET_ELEM_LIST_SET, "vmap"))))
	// A copy keeps elements and bindings.
	e.run("copy")
	e.run("dump 1 t c")
	e.run("getelems 1 " + strconv.Itoa(linux.NLM_F_DUMP) + " " + h(nftCat(nftStr(linux.NFTA_SET_ELEM_LIST_TABLE, "t"), nftStr(linux.NFTA_SET_ELEM_LIST_SET, "verd"))))
	pk := nftTCP4(0x50, 80, header.TCPFlagSyn, 2)
	e.run("eval 1 1 0 " + pk.String())
	// Deletion.
	e.run("delelems 1 0 " + strconv.Itoa(int(linux.NFT_MSG_DELSETELEM)) + " " + elemList("t", "vmap", nftNest(linux.NFTA_SET_ELEM_KEY, nftData(k(10, 0, 0, 2)))))
	e.run("delelems 1 0 " + strconv.Itoa(int(linux.NFT_MSG_DELSETELEM)) + " " + elemList("t", "vmap", nftNest(linux.NFTA_SET_ELEM_KEY, nftData(k(10, 0, 0, 2)))))
	e.run("delelems 1 0 " + strconv.Itoa(int(linux.NFT_MSG_DESTROYSETELEM)) + " " + elemList("t", "vmap", nftNest(linux.NFTA_SET_ELEM_KEY, nftData(k(10, 0, 0, 2)))))
	e.run("delelems 1 0 " + strconv.Itoa(int(linux.NFT_MSG_DELSETELEM)) + " " + elemList("t", "vmap", nftU32(linux.NFTA_SET_ELEM_FLAGS, uint32(linux.NFT_SET_ELEM_CATCHALL))))
	e.run("delelems 1 0 " + strconv.Itoa(int(linux.NFT_MSG_DELSETELEM)) + " " + elemList("t", "vmap", nftU32(linux.NFTA_SET_ELEM_FLAGS, uint32(linux.NFT_SET_ELEM_CATCHALL))))
	e.run("delelems 1 0 " + strconv.Itoa(int(linux.NFT_MSG_DELSETELEM)) + " " + elemList("t", "vmap", nftU32(linux.NFTA_SET_ELEM_FLAGS, 0)))
	e.run("getelems 1 " + strconv.Itoa(linux.NLM_F_DUMP) + " " + h(nftCat(nftStr(linux.NFTA_SET_ELEM_LIST_TABLE, "t"), nftStr(linux.NFTA_SET_ELEM_LIST_SET, "vmap"))))
	e.run("delelems 1 0 " + strconv.Itoa(int(linux.NFT_MSG_DELSETELEM)) + " " + h(nftCat(nftStr(linux.NFTA_SET_ELEM_LIST_TABLE, "t"), nftStr(linux.NFTA_SET_ELEM_LIST_SET, "verd"))))
	e.run("getelems 1 " + strconv.Itoa(linux.NLM_F_DUMP) + " " + h(nftCat(nftStr(linux.NFTA_SET_ELEM_LIST_TABLE, "t"), nftStr(linux.NFTA_SET_ELEM_LIST_SET, "verd"))))
	e.run("dump 1 t target")
	e.run("eval 1 1 0 " + pk.String())
	// Many elements split the dump into several messages.
	e.run("newset 1 " + create + " 0 " + setAttrs("t", "big", 16, linux.NFT_SET_MAP, linux.NFT_DATA_VALUE, 64))
	for i := 0; i < 6; i++ {
		var els [][]byte
		for j := 0; j < 200; j++ {
			key := binary.BigEndian.AppendUint64(nil, uint64(i*200+j))
			els = append(els, nftCat(elemKV(append(key, 0, 0, 0, 0, 0, 0, 0, 0), patternBytes(64, uint64(j))), nftNla(linux.NFTA_SET_ELEM_USERDATA, patternBytes(20, uint64(i)))))
		}
		e.run("newelems 1 0 " + elemList("t", "big", els...))
	}
	e.run("getelems 1 " + strconv.Itoa(linux.NLM_F_DUMP) + " " + h(nftCat(nftStr(linux.NFTA_SET_ELEM_LIST_TABLE, "t"), nftStr(linux.NFTA_SET_ELEM_LIST_SET, "big"))))
	e.run("tabledel 1 t")
	e.run("tabledel 1 t")
}

func (e *nftEnv) scenarioJumps() {
	for _, kind := range []int32{linux.NFT_JUMP, linux.NFT_GOTO} {
		e.freshChain(nfIP, "0")
		e.run("chain 1 t a 0 0 1 -")
		e.run("chain 1 t b 0 0 1 -")
		e.rule(nfIP, "t", "c", -1, eImm(linux.NFT_REG32_00, []byte{1, 0, 0, 0}), eVerdict(kind, "a"))
		e.rule(nfIP, "t", "c", -1, eImm(linux.NFT_REG32_01, []byte{2, 0, 0, 0}))
		e.rule(nfIP, "t", "a", -1, eImm(linux.NFT_REG32_02, []byte{3, 0, 0, 0}), eVerdict(linux.NFT_JUMP, "b"))
		e.rule(nfIP, "t", "a", -1, eImm(linux.NFT_REG32_03, []byte{4, 0, 0, 0}), eVerdict(linux.NFT_RETURN, ""))
		e.rule(nfIP, "t", "a", -1, eImm(linux.NFT_REG32_04, []byte{5, 0, 0, 0}))
		e.rule(nfIP, "t", "b", -1, ePayload(1, 9, 1, linux.NFT_REG32_05), eCmp(linux.NFT_CMP_EQ, linux.NFT_REG32_05, []byte{17}), eVerdict(linux.NF_ACCEPT, ""))
		e.rule(nfIP, "t", "b", -1, eImm(linux.NFT_REG32_06, []byte{6, 0, 0, 0}))
		e.rule(nfIP, "t", "probe", -1, eProbe())
		e.rule(nfIP, "t", "b", -1, eVerdict(linux.NFT_JUMP, "a"))
		e.rule(nfIP, "t", "b", -1, eVerdict(linux.NFT_JUMP, "c"))
		e.rule(nfIP, "t", "b", -1, eVerdict(linux.NFT_JUMP, "b"))
		e.rule(nfIP, "t", "b", -1, eVerdict(linux.NFT_JUMP, "probe"))
		e.rule(nfIP, "t", "b", -1, eVerdict(linux.NFT_BREAK, ""))
		e.rule(nfIP, "t", "b", -1, eVerdict(linux.NFT_JUMP, "zz"))
		e.run("dump 1 t c")
		e.run("dump 1 t a")
		e.run("dump 1 t b")
		e.run("eval 1 1 0 " + nftProbe(2).String())
		e.run("eval 1 1 0 " + nftUDP4(1, 2, nftSrc4, nftDst4, false).String())
		e.run("chaindel 1 t a")
		e.run("rulebyhandle 1 t c 5")
		e.run("rulebyhandle 1 t c 6")
		e.run("rulebyhandle 1 t c 1")
		e.run("ruledel 1 " + strconv.Itoa(int(linux.NFT_MSG_DELRULE)) + " 0 " + h(nftCat(nftStr(linux.NFTA_RULE_TABLE, "t"), nftStr(linux.NFTA_RULE_CHAIN, "c"), nftU64(linux.NFTA_RULE_HANDLE, 5))))
		e.run("rulebyhandle 1 t c 5")
		e.run("rulebyhandle 1 t c 0")
		e.run("dump 1 t a")
		e.run("ruledel 1 " + strconv.Itoa(int(linux.NFT_MSG_DELRULE)) + " 0 " + h(nftCat(nftStr(linux.NFTA_RULE_TABLE, "t"), nftStr(linux.NFTA_RULE_CHAIN, "c"), nftU64(linux.NFTA_RULE_HANDLE, 99))))
		e.run("ruledel 1 " + strconv.Itoa(int(linux.NFT_MSG_DESTROYRULE)) + " 0 " + h(nftCat(nftStr(linux.NFTA_RULE_TABLE, "t"), nftStr(linux.NFTA_RULE_CHAIN, "c"), nftU64(linux.NFTA_RULE_HANDLE, 99))))
		e.run("ruledel 1 " + strconv.Itoa(int(linux.NFT_MSG_DESTROYRULE)) + " 0 " + h(nftCat(nftStr(linux.NFTA_RULE_TABLE, "x"))))
		e.run("ruledel 1 " + strconv.Itoa(int(linux.NFT_MSG_DELRULE)) + " 0 " + h(nftCat(nftStr(linux.NFTA_RULE_TABLE, "x"))))
		e.run("ruledel 1 " + strconv.Itoa(int(linux.NFT_MSG_DESTROYRULE)) + " 0 " + h(nftCat(nftStr(linux.NFTA_RULE_TABLE, "t"), nftStr(linux.NFTA_RULE_CHAIN, "x"))))
		e.run("ruledel 1 " + strconv.Itoa(int(linux.NFT_MSG_DELRULE)) + " 0 " + h(nftCat(nftStr(linux.NFTA_RULE_TABLE, "t"), nftStr(linux.NFTA_RULE_CHAIN, "c"), nftU32(linux.NFTA_RULE_HANDLE, 1))))
		e.run("ruledel 1 " + strconv.Itoa(int(linux.NFT_MSG_DELRULE)) + " 0 " + h(nftCat(nftStr(linux.NFTA_RULE_TABLE, "t"), nftStr(linux.NFTA_RULE_CHAIN, "b"))))
		e.run("dump 1 t b")
		e.run("dump 1 t a")
		e.run("ruledel 1 " + strconv.Itoa(int(linux.NFT_MSG_DELRULE)) + " 0 " + h(nftStr(linux.NFTA_RULE_TABLE, "t")))
		e.run("dump 1 t c")
		e.run("chaindel 1 t a")
	}
	// Deep jump chains hit the nested jump limit.
	e.freshChain(nfIP, "1")
	for i := 0; i < 18; i++ {
		e.run(fmt.Sprintf("chain 1 t j%d 0 0 1 -", i))
	}
	for i := 17; i > 0; i-- {
		e.rule(nfIP, "t", fmt.Sprintf("j%d", i-1), -1, eVerdict(linux.NFT_JUMP, fmt.Sprintf("j%d", i)))
	}
	e.rule(nfIP, "t", "c", -1, eVerdict(linux.NFT_JUMP, "j0"))
	e.run("eval 1 1 0 " + nftProbe(2).String())
	// Binding chains, ids, and rule indexes.
	e.freshChain(nfIP, "1")
	e.run("chain 1 t bind 0 4 1 -")
	e.run("chainid 1 t bind 7")
	e.rule(nfIP, "t", "c", -1, nftExpr("immediate", nftU32(linux.NFTA_IMMEDIATE_DREG, 0), nftNest(linux.NFTA_IMMEDIATE_DATA,
		nftNest(linux.NFTA_DATA_VERDICT, nftU32(linux.NFTA_VERDICT_CODE, nftU32of(linux.NFT_JUMP)), nftU32(linux.NFTA_VERDICT_CHAIN_ID, 7)))))
	e.rule(nfIP, "t", "c", -1, nftExpr("immediate", nftU32(linux.NFTA_IMMEDIATE_DREG, 0), nftNest(linux.NFTA_IMMEDIATE_DATA,
		nftNest(linux.NFTA_DATA_VERDICT, nftU32(linux.NFTA_VERDICT_CODE, nftU32of(linux.NFT_JUMP)), nftU32(linux.NFTA_VERDICT_CHAIN_ID, 8)))))
	e.rule(nfIP, "t", "c", -1, eVerdict(linux.NFT_GOTO, "bind"))
	e.rule(nfIP, "t", "c", -1, eVerdict(linux.NFT_GOTO, "c"))
	e.run("commit 1 t bind")
	e.run("dump 1 t bind")
	e.run("prune")
	e.run("chainid 1 t c 9")
	e.rule(nfIP, "t", "c", 0, eImm(linux.NFT_REG32_00, []byte{1, 1, 1, 1}))
	e.rule(nfIP, "t", "c", 2, eImm(linux.NFT_REG32_00, []byte{2, 2, 2, 2}))
	e.rule(nfIP, "t", "c", 9, eImm(linux.NFT_REG32_00, []byte{3, 3, 3, 3}))
	e.rule(nfIP, "t", "c", -2, eImm(linux.NFT_REG32_00, []byte{3, 3, 3, 3}))
	e.run("dump 1 t c")
	e.run("ruledel 1 " + strconv.Itoa(int(linux.NFT_MSG_DELRULE)) + " 0 " + h(nftCat(nftStr(linux.NFTA_RULE_TABLE, "t"), nftStr(linux.NFTA_RULE_CHAIN, "bind"))))
	// Policies of several base chains on one hook, dormant tables, and inet.
	e.run("new 3")
	e.run("table 1 a 0")
	e.run("table 1 b 0")
	e.run("table 3 i 0")
	e.run("chain 1 a c1 0 0 1 - 0 1 10")
	e.run("chain 1 b c2 0 0 0 - 0 1 10")
	e.run("chain 1 a c0 0 0 1 - 0 1 -10")
	e.run("chain 3 i c3 0 0 1 - 0 1 5")
	e.run("chain 3 i c4 0 0 1 - 0 0 5")
	e.rule(nfIP, "a", "c0", -1, eCounter(0, 0))
	e.rule(nfIP, "b", "c2", -1, eCounter(0, 0))
	e.rule(nfInet, "i", "c3", -1, eCounter(0, 0), eMeta(linux.NFT_META_NFPROTO, linux.NFT_REG32_00), eCmp(linux.NFT_CMP_EQ, linux.NFT_REG32_00, []byte{10}), eVerdict(linux.NF_DROP, ""))
	for _, pk := range []nftPktSpec{nftTCP4(1, 2, header.TCPFlagSyn, 2), nftTCP6(3, 4)} {
		e.run("eval 1 1 0 " + pk.String())
		e.run("eval 2 1 0 " + pk.String())
		e.run("dormant 1 b 1")
		e.run("eval 1 1 0 " + pk.String())
		e.run("dormant 1 b 0")
	}
	e.run("dump 1 a c0")
	e.run("dump 1 b c2")
	e.run("dump 3 i c3")
	e.run("copy")
	e.run("eval 2 1 0 " + nftTCP6(3, 4).String())
	e.run("dump 3 i c3")
	e.run("flush 0 0 " + h(nftStr(linux.NFTA_TABLE_NAME, "a")))
	e.run("eval 1 1 0 " + nftTCP4(1, 2, header.TCPFlagSyn, 2).String())
	e.run("owner 1 b 5")
	e.run("flush 1 6 -")
	e.run("eval 1 1 0 " + nftTCP4(1, 2, header.TCPFlagSyn, 2).String())
	e.run("flush 0 5 -")
	e.run("eval 1 1 0 " + nftTCP4(1, 2, header.TCPFlagSyn, 2).String())
	e.run("eval 2 1 0 " + nftTCP6(3, 4).String())
	e.run("tabledel 3 i")
	e.run("eval 2 1 0 " + nftTCP6(3, 4).String())
	e.run("flushaf 1")
	e.run("flushaf 9")
	e.run("gettable 1 b 0")
	e.run("check 1 1 0 " + nftTCP4(1, 2, header.TCPFlagSyn, 2).String())
}

func (e *nftEnv) scenarioMetaFibCt() {
	keys := []uint32{linux.NFT_META_LEN, linux.NFT_META_PROTOCOL, linux.NFT_META_NFPROTO, linux.NFT_META_L4PROTO, linux.NFT_META_SKUID,
		linux.NFT_META_SKGID, linux.NFT_META_MARK, linux.NFT_META_RTCLASSID, linux.NFT_META_PKTTYPE, linux.NFT_META_PRANDOM,
		linux.NFT_META_TIME_NS, linux.NFT_META_TIME_DAY, linux.NFT_META_TIME_HOUR, linux.NFT_META_OIF, linux.NFT_META_OIFNAME,
		linux.NFT_META_IIFNAME, linux.NFT_META_PRIORITY, linux.NFT_META_IIF, linux.NFT_META_CPU}
	for _, fam := range []string{nfIP, nfIP6} {
		for _, key := range keys {
			for _, reg := range []uint32{linux.NFT_REG_2, linux.NFT_REG32_07} {
				e.freshChain(fam, "1")
				e.run(fmt.Sprintf("chain %s t probe 0 0 1 - 0 3 100", fam))
				e.rule(fam, "t", "c", -1, eMeta(key, reg))
				e.rule(fam, "t", "probe", -1, eProbe())
				e.rule(fam, "t", "c", -1, eProbe())
				for _, nic := range []uint32{1, 2, 3, 9} {
					pk := nftProbe(nic)
					pk.typ = uint8(nic)
					e.run(fmt.Sprintf("eval %s 1 %d %s", fam, nic, pk.String()))
					e.run(fmt.Sprintf("eval %s 3 %d %s", fam, nic, pk.String()))
				}
				e.run("advance 3600000000017")
				v6 := nftTCP6(7, 8)
				th := make([]byte, 64)
				copy(th, v6.th)
				v6.th = th
				e.run(fmt.Sprintf("eval %s 1 0 %s", fam, v6.String()))
				noNet := nftProbe(2)
				noNet.nh = nil
				noNet.net = 0
				noNet.tp = 0
				e.run(fmt.Sprintf("eval %s 1 0 %s", fam, noNet.String()))
				e.run(fmt.Sprintf("dump %s t c", fam))
			}
			e.freshChain(fam, "1")
			e.rule(fam, "t", "c", -1, eImm(linux.NFT_REG32_00, []byte{4, 0, 0, 0}), eMetaSet(key, linux.NFT_REG32_00))
			e.run(fmt.Sprintf("eval %s 1 0 %s", fam, nftProbe(2).String()))
		}
	}
	// FIB lookups.
	type fibCase struct{ res, flags uint32 }
	var cases []fibCase
	for _, res := range []uint32{linux.NFT_FIB_RESULT_OIF, linux.NFT_FIB_RESULT_OIFNAME, linux.NFT_FIB_RESULT_ADDRTYPE, 0, 9} {
		for _, fl := range []uint32{0, linux.NFTA_FIB_F_SADDR, linux.NFTA_FIB_F_DADDR, linux.NFTA_FIB_F_SADDR | linux.NFTA_FIB_F_IIF,
			linux.NFTA_FIB_F_DADDR | linux.NFTA_FIB_F_IIF, linux.NFTA_FIB_F_DADDR | linux.NFTA_FIB_F_OIF, linux.NFTA_FIB_F_SADDR | linux.NFTA_FIB_F_DADDR,
			linux.NFTA_FIB_F_DADDR | linux.NFTA_FIB_F_PRESENT, linux.NFTA_FIB_F_SADDR | linux.NFTA_FIB_F_MARK, linux.NFTA_FIB_F_IIF | linux.NFTA_FIB_F_OIF | linux.NFTA_FIB_F_DADDR, 0x80} {
			cases = append(cases, fibCase{res, fl})
		}
	}
	addrs := [][4]byte{{10, 0, 0, 1}, {10, 0, 0, 2}, {10, 0, 0, 255}, {192, 168, 1, 7}, {8, 8, 8, 8}, {127, 0, 0, 1}, {0, 0, 0, 0}, {255, 255, 255, 255}, {224, 0, 0, 5}}
	for _, c := range cases {
		for _, hook := range []string{"0", "1", "2", "3", "4"} {
			e.freshChain(nfIP, "1")
			e.run(fmt.Sprintf("chain 1 t h 0 0 1 - 0 %s 0", hook))
			e.rule(nfIP, "t", "h", -1, eFib(linux.NFT_REG_1, c.res, c.flags), eProbe())
			if hook != "1" {
				continue
			}
			for i, src := range addrs {
				dst := addrs[(i*4+3)%len(addrs)]
				pk := nftProbe(uint32(i%4) + 1)
				pk.nh = nftIPv4(253, src, dst, 64, 0)
				e.run("eval 1 1 2 " + pk.String())
			}
			short := nftProbe(2)
			short.nh = short.nh[:12]
			e.run("eval 1 1 2 " + short.String())
		}
	}
	v6addrs := [][16]byte{nftSrc6, nftDst6, {15: 1}, {0xff, 0x02, 15: 1}, {0xfe, 0x80, 15: 9}, {}, {0x20, 0x01, 15: 5}}
	for _, c := range []fibCase{{1, linux.NFTA_FIB_F_DADDR}, {2, linux.NFTA_FIB_F_SADDR | linux.NFTA_FIB_F_IIF}, {3, linux.NFTA_FIB_F_DADDR}, {3, linux.NFTA_FIB_F_SADDR}} {
		e.freshChain(nfIP6, "1")
		e.rule(nfIP6, "t", "c", -1, eFib(linux.NFT_REG_1, c.res, c.flags), eProbe())
		for i, src := range v6addrs {
			for j, dst := range v6addrs {
				th := make([]byte, 64)
				th[0] = 0x87
				pk := nftPktSpec{nh: nftIPv6(58, src, dst, 64), th: th, net: 6, tp: 58, nic: uint32((i+j)%3) + 1}
				e.run("eval 2 1 0 " + pk.String())
			}
		}
	}
	// Conntrack expressions without and with tracked connections.
	ctKeys := []uint32{linux.NFT_CT_STATE, linux.NFT_CT_DIRECTION, linux.NFT_CT_STATUS, linux.NFT_CT_MARK, linux.NFT_CT_SECMARK, linux.NFT_CT_EXPIRATION,
		linux.NFT_CT_HELPER, linux.NFT_CT_L3PROTOCOL, linux.NFT_CT_SRC, linux.NFT_CT_DST, linux.NFT_CT_PROTOCOL, linux.NFT_CT_PROTO_SRC,
		linux.NFT_CT_PROTO_DST, linux.NFT_CT_LABELS, linux.NFT_CT_PKTS, linux.NFT_CT_BYTES, linux.NFT_CT_AVGPKT, linux.NFT_CT_ZONE,
		linux.NFT_CT_EVENTMASK, linux.NFT_CT_SRC_IP, linux.NFT_CT_DST_IP, linux.NFT_CT_SRC_IP6, linux.NFT_CT_DST_IP6, linux.NFT_CT_ID, 40}
	for _, fam := range []string{nfIP, nfIP6, nfInet} {
		for _, key := range ctKeys {
			for _, dir := range []int{-1, 0, 1, 2} {
				e.freshChain(fam, "1")
				e.rule(fam, "t", "c", -1, eCt(key, linux.NFT_REG_1, dir))
				if fam == nfInet {
					continue
				}
				e.rule(fam, "t", "probe", -1, eProbe())
				pk := nftTCP4(1000, 22, header.TCPFlagSyn, 2)
				th := make([]byte, 64)
				copy(th, pk.th)
				pk.th = th
				e.run(fmt.Sprintf("eval %s 0 0 %s", fam, pk.String()))
				e.run(fmt.Sprintf("eval %s 1 0 %s", fam, pk.String()))
				e.run(fmt.Sprintf("dump %s t c", fam))
			}
		}
	}
	e.freshChain(nfIP, "1")
	e.rule(nfIP, "t", "c", -1, nftExpr("ct", nftU32(linux.NFTA_CT_KEY, linux.NFT_CT_MARK), nftU32(linux.NFTA_CT_SREG, 1)))
	e.rule(nfIP, "t", "c", -1, nftExpr("ct", nftU32(linux.NFTA_CT_KEY, linux.NFT_CT_MARK), nftU32(linux.NFTA_CT_SREG, 1), nftU32(linux.NFTA_CT_DREG, 1)))
	e.rule(nfIP, "t", "c", -1, nftExpr("ct", nftU32(linux.NFTA_CT_KEY, linux.NFT_CT_MARK)))
	e.rule(nfIP, "t", "c", -1, nftExpr("ct", nftU32(linux.NFTA_CT_DREG, 1)))
}

func (e *nftEnv) scenarioNat() {
	// DNAT and SNAT through nat base chains, with conntrack.
	for _, v6 := range []bool{false, true} {
		fam := nfIP
		if v6 {
			fam = nfIP6
		}
		e.run("new 5")
		e.run(fmt.Sprintf("table %s nat 0", fam))
		e.run(fmt.Sprintf("chain %s nat pre 0 0 1 - 1 0 dstnat", fam))
		e.run(fmt.Sprintf("chain %s nat post 0 0 1 - 1 4 srcnat", fam))
		e.run(fmt.Sprintf("chain %s nat out 0 0 1 - 1 3 -100", fam))
		e.run(fmt.Sprintf("chain %s nat in 0 0 1 - 1 1 100", fam))
		e.run(fmt.Sprintf("table %s f 0", fam))
		e.run(fmt.Sprintf("chain %s f pre 0 0 1 - 0 0 -300", fam))
		e.run(fmt.Sprintf("chain %s f pre2 0 0 1 - 0 0 -150", fam))
		famNum := uint32(linux.NFPROTO_IPV4)
		addr := []byte{192, 168, 1, 50}
		if v6 {
			famNum = linux.NFPROTO_IPV6
			addr = []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x50}
		}
		e.rule(fam, "nat", "pre", -1, ePayload(2, 2, 2, linux.NFT_REG32_00), eCmp(linux.NFT_CMP_EQ, linux.NFT_REG32_00, []byte{0, 80}),
			eImm(linux.NFT_REG_1, addr), eImm(linux.NFT_REG_2, []byte{0x1f, 0x90}),
			eNat(1, famNum, linux.NFT_REG_1, -1, linux.NFT_REG_2, -1, -1))
		e.rule(fam, "nat", "pre", -1, ePayload(2, 2, 2, linux.NFT_REG32_00), eCmp(linux.NFT_CMP_EQ, linux.NFT_REG32_00, []byte{0, 81}),
			eImm(linux.NFT_REG_1, addr), eImm(linux.NFT_REG_2, addr), eNat(1, famNum, linux.NFT_REG_1, linux.NFT_REG_2, -1, -1, linux.NF_NAT_RANGE_NETMAP))
		e.rule(fam, "nat", "post", -1, eMasq(-1, -1, -1))
		e.rule(fam, "nat", "pre", -1, eMasq(-1, -1, -1))
		e.rule(fam, "f", "pre", -1, eCt(linux.NFT_CT_STATE, linux.NFT_REG32_00, -1), eCounter(0, 0))
		e.rule(fam, "f", "pre2", -1, eCt(linux.NFT_CT_STATE, linux.NFT_REG32_00, -1), eCmp(linux.NFT_CMP_EQ, linux.NFT_REG32_00, []byte{8, 0, 0, 0}), eCounter(0, 0))
		e.run(fmt.Sprintf("dump %s nat pre", fam))
		e.run(fmt.Sprintf("dump %s nat post", fam))
		for _, dp := range []uint16{80, 81, 22} {
			var pk nftPktSpec
			if v6 {
				pk = nftTCP6(40000, dp)
			} else {
				pk = nftTCP4(40000, dp, header.TCPFlagSyn, 2)
			}
			e.run(fmt.Sprintf("eval %s 0 0 %s", fam, pk.String()))
			e.run(fmt.Sprintf("eval %s 0 0 %s", fam, pk.String()))
			e.run(fmt.Sprintf("eval %s 1 0 %s", fam, pk.String()))
			e.run(fmt.Sprintf("eval %s 3 2 %s", fam, pk.String()))
			e.run(fmt.Sprintf("eval %s 4 2 %s", fam, pk.String()))
		}
		e.run(fmt.Sprintf("dump %s f pre", fam))
		e.run(fmt.Sprintf("dump %s f pre2", fam))
	}
	// NAT parse errors.
	e.freshChain(nfIP, "1")
	for _, ex := range [][]byte{
		eNat(0, linux.NFPROTO_IPV4, -1, -1, -1, -1, -1),
		eNat(0, linux.NFPROTO_IPV4, 1, -1, -1, -1, 0x1000),
		eNat(0, linux.NFPROTO_IPV6, 1, -1, -1, -1, -1),
		eNat(0, 99, 1, -1, -1, -1, -1),
		eNat(5, linux.NFPROTO_IPV4, 1, -1, -1, -1, -1),
		eNat(0, linux.NFPROTO_IPV4, 4, -1, -1, -1, -1),
		eNat(0, linux.NFPROTO_IPV4, 20, -1, -1, -1, -1),
		eNat(0, linux.NFPROTO_IPV4, 300, -1, -1, -1, -1),
		eNat(0, linux.NFPROTO_IPV4, -1, -1, 8, 23, -1),
		nftExpr("nat", nftU32(linux.NFTA_NAT_TYPE, 0), nftU32(linux.NFTA_NAT_REG_ADDR_MIN, 1)),
		eMasq(linux.NF_NAT_RANGE_PROTO_RANDOM, -1, -1),
		eMasq(0x1000, -1, -1),
		eMasq(-1, 1, 2),
		eMasq(-1, 0, -1),
		eMasq(-1, 15, -1),
	} {
		e.rule(nfIP, "t", "c", -1, ex)
		e.rule(nfIP, "t", "user", -1, ex)
	}
	e.run("chain 1 t user 0 0 1 -")
	e.rule(nfIP, "t", "user", -1, eMasq(linux.NF_NAT_RANGE_PROTO_RANDOM, 9, 10))
	e.run("dump 1 t user")
	e.run("chain 1 t pnat 0 0 1 - 1 4 0")
	e.rule(nfIP, "t", "pnat", -1, eMasq(-1, -1, -1))
	e.run("chain 1 t prenat 0 0 1 - 1 0 0")
	e.rule(nfIP, "t", "prenat", -1, eMasq(-1, -1, -1))
}

func xtBytes(v any) []byte {
	var b bytes.Buffer
	binary.Write(&b, binary.LittleEndian, v)
	return b.Bytes()
}

func (e *nftEnv) scenarioCompat() {
	// Revisions of the compat netlink request.
	for _, fam := range []string{nfIP, nfIP6, nfInet} {
		for _, name := range []string{"comment", "addrtype", "conntrack", "tcp", "udp", "MASQUERADE", "SNAT", "DNAT", "bogus"} {
			for _, isTarget := range []uint32{0, 1} {
				for _, rev := range []uint32{0, 1, 2, 3, 4} {
					attrs := nftCat(nftStr(linux.NFTA_COMPAT_NAME, name), nftU32(linux.NFTA_COMPAT_REV, rev), nftU32(linux.NFTA_COMPAT_TYPE, isTarget))
					e.run(fmt.Sprintf("compat %s %d 77 %s", fam, (linux.NFNL_SUBSYS_NFT_COMPAT<<8)|linux.NFNL_MSG_COMPAT_GET, h(attrs)))
				}
			}
		}
	}
	e.run(fmt.Sprintf("compat 1 %d 1 %s", 1, h(nftStr(linux.NFTA_COMPAT_NAME, "tcp"))))
	e.run(fmt.Sprintf("compat 1 0 1 %s", h(nftStr(linux.NFTA_COMPAT_NAME, "tcp"))))
	e.run(fmt.Sprintf("compat 1 0 1 %s", h(nftCat(nftStr(linux.NFTA_COMPAT_NAME, "tcp"), nftU32(linux.NFTA_COMPAT_REV, 0)))))
	e.run(fmt.Sprintf("compat 1 0 1 %s", h(nftU32(linux.NFTA_COMPAT_REV, 0))))
	// Matches and targets on packets.
	addrV0 := func(src, dst uint16, invS, invD uint32) []byte {
		return xtBytes(linux.XTAddrtypeInfo{Source: src, Dest: dst, InvertSource: invS, InvertDest: invD})
	}
	addrV1 := func(src, dst uint16, flags uint32) []byte {
		return xtBytes(linux.XTAddrtypeInfoV1{Source: src, Dest: dst, Flags: flags})
	}
	ct := func(rev int, match, inv, state uint16) []byte {
		switch rev {
		case 1:
			return xtBytes(linux.XTConntrackMtinfo{MatchFlags: match, InvertFlags: inv, StateMask: uint8(state)})
		case 2:
			return xtBytes(linux.XTConntrackMtinfo2{MatchFlags: match, InvertFlags: inv, StateMask: state})
		}
		return xtBytes(linux.XTConntrackMtinfo3{MatchFlags: match, InvertFlags: inv, StateMask: state})
	}
	for _, fam := range []string{nfIP, nfIP6, nfInet} {
		e.freshChain(fam, "1")
		e.run(fmt.Sprintf("chain %s t out 0 0 1 - 0 3 0", fam))
		matches := [][]byte{
			eXt("match", "comment", 0, make([]byte, 256)),
			eXt("match", "comment", 1, make([]byte, 256)),
			eXt("match", "comment", 0, make([]byte, 10)),
			eXt("match", "tcp", 0, make([]byte, 16)),
			eXt("match", "udp", 1, make([]byte, 16)),
			eXt("match", "udp", 2, make([]byte, 16)),
			eXt("match", "addrtype", 0, addrV0(linux.XT_ADDRTYPE_LOCAL, 0, 0, 0)),
			eXt("match", "addrtype", 0, addrV0(0, linux.XT_ADDRTYPE_LOCAL, 0, 1)),
			eXt("match", "addrtype", 0, make([]byte, 4)),
			eXt("match", "addrtype", 1, addrV1(linux.XT_ADDRTYPE_UNICAST, linux.XT_ADDRTYPE_LOCAL, 0)),
			eXt("match", "addrtype", 1, addrV1(linux.XT_ADDRTYPE_LOCAL, 0, linux.XT_ADDRTYPE_INVERT_SOURCE|linux.XT_ADDRTYPE_LIMIT_IFACE_IN)),
			eXt("match", "addrtype", 1, addrV1(0, linux.XT_ADDRTYPE_UNICAST|linux.XT_ADDRTYPE_BROADCAST, linux.XT_ADDRTYPE_LIMIT_IFACE_OUT)),
			eXt("match", "addrtype", 1, addrV1(0, 0, linux.XT_ADDRTYPE_LIMIT_IFACE_OUT|linux.XT_ADDRTYPE_LIMIT_IFACE_IN)),
			eXt("match", "addrtype", 2, addrV1(0, 0, 0)),
			eXt("match", "conntrack", 1, ct(1, linux.XT_CONNTRACK_STATE, 0, linux.XT_CONNTRACK_STATE_NEW)),
			eXt("match", "conntrack", 2, ct(2, linux.XT_CONNTRACK_STATE, linux.XT_CONNTRACK_STATE, linux.XT_CONNTRACK_STATE_INVALID)),
			eXt("match", "conntrack", 3, ct(3, linux.XT_CONNTRACK_STATE|linux.XT_CONNTRACK_DIRECTION, 0, linux.XT_CONNTRACK_STATE_ESTABLISHED|linux.XT_CONNTRACK_STATE_NEW)),
			eXt("match", "conntrack", 3, ct(3, linux.XT_CONNTRACK_STATE|linux.XT_CONNTRACK_DIRECTION, linux.XT_CONNTRACK_DIRECTION, linux.XT_CONNTRACK_STATE_INVALID)),
			eXt("match", "conntrack", 3, ct(3, 0x1, 0, 0)),
			eXt("match", "conntrack", 4, ct(3, 0, 0, 0)),
			eXt("match", "conntrack", 3, make([]byte, 10)),
			eXt("match", "nope", 0, []byte{1}),
			nftExpr("match", nftStr(linux.NFTA_MATCH_NAME, "tcp"), nftU32(linux.NFTA_MATCH_REV, 0)),
			nftExpr("match", nftStr(linux.NFTA_MATCH_NAME, "tcp"), nftU32(linux.NFTA_MATCH_REV, 300), nftNla(linux.NFTA_MATCH_INFO, []byte{})),
		}
		for _, m := range matches {
			e.rule(fam, "t", "c", -1, m, eCounter(0, 0))
			e.rule(fam, "t", "out", -1, m)
		}
		e.run(fmt.Sprintf("dump %s t c", fam))
		if fam != nfInet {
			for _, pk := range []nftPktSpec{nftTCP4(1, 2, header.TCPFlagSyn, 2), nftTCP4(1, 2, header.TCPFlagSyn, 1), nftUDP4(1, 2, nftSrc4, [4]byte{10, 0, 0, 255}, false), nftTCP6(3, 4)} {
				e.run(fmt.Sprintf("eval %s 1 0 %s", fam, pk.String()))
				e.run(fmt.Sprintf("eval %s 0 0 %s", fam, pk.String()))
			}
			e.run(fmt.Sprintf("dump %s t c", fam))
		}
	}
	// NAT targets in nat tables and elsewhere.
	nat0 := func(flags uint32, ip [4]byte, minp, maxp uint16, size uint32) []byte {
		return xtBytes(linux.NfNATIPV4MultiRangeCompat{RangeSize: size, RangeIPV4: linux.NfNATIPV4Range{Flags: flags, MinIP: ip, MaxIP: ip, MinPort: minp, MaxPort: maxp}})
	}
	nat1 := func(flags uint32, ip []byte, minp, maxp uint16) []byte {
		r := linux.NFNATRange{Flags: flags, MinProto: minp, MaxProto: maxp}
		copy(r.MinAddr[:], ip)
		copy(r.MaxAddr[:], ip)
		return xtBytes(r)
	}
	nat2 := func(flags uint32, ip []byte, minp, maxp uint16) []byte {
		r := linux.NFNATRange2{Flags: flags, MinProto: minp, MaxProto: maxp}
		copy(r.MinAddr[:], ip)
		return xtBytes(r)
	}
	be := func(p uint16) uint16 { return p>>8 | p<<8 }
	for _, fam := range []string{nfIP, nfIP6} {
		for _, tname := range []string{"nat", "other"} {
			e.run("new 9")
			e.run(fmt.Sprintf("table %s %s 0", fam, tname))
			e.run(fmt.Sprintf("chain %s %s pre 0 0 1 - 1 0 dstnat", fam, tname))
			e.run(fmt.Sprintf("chain %s %s post 0 0 1 - 1 4 srcnat", fam, tname))
			e.run(fmt.Sprintf("chain %s %s user 0 0 1 -", fam, tname))
			e.run(fmt.Sprintf("chain %s %s filt 0 0 1 - 0 0 0", fam, tname))
			ip6 := []byte{0x20, 0x01, 0x0d, 0xb8, 15: 0x77}
			targets := []struct {
				chain string
				x     []byte
			}{
				{"pre", eXt("target", "DNAT", 0, nat0(linux.NF_NAT_RANGE_MAP_IPS|linux.NF_NAT_RANGE_PROTO_SPECIFIED, [4]byte{192, 168, 1, 9}, be(8080), be(8081), 1))},
				{"pre", eXt("target", "DNAT", 0, nat0(linux.NF_NAT_RANGE_MAP_IPS, [4]byte{192, 168, 1, 9}, 0, 0, 2))},
				{"pre", eXt("target", "DNAT", 0, nat0(linux.NF_NAT_RANGE_PROTO_SPECIFIED, [4]byte{}, be(9), be(8), 1))},
				{"pre", eXt("target", "DNAT", 0, make([]byte, 8))},
				{"pre", eXt("target", "DNAT", 1, nat1(linux.NF_NAT_RANGE_MAP_IPS, append([]byte{192, 168, 1, 10}, ip6[4:]...), 0, 0))},
				{"pre", eXt("target", "DNAT", 2, nat2(linux.NF_NAT_RANGE_MAP_IPS|linux.NF_NAT_RANGE_PROTO_SPECIFIED, ip6, be(100), be(200)))},
				{"pre", eXt("target", "DNAT", 3, nat2(0, ip6, 0, 0))},
				{"pre", eXt("target", "DNAT", 2, make([]byte, 12))},
				{"post", eXt("target", "SNAT", 1, nat1(linux.NF_NAT_RANGE_MAP_IPS, []byte{10, 0, 0, 1}, 0, 0))},
				{"pre", eXt("target", "SNAT", 1, nat1(linux.NF_NAT_RANGE_MAP_IPS, []byte{10, 0, 0, 1}, 0, 0))},
				{"post", eXt("target", "DNAT", 1, nat1(linux.NF_NAT_RANGE_MAP_IPS, []byte{10, 0, 0, 1}, 0, 0))},
				{"filt", eXt("target", "DNAT", 1, nat1(linux.NF_NAT_RANGE_MAP_IPS, []byte{10, 0, 0, 1}, 0, 0))},
				{"user", eXt("target", "DNAT", 1, nat1(linux.NF_NAT_RANGE_MAP_IPS, []byte{10, 0, 0, 1}, 0, 0))},
				{"post", eXt("target", "MASQUERADE", 0, nat0(linux.NF_NAT_RANGE_PROTO_SPECIFIED, [4]byte{}, be(5000), be(6000), 1))},
				{"post", eXt("target", "MASQUERADE", 0, nat1(linux.NF_NAT_RANGE_PROTO_SPECIFIED, nil, be(5000), be(6000)))},
				{"post", eXt("target", "MASQUERADE", 0, nat0(linux.NF_NAT_RANGE_MAP_IPS, [4]byte{}, 0, 0, 1))},
				{"post", eXt("target", "MASQUERADE", 0, nat0(0, [4]byte{}, 0, 0, 3))},
				{"post", eXt("target", "MASQUERADE", 1, nat0(0, [4]byte{}, 0, 0, 1))},
				{"post", eXt("target", "MASQUERADE", 0, nat0(linux.NF_NAT_RANGE_PROTO_SPECIFIED, [4]byte{}, be(7000), be(6000), 1))},
				{"pre", eXt("target", "MASQUERADE", 0, nat0(0, [4]byte{}, 0, 0, 1))},
				{"post", eXt("target", "MASQUERADE", 0, make([]byte, 4))},
				{"post", eXt("target", "bogus", 0, nil)},
				{"post", nftExpr("target", nftStr(linux.NFTA_TARGET_NAME, "SNAT"), nftU32(linux.NFTA_TARGET_REV, 1))},
				{"post", eXt("target", "MASQUERADE", 0, nat0(0, [4]byte{}, 0, 0, 1))},
			}
			for _, t := range targets {
				e.rule(fam, tname, t.chain, -1, t.x)
			}
			for _, c := range []string{"pre", "post", "user"} {
				e.run(fmt.Sprintf("dump %s %s %s", fam, tname, c))
			}
			for _, pk := range []nftPktSpec{nftTCP4(40000, 80, header.TCPFlagSyn, 2), nftTCP4(300, 80, header.TCPFlagSyn, 2), nftUDP4(700, 53, nftSrc4, nftDst4, false), nftTCP6(1, 2)} {
				e.run(fmt.Sprintf("eval %s 0 0 %s", fam, pk.String()))
				e.run(fmt.Sprintf("eval %s 4 2 %s", fam, pk.String()))
			}
		}
	}
}

func (e *nftEnv) scenarioInterp(r *rand.Rand) {
	e.freshChain(nfIP, "1")
	texts := []string{
		"[ immediate reg 1 0x01020304 0x05060708 ]",
		"[ immediate reg 9 0xaabbccdd ]",
		"[ immediate reg 0 accept ]",
		"[ immediate reg 0 drop ]",
		"[ immediate reg 0 jump -> user ]",
		"[ immediate reg 0 goto -> table ]",
		"[ immediate reg 0 goto -> 9bad ]",
		"[ immediate reg 0 bogus ]",
		"[ immediate reg 1 0x01 0x02 extra ]",
		"[ immediate reg 1 xyz ]",
		"[ immediate reg 30 0x01020304 ]",
		"[ immediate reg 8 0x0102030405 ]",
		"[ cmp eq reg 1 0x0002000a ]\n[ immediate reg 0 accept ]",
		"[ cmp gte reg 9 0x00000001 ]",
		"[ cmp foo reg 1 0x01 ]",
		"[ cmp eq reg 1 0x0g ]",
		"[ cmp eq reg 1 0x012 ]",
		"[ cmp eq reg 1 0x01020304 0x01020304 0x01020304 0x01020304 0x01 ]",
		"[ payload load 4b @ network header + 12 => reg 1 ]",
		"[ payload load 4b @ transport header + 0 => reg 10 ]",
		"[ payload load 2b @ link header + 12 => reg 11 ]",
		"[ payload load 4b @ inner header + 12 => reg 1 ]",
		"[ payload load 20b @ network header + 0 => reg 1 ]",
		"[ payload load 4b @ network header + 300 => reg 1 ]",
		"[ payload load 4b @ network header - 12 => reg 1 ]",
		"[ payload load 4b @ network header + 0x0c => reg 0x01 ]",
		"[ payload write reg 1 => 4b @ network header + 12 csum_type 1 csum_off 10 csum_flags 0x0 ]",
		"[ payload write reg 1 => 2b @ transport header + 0 csum_type 1 csum_off 16 csum_flags 1 ]",
		"[ payload write reg 1 => 2b @ transport header + 0 csum_type 2 csum_off 16 csum_flags 1 ]",
		"[ payload write reg 1 => 2b @ transport header + 0 csum_type 0 csum_off 16 csum_flags 2 ]",
		"[ bitwise reg 1 = ( reg 2 & 0xffffffff ) ^ 0x00000000 ]",
		"[ bitwise reg 9 = ( reg 10 & 0x0000ffff ) ^ 0x00001234 ]",
		"[ bitwise reg 9 = ( reg 10 & 0x0000ffff 0x01 ) ^ 0x00001234 ]",
		"[ bitwise reg 9 = ( reg 10 & 0x0000ffff ) ^ 0x00001234 0x00 ]",
		"[ counter pkts 5 bytes 300 ]",
		"[ counter pkts x bytes 300 ]",
		"[ counter pkts 5 bytes 18446744073709551616 ]",
		"[ rt load nexthop4 => reg 1 ]",
		"[ rt load nexthop6 => reg 2 ]",
		"[ rt load tcpmss => reg 9 ]",
		"[ rt load classid => reg 9 ]",
		"[ rt load ipsec => reg 9 ]",
		"[ rt load bogus => reg 9 ]",
		"[ byteorder reg 1 = ntoh(reg 2, 4, 8) ]",
		"[ byteorder reg 2 = hton(reg 1, 2, 6) ]",
		"[ byteorder reg 9 = ntoh(reg 1, 8, 8) ]",
		"[ byteorder reg 1 = hton(reg 2, 3, 6) ]",
		"[ byteorder reg 1 = swap(reg 2, 4, 8) ]",
		"[ meta load len => reg 1 ]",
		"[ meta load mark => reg 9 ]",
		"[ meta load iifname => reg 9 ]",
		"[ meta load cpu => reg 1 ]",
		"[ meta load nope => reg 1 ]",
		"[ meta set pkttype with reg 9 ]",
		"[ meta set mark with reg 9 ]",
		"[ meta set len with reg 9 ]",
		"[ meta frob mark with reg 9 ]",
		"[ payload frob 4b ]",
		"[ frob ]",
		"[ immediate ]",
		"( immediate reg 1 0x01 )",
		"[ immediate reg 1 0x01 )",
		"[ meta load len => reg 1 ]\n\n   \n[ counter pkts 0 bytes 0 ]",
	}
	for _, t := range texts {
		e.run("irule 1 t c -1 " + h([]byte(t)))
	}
	e.run("chain 1 t user 0 0 1 -")
	e.run("irule 1 t c -1 " + h([]byte("[ immediate reg 0 jump -> user ]")))
	e.rule(nfIP, "t", "c", -1, eProbe())
	e.run("dump 1 t c")
	for _, pk := range []nftPktSpec{nftProbe(2), nftUDP4(5, 6, nftSrc4, nftDst4, false)} {
		e.run("eval 1 1 0 " + pk.String())
	}
	// Byteorder variants (the interpreter swaps the registers).
	for _, size := range []int{2, 4, 8} {
		for _, blen := range []int{2, 4, 6, 8, 16} {
			for _, op := range []string{"ntoh", "hton"} {
				e.freshChain(nfIP, "1")
				e.rule(nfIP, "t", "c", -1, eImm(linux.NFT_REG_1, patternBytes(16, 3)), eImm(linux.NFT_REG_2, patternBytes(16, 4)))
				e.run("irule 1 t c -1 " + h([]byte(fmt.Sprintf("[ byteorder reg 2 = %s(reg 1, %d, %d) ]", op, size, blen))))
				e.rule(nfIP, "t", "c", -1, eProbe())
				e.run("eval 1 1 0 " + nftProbe(2).String())
			}
		}
	}
}

func (e *nftEnv) scenarioErrors(r *rand.Rand) {
	e.freshChain(nfIP, "1")
	bad := [][]byte{
		nftExpr("bogus"),
		nftExpr("ranged"),
		nftExpr("last"),
		nftExpr("immediate"),
		nftExpr("immediate", nftU32(linux.NFTA_IMMEDIATE_DREG, 1)),
		nftExpr("immediate", nftU32(linux.NFTA_IMMEDIATE_DREG, 1), nftNest(linux.NFTA_IMMEDIATE_DATA)),
		nftExpr("immediate", nftU32(linux.NFTA_IMMEDIATE_DREG, 0), nftNest(linux.NFTA_IMMEDIATE_DATA, nftVerdict(77, ""))),
		nftExpr("immediate", nftU32(linux.NFTA_IMMEDIATE_DREG, 0), nftNest(linux.NFTA_IMMEDIATE_DATA, nftVerdict(linux.NFT_JUMP, ""))),
		nftExpr("immediate", nftU32(linux.NFTA_IMMEDIATE_DREG, 0), nftNest(linux.NFTA_IMMEDIATE_DATA, nftVerdict(linux.NFT_JUMP, "c"))),
		nftExpr("immediate", nftU32(linux.NFTA_IMMEDIATE_DREG, 0), nftNest(linux.NFTA_IMMEDIATE_DATA, nftVerdict(linux.NFT_JUMP, "zz"))),
		nftExpr("immediate", nftU32(linux.NFTA_IMMEDIATE_DREG, 0), nftNest(linux.NFTA_IMMEDIATE_DATA, nftNest(linux.NFTA_DATA_VERDICT, nftNla(linux.NFTA_VERDICT_CODE, []byte{1})))),
		nftExpr("immediate", nftU32(linux.NFTA_IMMEDIATE_DREG, 0), nftNest(linux.NFTA_IMMEDIATE_DATA, nftNest(linux.NFTA_DATA_VERDICT))),
		eImm(5, []byte{1}),
		eImm(24, []byte{1}),
		eImm(linux.NFT_REG_4, make([]byte, 17)),
		eImm(linux.NFT_REG32_15, make([]byte, 5)),
		eImm(linux.NFT_REG32_15, nil),
		eCmp(9, 1, []byte{1}),
		eCmp(0, 0, []byte{1}),
		nftExpr("cmp", nftU32(linux.NFTA_CMP_SREG, 1), nftU32(linux.NFTA_CMP_OP, 0)),
		nftExpr("cmp", nftNla(linux.NFTA_CMP_SREG, []byte{1}), nftU32(linux.NFTA_CMP_OP, 0)),
		nftExpr("cmp", nftU32(0, 1), nftU32(linux.NFTA_CMP_OP, 0)),
		nftExpr("cmp", nftU32(9, 1), nftU32(linux.NFTA_CMP_SREG, 1), nftU32(linux.NFTA_CMP_OP, 0), nftNest(linux.NFTA_CMP_DATA, nftData([]byte{1}))),
		ePayload(1, 300, 4, 1),
		ePayload(1, 0, 4, 0),
		ePayload(5, 0, 4, 1),
		ePayload(3, 0, 4, 1),
		ePayload(1, 0, 17, 1),
		ePayload(1, 0, 5, 9),
		nftExpr("payload", nftU32(linux.NFTA_PAYLOAD_BASE, 1)),
		nftExpr("payload", nftU32(linux.NFTA_PAYLOAD_SREG, 1), nftU32(linux.NFTA_PAYLOAD_DREG, 1)),
		ePayloadSet(1, 0, 4, 1, 3, 0, 0),
		ePayloadSet(1, 0, 4, 1, 0, 0, 2),
		ePayloadSet(1, 0, 4, 0, 0, 0, 0),
		eMeta(linux.NFT_META_OIFNAME, 9),
		eMeta(linux.NFT_META_LEN, 0),
		eMeta(linux.NFT_META_PRIORITY, 1),
		eMetaSet(linux.NFT_META_MARK, 1),
		eMetaSet(linux.NFT_META_PKTTYPE, 0),
		eMetaSet(linux.NFT_META_LEN, 1),
		nftExpr("meta", nftU32(linux.NFTA_META_KEY, 1)),
		nftExpr("meta", nftU32(linux.NFTA_META_KEY, 1), nftU32(linux.NFTA_META_SREG, 1), nftU32(linux.NFTA_META_DREG, 1)),
		nftExpr("meta", nftU32(linux.NFTA_META_KEY, 256), nftU32(linux.NFTA_META_DREG, 1)),
		eBitwise(1, 2, 4, []byte{1, 2, 3, 4}, []byte{1, 2, 3}),
		eBitwise(1, 2, 5, []byte{1, 2, 3, 4}, []byte{1, 2, 3, 4}),
		eBitwise(9, 2, 5, []byte{1, 2, 3, 4, 5}, []byte{1, 2, 3, 4, 5}),
		eBitwise(0, 2, 4, []byte{1, 2, 3, 4}, []byte{1, 2, 3, 4}),
		eShift(1, 2, 4, linux.NFT_BITWISE_LSHIFT, 32),
		eShift(1, 9, 8, linux.NFT_BITWISE_RSHIFT, 3),
		eShift(1, 2, 4, 7, 3),
		eShift(1, 2, 4, 300, 3),
		nftExpr("bitwise", nftU32(linux.NFTA_BITWISE_SREG, 1), nftU32(linux.NFTA_BITWISE_DREG, 1), nftU32(linux.NFTA_BITWISE_LEN, 4),
			nftU32(linux.NFTA_BITWISE_OP, linux.NFT_BITWISE_LSHIFT), nftNest(linux.NFTA_BITWISE_DATA, nftData([]byte{1}))),
		nftExpr("bitwise", nftU32(linux.NFTA_BITWISE_SREG, 1), nftU32(linux.NFTA_BITWISE_DREG, 1), nftU32(linux.NFTA_BITWISE_LEN, 4),
			nftU32(linux.NFTA_BITWISE_OP, linux.NFT_BITWISE_LSHIFT), nftNest(linux.NFTA_BITWISE_MASK, nftData([]byte{1}))),
		nftExpr("bitwise", nftU32(linux.NFTA_BITWISE_SREG, 1), nftU32(linux.NFTA_BITWISE_DREG, 1), nftU32(linux.NFTA_BITWISE_LEN, 4),
			nftNest(linux.NFTA_BITWISE_DATA, nftData([]byte{1, 0, 0, 0}))),
		nftExpr("bitwise", nftU32(linux.NFTA_BITWISE_SREG, 1), nftU32(linux.NFTA_BITWISE_DREG, 1), nftU32(linux.NFTA_BITWISE_LEN, 4)),
		nftExpr("counter", nftU32(linux.NFTA_COUNTER_BYTES, 1)),
		eFib(1, 0, 0),
		eFib(1, 0, 0x40),
		eFib(17, 0, 2),
		eFib(0, 0, 2),
		eCt(linux.NFT_CT_SRC, 1, -1),
		eCt(linux.NFT_CT_STATE, 1, 0),
		eCt(linux.NFT_CT_SRC, 1, 5),
		eCt(linux.NFT_CT_SRC, 9, 0),
		eLookup("x", 1, -1, -1),
		nftExpr("lookup", nftU32(linux.NFTA_LOOKUP_SREG, 1)),
		nftExpr("lookup", nftStr(linux.NFTA_LOOKUP_SET, "x")),
		eXt("match", "comment", 0, nil),
		nftCat(eImm(1, []byte{1}), nftNla(linux.NFTA_LIST_ELEM+1, nil)),
		nftNla(linux.NFTA_LIST_ELEM, nftNla(linux.NFTA_EXPR_DATA, nil)),
		[]byte{1, 2, 3},
	}
	for _, b := range bad {
		e.rule(nfIP, "t", "c", -1, b)
	}
	e.run("dump 1 t c")
	e.rule(nfIP, "nope", "c", -1, eImm(1, []byte{1}))
	e.rule(nfIP, "t", "nope", -1, eImm(1, []byte{1}))
	var many []byte
	for i := 0; i < 130; i++ {
		many = append(many, eCounter(0, 0)...)
	}
	e.rule(nfIP, "t", "c", -1, many)
	e.run("parseexpr 2 " + h(nftCat(eCounter(0, 0), eCounter(1, 1), eCounter(2, 2))))
	e.run("parseexpr 3 " + h(nftCat(eCounter(0, 0), eCounter(1, 1), eCounter(2, 2))))
	e.run("parseexpr 3 " + h(nftNla(linux.NFTA_LIST_ELEM, nftStr(linux.NFTA_EXPR_NAME, "x"))))
	e.run("parseexpr 3 -")
}

// scenarioRandom builds random rules from a palette and runs random packets.
func (e *nftEnv) scenarioRandom(r *rand.Rand) {
	regs16 := []uint32{1, 2, 3, 4}
	regs4 := []uint32{8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23}
	anyReg := func() uint32 {
		if r.IntN(2) == 0 {
			return regs16[r.IntN(4)]
		}
		return regs4[r.IntN(16)]
	}
	for sc := 0; sc < 60; sc++ {
		fam := []string{nfIP, nfIP6, nfInet}[r.IntN(3)]
		e.run(fmt.Sprintf("new %d", sc))
		e.run(fmt.Sprintf("table %s t 0", fam))
		e.run(fmt.Sprintf("chain %s t c 0 0 %d - 0 %d %d", fam, r.IntN(2), r.IntN(5), r.IntN(200)-100))
		e.run(fmt.Sprintf("chain %s t d 0 0 %d - 0 1 %d", fam, r.IntN(2), r.IntN(200)-100))
		e.run(fmt.Sprintf("chain %s t u 0 0 1 -", fam))
		e.run(fmt.Sprintf("chain %s t probe 0 0 1 - 0 1 150", fam))
		e.rule(fam, "t", "probe", -1, eProbe())
		for ri := 0; ri < 1+r.IntN(6); ri++ {
			var ex []byte
			for oi := 0; oi < 1+r.IntN(4); oi++ {
				switch r.IntN(12) {
				case 0:
					ex = append(ex, eImm(anyReg(), patternBytes(1+r.IntN(4), r.Uint64()))...)
				case 1:
					ex = append(ex, ePayload(uint32(r.IntN(3)), uint32(r.IntN(24)), uint32(1+r.IntN(4)), anyReg())...)
				case 2:
					ex = append(ex, eCmp(uint32(r.IntN(6)), anyReg(), patternBytes(1+r.IntN(4), r.Uint64()))...)
				case 3:
					n := 1 + r.IntN(4)
					ex = append(ex, eBitwise(anyReg(), anyReg(), uint32(n), patternBytes(n, r.Uint64()), patternBytes(n, r.Uint64()))...)
				case 4:
					ex = append(ex, eShift(anyReg(), anyReg(), uint32(1+r.IntN(4)), uint32(1+r.IntN(2)), uint32(r.IntN(33)))...)
				case 5:
					ex = append(ex, eMeta([]uint32{0, 1, 3, 15, 16, 17, 19, 20, 24}[r.IntN(9)], anyReg())...)
				case 6:
					ex = append(ex, eCounter(uint64(r.IntN(100)), uint64(r.IntN(10)))...)
				case 7:
					ex = append(ex, eVerdict([]int32{linux.NF_ACCEPT, linux.NF_DROP, linux.NFT_CONTINUE, linux.NFT_BREAK, linux.NFT_RETURN, linux.NFT_JUMP, linux.NFT_GOTO}[r.IntN(7)], "u")...)
				case 8:
					ex = append(ex, ePayloadSet(uint32(1+r.IntN(2)), uint32(r.IntN(20)), uint32(1+r.IntN(4)), anyReg(), uint32(r.IntN(2)), uint32(r.IntN(20)), uint32(r.IntN(2)))...)
				case 9:
					ex = append(ex, eFib(anyReg(), uint32(1+r.IntN(3)), []uint32{1, 2, 5, 6, 10}[r.IntN(5)])...)
				case 10:
					ex = append(ex, eCt([]uint32{0, 1, 3, 8, 9, 10}[r.IntN(6)], anyReg(), r.IntN(3)-1)...)
				case 11:
					ex = append(ex, eMetaSet(linux.NFT_META_PKTTYPE, anyReg())...)
				}
			}
			e.rule(fam, "t", []string{"c", "d", "u"}[r.IntN(3)], -1, ex)
		}
		e.run(fmt.Sprintf("dump %s t c", fam))
		e.run(fmt.Sprintf("dump %s t u", fam))
		for pi := 0; pi < 6; pi++ {
			var pk nftPktSpec
			switch r.IntN(4) {
			case 0:
				pk = nftTCP4(uint16(r.IntN(65536)), uint16(r.IntN(1024)), header.TCPFlagSyn, uint32(1+r.IntN(3)))
			case 1:
				pk = nftUDP4(uint16(r.IntN(65536)), 53, nftSrc4, nftDst4, r.IntN(2) == 0)
			case 2:
				pk = nftTCP6(uint16(r.IntN(65536)), 443)
			default:
				pk = nftProbe(uint32(1 + r.IntN(3)))
			}
			pk.mark = r.Uint32()
			hook := []int{0, 1, 2, 3, 4}[r.IntN(5)]
			evalFam := fam
			if fam == nfInet {
				evalFam = []string{nfIP, nfIP6}[r.IntN(2)]
			}
			e.run(fmt.Sprintf("eval %s %d %d %s", evalFam, hook, r.IntN(4), pk.String()))
		}
		if r.IntN(3) == 0 {
			e.run("copy")
			e.run(fmt.Sprintf("eval %s 1 0 %s", map[string]string{nfIP: nfIP, nfIP6: nfIP6, nfInet: nfIP}[fam], nftProbe(2).String()))
		}
		e.run(fmt.Sprintf("dump %s t c", fam))
		e.run(fmt.Sprintf("dump %s t d", fam))
	}
}

func goldenNftables(dir string) error {
	saved := time.Local
	time.Local = time.UTC
	defer func() { time.Local = saved }()
	nftables.EnableNFTables()
	return createText(filepath.Join(dir, "script.txt"), func(w *bufio.Writer) {
		e := &nftEnv{w: w}
		e.scenarios()
	})
}
