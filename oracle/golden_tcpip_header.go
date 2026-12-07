package main

// Golden data for pkg/tcpip/header. See golden_tcpip.go for the line format.

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/seqnum"
)

// fixedClock is a tcpip.Clock whose Now is a fixed Unix millisecond time.
type fixedClock struct{ ms int64 }

func (c fixedClock) Now() time.Time                              { return time.UnixMilli(c.ms) }
func (c fixedClock) NowMonotonic() tcpip.MonotonicTime           { return tcpip.MonotonicTime{} }
func (c fixedClock) AfterFunc(time.Duration, func()) tcpip.Timer { return nil }

func addrClass(a tcpip.Address) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%t %t %t %t %t %t %t %t %t %t",
		header.IsV4LinkLocalUnicastAddress(a), header.IsV4LinkLocalMulticastAddress(a), header.IsV4MulticastAddress(a), header.IsV4LoopbackAddress(a),
		header.IsV6MulticastAddress(a), header.IsV6UnicastAddress(a), header.IsV4MappedAddress(a), header.IsV6LinkLocalUnicastAddress(a),
		header.IsV6LinkLocalMulticastAddress(a), header.IsV6LoopbackAddress(a))
	scope, err := header.ScopeForIPv6Address(a)
	if err != nil {
		fmt.Fprintf(&b, " scope-err %s", err)
	} else {
		fmt.Fprintf(&b, " scope %d", scope)
	}
	if a.Len() == 16 {
		fmt.Fprintf(&b, " %t %s %d", header.IsSolicitedNodeAddr(a), header.SolicitedNodeAddr(a), header.V6MulticastScope(a))
		if header.IsV6MulticastAddress(a) {
			fmt.Fprintf(&b, " %s", header.EthernetAddressFromMulticastIPv6Address(a))
		}
	} else if a.Len() == 4 && header.IsV4MulticastAddress(a) {
		fmt.Fprintf(&b, " %s", header.EthernetAddressFromMulticastIPv4Address(a))
	}
	return b.String()
}

// ipv4OptSpec builds a random option serializer and its text form.
func ipv4OptSpec(r *rand.Rand) (header.IPv4OptionsSerializer, string) {
	n := r.IntN(9)
	if n == 0 {
		return nil, "-"
	}
	var s header.IPv4OptionsSerializer
	var t []string
	for i := 0; i < n; i++ {
		switch r.IntN(4) {
		case 0:
			s = append(s, &header.IPv4SerializableRouterAlertOption{})
			t = append(t, "ra")
		case 1:
			tag := uint16(r.Uint32())
			s = append(s, &header.IPv4SerializableExperimentOption{Tag: tag})
			t = append(t, fmt.Sprintf("ex:%d", tag))
		case 2:
			s = append(s, &header.IPv4SerializableNOPOption{})
			t = append(t, "nop")
		case 3:
			s = append(s, &header.IPv4SerializableListEndOption{})
			t = append(t, "end")
		}
	}
	return s, strings.Join(t, ",")
}

// ipv4Opts returns random IPv4 option bytes, mostly well formed.
func ipv4Opts(r *rand.Rand) []byte {
	var b []byte
	for len(b) < 40 {
		room := 40 - len(b)
		var o []byte
		switch r.IntN(10) {
		case 0:
			o = []byte{1}
		case 1:
			o = []byte{0}
		case 2:
			o = []byte{148, 4, byte(r.Uint32()), byte(r.Uint32())}
		case 3:
			o = []byte{30, 4, byte(r.Uint32()), byte(r.Uint32())}
		case 4:
			slots := 1 + r.IntN(4)
			o = append([]byte{7, byte(3 + 4*slots), byte(4 + 4*r.IntN(slots+1))}, rbytes(r, 4*slots)...)
		case 5:
			flg := []byte{0, 1, 3, 2}[r.IntN(4)]
			size := 4
			if flg != 0 {
				size = 8
			}
			slots := 1 + r.IntN(3)
			o = append([]byte{68, byte(4 + size*slots), byte(5 + size*r.IntN(slots+1)), byte(r.IntN(16))<<4 | flg}, rbytes(r, size*slots)...)
		case 6:
			o = rbytes(r, 1+r.IntN(6))
		case 7:
			o = []byte{byte(r.Uint32()), byte(r.IntN(8))}
			o = append(o, rbytes(r, int(o[1]))...)
		case 8:
			o = []byte{[]byte{68, 7, 148, 30}[r.IntN(4)], byte(r.IntN(6))}
			o = append(o, rbytes(r, int(o[1]))...)
		case 9:
			return b
		}
		if len(o) > room {
			return b
		}
		b = append(b, o...)
	}
	return b
}

func ipv4OptionItems(opts []byte) string {
	var items []string
	it := header.IPv4Options(opts).MakeIterator()
	ok := true
	for k := 0; k < 64; k++ {
		opt, done, pp := it.Next()
		if pp != nil {
			items = append(items, fmt.Sprintf("pp:%d:%t@%d", pp.Pointer, pp.NeedICMP, it.ErrCursor))
			ok = false
			break
		}
		if done {
			items = append(items, "done")
			break
		}
		var s string
		switch o := opt.(type) {
		case *header.IPv4OptionGeneric:
			s = fmt.Sprintf("g:%d:%d:%s", o.Type(), o.Size(), tcpHex(o.Contents()))
		case *header.IPv4OptionTimestamp:
			s = fmt.Sprintf("ts:%d:%d:%d:%d:%s", o.Size(), o.Pointer(), o.Flags(), o.Overflow(), tcpHex(o.Contents()))
		case *header.IPv4OptionRecordRoute:
			s = fmt.Sprintf("rr:%d:%d:%s", o.Size(), o.Pointer(), tcpHex(o.Contents()))
		case *header.IPv4OptionRouterAlert:
			s = fmt.Sprintf("ra:%d:%d", o.Size(), o.Value())
		case *header.IPv4OptionExperiment:
			s = fmt.Sprintf("ex:%d:%d:%s", o.Size(), o.Value(), tcpHex(o.Contents()))
		}
		items = append(items, fmt.Sprintf("%s@%d", s, it.ErrCursor))
	}
	if ok {
		// Rebuild the options: copy each option, push NOP and End.
		it := header.IPv4Options(opts).MakeIterator()
		for {
			opt, done, _ := it.Next()
			if done {
				break
			}
			if g, isGeneric := opt.(*header.IPv4OptionGeneric); isGeneric && g.Type() <= header.IPv4OptionNOPType {
				it.PushNOPOrEnd(g.Type())
				continue
			}
			rep := it.InitReplacement(opt)
			it.ConsumeBuffer(len(rep))
		}
		items = append(items, "rb:"+tcpHex(it.Finalize()))
	}
	return strings.Join(items, " ")
}

func goldenHeaderIPv4(w *bufio.Writer, r *rand.Rand) {
	for i := 0; i < 300; i++ {
		a := raddr(r, false)
		fmt.Fprintf(w, "cls %s => %s\n", tcpHex(a.AsSlice()), addrClass(a))
	}
	for i := 0; i < 300; i++ {
		a := raddr(r, true)
		fmt.Fprintf(w, "cls %s => %s\n", tcpHex(a.AsSlice()), addrClass(a))
	}
	for i := 0; i < 300; i++ {
		opts, spec := ipv4OptSpec(r)
		f := header.IPv4Fields{
			TOS: uint8(r.Uint32()), TotalLength: uint16(r.Uint32()), ID: uint16(r.Uint32()), Flags: uint8(r.IntN(8)),
			FragmentOffset: uint16(r.Uint32()), TTL: uint8(r.Uint32()), Protocol: uint8(r.Uint32()), Checksum: uint16(r.Uint32()),
			SrcAddr: raddr(r, false), DstAddr: raddr(r, false), Options: opts,
		}
		b := make([]byte, header.IPv4MaximumHeaderSize)
		header.IPv4(b).Encode(&f)
		fmt.Fprintf(w, "e4 %d %d %d %d %d %d %d %d %s %s %s => %d %s\n", f.TOS, f.TotalLength, f.ID, f.Flags, f.FragmentOffset, f.TTL, f.Protocol, f.Checksum,
			tcpHex(f.SrcAddr.AsSlice()), tcpHex(f.DstAddr.AsSlice()), spec, opts.Length(), tcpHex(b))
	}
	for i := 0; i < 400; i++ {
		opts := ipv4Opts(r)
		hl := header.IPv4MinimumSize + (len(opts)+3)&^3
		payload := rbytes(r, r.IntN(30))
		b := make([]byte, hl+len(payload))
		copy(b[header.IPv4MinimumSize:], opts)
		copy(b[hl:], payload)
		h := header.IPv4(b)
		h.Encode(&header.IPv4Fields{TOS: uint8(r.Uint32()), TotalLength: uint16(len(b)), ID: uint16(r.Uint32()), Flags: uint8(r.IntN(8)), FragmentOffset: uint16(r.Uint32()),
			TTL: uint8(r.Uint32()), Protocol: uint8(r.Uint32()), SrcAddr: raddr(r, false), DstAddr: raddr(r, false)})
		h.SetHeaderLength(uint8(hl))
		h.SetChecksum(^h.CalculateChecksum())
		switch r.IntN(8) {
		case 0:
			h.SetTotalLength(uint16(r.IntN(len(b) + 10)))
		case 1:
			b[0] = byte(r.Uint32())
		case 2:
			b[10] ^= 1
		case 3:
			b = b[:r.IntN(len(b))]
		}
		h = header.IPv4(b)
		var o strings.Builder
		valid := h.IsValid(len(b))
		fmt.Fprintf(&o, "%t", valid)
		if valid {
			tos, _ := h.TOS()
			fmt.Fprintf(&o, " %d %d %d %d %t %d %d %d %d %s %s %d %d %d %d %t %s %s %d",
				h.HeaderLength(), h.ID(), h.Protocol(), h.Flags(), h.More(), h.TTL(), h.FragmentOffset(), h.TotalLength(), h.Checksum(),
				h.SourceAddress(), h.DestinationAddress(), tos, h.PayloadLength(), h.CalculateChecksum(), header.IPVersion(b), h.IsChecksumValid(),
				tcpHex(h.Payload()), tcpHex(h.Options()), h.TransportProtocol())
		}
		fmt.Fprintf(w, "p4 %s => %s\n", tcpHex(b), o.String())
		if valid {
			fmt.Fprintf(w, "o4 %s => %s\n", tcpHex(h.Options()), ipv4OptionItems(h.Options()))
			ns, nd := raddr(r, false), raddr(r, false)
			h.SetSourceAddressWithChecksumUpdate(ns)
			h.SetDestinationAddressWithChecksumUpdate(nd)
			fmt.Fprintf(w, "u4 %s %s %s => %s %t\n", tcpHex(b[:h.HeaderLength()]), tcpHex(ns.AsSlice()), tcpHex(nd.AsSlice()), tcpHex(b[:h.HeaderLength()]), h.IsChecksumValid())
			partial, tl := uint16(r.Uint32()), uint16(r.Uint32())
			before := tcpHex(b[:h.HeaderLength()])
			h.EncodePartial(partial, tl)
			fmt.Fprintf(w, "ep4 %s %d %d => %s\n", before, partial, tl, tcpHex(b[:h.HeaderLength()]))
		}
	}
	for i := 0; i < 200; i++ {
		opts := ipv4Opts(r)
		fmt.Fprintf(w, "o4 %s => %s\n", tcpHex(opts), ipv4OptionItems(opts))
	}
	for i := 0; i < 200; i++ {
		flg := []byte{0, 1, 3, 2}[r.IntN(4)]
		size := 4
		if flg != 0 {
			size = 8
		}
		slots := 1 + r.IntN(4)
		o := append([]byte{68, byte(4 + size*slots), byte(5 + size*r.IntN(slots)), byte(r.IntN(16))<<4 | flg}, rbytes(r, size*slots)...)
		addr := raddr(r, false)
		if r.IntN(2) == 0 && flg == 3 {
			addr = tcpip.AddrFrom4Slice(o[o[2]-1:][:4])
		}
		ms := r.Int64N(1 << 42)
		in := tcpHex(o)
		ts := header.IPv4OptionTimestamp(o)
		ovf := ts.IncOverflow()
		ts.UpdateTimestamp(addr, fixedClock{ms})
		fmt.Fprintf(w, "ts %s %s %d => %d %s\n", in, tcpHex(addr.AsSlice()), ms, ovf, tcpHex(o))
	}
	for i := 0; i < 50; i++ {
		slots := 1 + r.IntN(4)
		o := append([]byte{7, byte(3 + 4*slots), byte(4 + 4*r.IntN(slots))}, rbytes(r, 4*slots)...)
		addr := raddr(r, false)
		in := tcpHex(o)
		rro := header.IPv4OptionRecordRoute(o)
		rro.StoreAddress(addr)
		fmt.Fprintf(w, "rr %s %s => %s\n", in, tcpHex(addr.AsSlice()), tcpHex(o))
	}
}

// ipv6ExtSpec builds a random extension header serializer and its text form.
func ipv6ExtSpec(r *rand.Rand) (header.IPv6ExtHdrSerializer, string) {
	n := r.IntN(4)
	if n == 0 {
		return nil, "-"
	}
	var s header.IPv6ExtHdrSerializer
	var t []string
	for i := 0; i < n; i++ {
		switch r.IntN(3) {
		case 0:
			var h header.IPv6SerializableHopByHopExtHdr
			var vals []string
			for j := r.IntN(4); j > 0; j-- {
				v := header.IPv6RouterAlertValue(r.IntN(4))
				h = append(h, &header.IPv6RouterAlertOption{Value: v})
				vals = append(vals, fmt.Sprint(v))
			}
			s = append(s, h)
			t = append(t, "hbh:"+strings.Join(vals, "/"))
		case 1:
			v := uint16(r.Uint32())
			s = append(s, &header.IPv6ExperimentExtHdr{Value: v})
			t = append(t, fmt.Sprintf("exp:%d", v))
		case 2:
			f := &header.IPv6SerializableFragmentExtHdr{FragmentOffset: uint16(r.IntN(1 << 13)), M: r.IntN(2) == 0, Identification: r.Uint32()}
			s = append(s, f)
			t = append(t, fmt.Sprintf("frag:%d:%t:%d", f.FragmentOffset, f.M, f.Identification))
		}
	}
	return s, strings.Join(t, ",")
}

var extIDs = []byte{0, 43, 44, 60, 51, 59, 253, 6, 17, 58}

// ipv6Exts returns random extension header bytes starting with type first.
func ipv6Exts(r *rand.Rand, first byte) []byte {
	var b []byte
	cur := first
	for k := 0; k < 4; k++ {
		next := extIDs[r.IntN(len(extIDs))]
		var h []byte
		switch cur {
		case 0, 43, 60:
			l := r.IntN(3)
			h = append([]byte{next, byte(l)}, rbytes(r, 6+8*l)...)
			if cur == 43 && r.IntN(2) == 0 {
				h[2] = 0
			}
		case 44:
			h = append([]byte{next, 0}, rbytes(r, 6)...)
			if r.IntN(2) == 0 {
				h[2], h[3] = 0, h[3]&7
			}
		case 51:
			l := r.IntN(4)
			h = append([]byte{next, byte(l)}, rbytes(r, (l+2)*4-2)...)
		case 253:
			h = append([]byte{next, 0}, rbytes(r, 6)...)
		default:
			return append(b, rbytes(r, r.IntN(8))...)
		}
		b = append(b, h...)
		cur = next
		if r.IntN(8) == 0 {
			b = b[:r.IntN(len(b)+1)]
			return b
		}
	}
	return b
}

// tryParseLoops reports whether IPv6.TryParseTransportProtocol would spin:
// Go computes header lengths in uint8, so some length bytes yield zero.
func tryParseLoops(b []byte) bool {
	if len(b) < header.IPv6MinimumSize {
		return false
	}
	data := b[header.IPv6MinimumSize:]
	nxt := b[header.IPv6NextHeaderOffset]
	for header.IsExtensionHeader(nxt) {
		if len(data) < 2 {
			return false
		}
		l := 0
		switch nxt {
		case 44:
			if len(data) < 8 || binary.BigEndian.Uint16(data[2:4])&^7 != 0 {
				return false
			}
			l = 8
		case 0, 43, 60:
			l = int(data[1]+1) * 8
		case 51:
			l = int(data[1]+2) * 4
		default:
			return false
		}
		if l > len(data) {
			return false
		}
		if l == 0 {
			return true
		}
		nxt = data[0]
		data = data[l:]
	}
	return false
}

func ipv6OptionItems(it header.IPv6OptionsExtHdrOptionsIterator) string {
	var items []string
	for k := 0; k < 64; k++ {
		opt, done, err := it.Next()
		if err != nil {
			items = append(items, fmt.Sprintf("oerr=%s@%d", err, it.OptionOffset()))
			break
		}
		if done {
			items = append(items, fmt.Sprintf("odone@%d", it.OptionOffset()))
			break
		}
		switch o := opt.(type) {
		case *header.IPv6RouterAlertOption:
			items = append(items, fmt.Sprintf("ra=%d/%d@%d", o.Value, o.UnknownAction(), it.OptionOffset()))
		case *header.IPv6UnknownExtHdrOption:
			items = append(items, fmt.Sprintf("unk=%d/%d/%s@%d", o.Identifier, o.UnknownAction(), tcpHex(o.Data.AsSlice()), it.OptionOffset()))
		}
	}
	return strings.Join(items, ",")
}

func ipv6PayloadItems(next byte, payload []byte) string {
	it := header.MakeIPv6PayloadIterator(header.IPv6ExtensionHeaderIdentifier(next), buffer.MakeWithData(append([]byte(nil), payload...)))
	var items []string
	for k := 0; k < 64; k++ {
		h, done, err := it.Next()
		pos := fmt.Sprintf("@%d/%d/%d", it.HeaderOffset(), it.ParseOffset(), it.NextHeaderIdentifier())
		if err != nil {
			items = append(items, "err:"+err.Error()+pos)
			break
		}
		if done {
			items = append(items, "done"+pos)
			break
		}
		var s string
		switch h := h.(type) {
		case header.IPv6HopByHopOptionsExtHdr:
			s = "hbh:" + optsHeaderItems(h.Iter)
		case header.IPv6DestinationOptionsExtHdr:
			s = "dst:" + optsHeaderItems(h.Iter)
		case header.IPv6RoutingExtHdr:
			s = fmt.Sprintf("rt:%d:%s", h.SegmentsLeft(), tcpHex(h.Buf.AsSlice()))
		case header.IPv6FragmentExtHdr:
			s = fmt.Sprintf("frag:%d:%t:%d:%t", h.FragmentOffset(), h.More(), h.ID(), h.IsAtomic())
		case header.IPv6ExperimentExtHdr:
			s = fmt.Sprintf("exp:%d", h.Value)
		case header.IPv6RawPayloadHeader:
			s = fmt.Sprintf("raw:%d:%s", h.Identifier, tcpHex(h.Buf.Flatten()))
		default:
			s = fmt.Sprintf("unknown %T", h)
		}
		items = append(items, s+pos)
	}
	return strings.Join(items, " | ")
}

// optsHeaderItems prints the option bytes of a hop-by-hop or destination
// options header and then iterates over them. The iterator consumes the
// header's view, so the bytes are read first through a second iterator copy.
func optsHeaderItems(iter func() header.IPv6OptionsExtHdrOptionsIterator) string {
	return ipv6OptionItems(iter())
}

func goldenHeaderIPv6(w *bufio.Writer, r *rand.Rand) {
	for i := 0; i < 300; i++ {
		exts, spec := ipv6ExtSpec(r)
		f := header.IPv6Fields{
			TrafficClass: uint8(r.Uint32()), FlowLabel: r.Uint32(), PayloadLength: uint16(r.Uint32()),
			TransportProtocol: tcpip.TransportProtocolNumber(r.IntN(256)), HopLimit: uint8(r.Uint32()),
			SrcAddr: raddr(r, true), DstAddr: raddr(r, true), ExtensionHeaders: exts,
		}
		b := make([]byte, header.IPv6MinimumSize+exts.Length())
		header.IPv6(b).Encode(&f)
		fmt.Fprintf(w, "e6 %d %d %d %d %d %s %s %s => %d %s\n", f.TrafficClass, f.FlowLabel, f.PayloadLength, f.TransportProtocol, f.HopLimit,
			tcpHex(f.SrcAddr.AsSlice()), tcpHex(f.DstAddr.AsSlice()), spec, exts.Length(), tcpHex(b))
	}
	for i := 0; i < 500; i++ {
		first := extIDs[r.IntN(len(extIDs))]
		exts := ipv6Exts(r, first)
		b := make([]byte, header.IPv6MinimumSize+len(exts))
		copy(b[header.IPv6MinimumSize:], exts)
		h := header.IPv6(b)
		h.Encode(&header.IPv6Fields{TrafficClass: uint8(r.Uint32()), FlowLabel: r.Uint32(), PayloadLength: uint16(len(exts)),
			TransportProtocol: tcpip.TransportProtocolNumber(first), HopLimit: uint8(r.Uint32()), SrcAddr: raddr(r, true), DstAddr: raddr(r, true)})
		switch r.IntN(6) {
		case 0:
			h.SetPayloadLength(uint16(r.IntN(len(exts) + 10)))
		case 1:
			b[0] = byte(r.Uint32())
		case 2:
			b = b[:r.IntN(len(b))]
		}
		if tryParseLoops(b) {
			continue
		}
		h = header.IPv6(b)
		var o strings.Builder
		valid := h.IsValid(len(b))
		fmt.Fprintf(&o, "%t", valid)
		if len(b) >= header.IPv6MinimumSize {
			tc, fl := h.TOS()
			proto, ok := h.TryParseTransportProtocol()
			fmt.Fprintf(&o, " %d %d %d %d %d %s %s %d %d %t %d %d", h.PayloadLength(), h.NextHeader(), h.HopLimit(), tc, fl, h.SourceAddress(), h.DestinationAddress(),
				h.TransportProtocol(), proto, ok, h.Checksum(), header.IPVersion(b))
			if valid {
				fmt.Fprintf(&o, " %s", tcpHex(h.Payload()))
			}
		}
		fmt.Fprintf(w, "p6 %s => %s\n", tcpHex(b), o.String())
		if len(b) >= header.IPv6MinimumSize {
			fmt.Fprintf(w, "it6 %d %s => %s\n", h.NextHeader(), tcpHex(b[header.IPv6MinimumSize:]), ipv6PayloadItems(h.NextHeader(), b[header.IPv6MinimumSize:]))
		}
	}
	// Options headers with crafted option lists.
	for i := 0; i < 300; i++ {
		var opts []byte
		for k := r.IntN(6); k > 0; k-- {
			switch r.IntN(7) {
			case 0:
				opts = append(opts, 0)
			case 1:
				l := r.IntN(5)
				opts = append(append(opts, 1, byte(l)), make([]byte, l)...)
			case 2:
				opts = append(opts, 5, 2, 0, byte(r.IntN(4)))
			case 3:
				l := r.IntN(5)
				opts = append(append(opts, 5, byte(l)), rbytes(r, l)...)
			case 4:
				l := r.IntN(6)
				opts = append(append(opts, byte(r.Uint32()), byte(l)), rbytes(r, l)...)
			case 5:
				opts = append(opts, byte(r.Uint32()), byte(r.IntN(12)))
			case 6:
				opts = append(opts, byte(r.Uint32()))
			}
		}
		// Pad to 6 + 8n bytes so the header is well formed.
		n := (len(opts) + 2 + 7) / 8
		body := make([]byte, n*8-2)
		copy(body, opts)
		next := []byte{0, 60}[r.IntN(2)]
		payload := append([]byte{extIDs[r.IntN(len(extIDs))], byte(n - 1)}, body...)
		payload = append(payload, rbytes(r, r.IntN(10))...)
		fmt.Fprintf(w, "it6 %d %s => %s\n", next, tcpHex(payload), ipv6PayloadItems(next, payload))
	}
	for i := 0; i < 30; i++ {
		mac := tcpip.LinkAddress(rbytes(r, 6))
		eui := header.EthernetAddressToModifiedEUI64(mac)
		fmt.Fprintf(w, "ll %s => %s %s\n", tcpHex([]byte(mac)), header.LinkLocalAddr(mac), tcpHex(eui[:]))
	}
	for i := 0; i < 30; i++ {
		name := []string{"", "eth0", "nic1", "wlan-é"}[r.IntN(4)]
		dad := uint8(r.Uint32())
		key := rbytes(r, r.IntN(20))
		pre := raddr(r, true)
		plen := r.IntN(129)
		sub := tcpip.AddressWithPrefix{Address: pre, PrefixLen: plen}.Subnet()
		buf := rbytes(r, r.IntN(5))
		out := header.AppendOpaqueInterfaceIdentifier(append([]byte(nil), buf...), sub, name, dad, key)
		fmt.Fprintf(w, "opaque %s %d %s %s %d %s => %s %s\n", tcpHex([]byte(name)), dad, tcpHex(key), tcpHex(pre.AsSlice()), plen, tcpHex(buf), tcpHex(out), header.LinkLocalAddrWithOpaqueIID(name, dad, key))
	}
	for i := 0; i < 30; i++ {
		seed := rbytes(r, r.IntN(20))
		nic := tcpip.NICID(r.Int32())
		hist := make([]byte, header.IIDSize)
		header.InitialTempIID(hist, seed, nic)
		h0 := tcpHex(hist)
		stable := raddr(r, true)
		awp := header.GenerateTempIPv6SLAACAddr(hist, stable)
		fmt.Fprintf(w, "tmp %s %d %s => %s %s %s\n", tcpHex(seed), nic, tcpHex(stable.AsSlice()), h0, awp, tcpHex(hist))
	}
	for i := 0; i < 60; i++ {
		b := rbytes(r, 8+r.IntN(8))
		f := header.IPv6Fragment(b)
		fmt.Fprintf(w, "f6 %s => %t %d %d %t %d %s %d\n", tcpHex(b), f.IsValid(), f.NextHeader(), f.FragmentOffset(), f.More(), f.ID(), tcpHex(f.Payload()), f.TransportProtocol())
	}
}

func tcpOptsDump(o header.TCPOptions) string {
	s := fmt.Sprintf("ts=%t/%d/%d sack=", o.TS, o.TSVal, o.TSEcr)
	if o.SACKBlocks == nil {
		return s + "nil"
	}
	var parts []string
	for _, b := range o.SACKBlocks {
		parts = append(parts, fmt.Sprintf("%d-%d", b.Start, b.End))
	}
	return s + "[" + strings.Join(parts, ",") + "]"
}

func synOptsDump(o header.TCPSynOptions) string {
	return fmt.Sprintf("mss=%d ws=%d ts=%t/%d/%d sackp=%t", o.MSS, o.WS, o.TS, o.TSVal, o.TSEcr, o.SACKPermitted)
}

// tcpOptBytes returns random TCP option bytes, mostly well formed.
func tcpOptBytes(r *rand.Rand, max int) []byte {
	var b []byte
	for k := r.IntN(8); k > 0; k-- {
		var o []byte
		switch r.IntN(12) {
		case 0:
			o = []byte{0}
		case 1:
			o = []byte{1}
		case 2:
			o = []byte{2, 4, byte(r.IntN(3)), byte(r.Uint32())}
		case 3:
			o = []byte{3, 3, byte(r.IntN(20))}
		case 4:
			o = append([]byte{8, 10}, rbytes(r, 8)...)
		case 5:
			o = []byte{4, 2}
		case 6:
			n := r.IntN(5)
			o = append([]byte{5, byte(2 + 8*n)}, rbytes(r, 8*n)...)
		case 7:
			o = []byte{byte(r.IntN(10)), byte(r.IntN(12))}
			o = append(o, rbytes(r, r.IntN(10))...)
		case 8:
			o = rbytes(r, 1+r.IntN(4))
		case 9:
			o = []byte{5, byte(r.IntN(40))}
			o = append(o, rbytes(r, r.IntN(40))...)
		case 10:
			o = []byte{8, byte(r.IntN(12)), 1, 2, 3}
		case 11:
			o = []byte{2, byte(r.IntN(6)), 0, 0}
		}
		b = append(b, o...)
	}
	if max > 0 && len(b) > max {
		b = b[:max]
	}
	return b
}

func goldenHeaderTCP(w *bufio.Writer, r *rand.Rand) {
	for i := 0; i < 200; i++ {
		f := header.TCPFields{SrcPort: uint16(r.Uint32()), DstPort: uint16(r.Uint32()), SeqNum: r.Uint32(), AckNum: r.Uint32(),
			DataOffset: uint8(r.Uint32()), Flags: header.TCPFlags(r.Uint32()), WindowSize: uint16(r.Uint32()), Checksum: uint16(r.Uint32()), UrgentPointer: uint16(r.Uint32())}
		b := make([]byte, header.TCPMinimumSize)
		header.TCP(b).Encode(&f)
		fmt.Fprintf(w, "et %d %d %d %d %d %d %d %d %d => %s\n", f.SrcPort, f.DstPort, f.SeqNum, f.AckNum, f.DataOffset, f.Flags, f.WindowSize, f.Checksum, f.UrgentPointer, tcpHex(b))
	}
	for i := 0; i < 400; i++ {
		opts := tcpOptBytes(r, 40)
		hl := header.TCPMinimumSize + (len(opts)+3)&^3
		b := make([]byte, hl+r.IntN(20))
		copy(b, rbytes(r, len(b)))
		copy(b[header.TCPMinimumSize:hl], make([]byte, hl-header.TCPMinimumSize))
		copy(b[header.TCPMinimumSize:], opts)
		t := header.TCP(b)
		t.SetDataOffset(uint8(hl))
		if r.IntN(6) == 0 {
			b[12] = byte(r.Uint32())
		}
		var o strings.Builder
		fmt.Fprintf(&o, "%d %d %d %d %d %d %s %d %d %d", t.SourcePort(), t.DestinationPort(), t.SequenceNumber(), t.AckNumber(), t.DataOffset(), t.Flags(), q(t.Flags().String()), t.WindowSize(), t.Checksum(), t.UrgentPointer())
		if off := int(t.DataOffset()); off >= header.TCPMinimumSize && off <= len(b) {
			fmt.Fprintf(&o, " %s %s %s %d", tcpHex(t.Options()), tcpOptsDump(t.ParsedOptions()), tcpHex(t.Payload()), t.CalculateChecksum(0x1234))
		}
		fmt.Fprintf(w, "pt %s => %s\n", tcpHex(b), o.String())
	}
	for i := 0; i < 400; i++ {
		opts := tcpOptBytes(r, 0)
		fmt.Fprintf(w, "to %s => %s ; %s ; %s\n", tcpHex(opts), tcpOptsDump(header.ParseTCPOptions(opts)), synOptsDump(header.ParseSynOptions(opts, false)), synOptsDump(header.ParseSynOptions(opts, true)))
	}
	for i := 0; i < 100; i++ {
		size := r.IntN(42)
		mss, ws := r.Uint32(), r.IntN(300)
		tsv, tse := r.Uint32(), r.Uint32()
		var blocks []header.SACKBlock
		var bt []string
		for k := r.IntN(7); k > 0; k-- {
			s, e := r.Uint32(), r.Uint32()
			blocks = append(blocks, header.SACKBlock{Start: seqnum.Value(s), End: seqnum.Value(e)})
			bt = append(bt, fmt.Sprintf("%d-%d", s, e))
		}
		padOff := r.IntN(37)
		var outs []string
		run := func(fn func(b []byte) int) {
			b := make([]byte, size)
			n := fn(b)
			outs = append(outs, fmt.Sprintf("%d:%s", n, tcpHex(b)))
		}
		run(func(b []byte) int { return header.EncodeMSSOption(mss, b) })
		run(func(b []byte) int { return header.EncodeWSOption(ws, b) })
		run(func(b []byte) int { return header.EncodeTSOption(tsv, tse, b) })
		run(func(b []byte) int { return header.EncodeSACKPermittedOption(b) })
		run(func(b []byte) int { return header.EncodeSACKBlocks(blocks, b) })
		run(func(b []byte) int { return header.EncodeNOP(b) })
		pad := make([]byte, 40)
		pn := header.AddTCPOptionPadding(pad, padOff)
		btxt := strings.Join(bt, ",")
		if btxt == "" {
			btxt = "-"
		}
		fmt.Fprintf(w, "eo %d %d %d %d %d %s %d => %s %d:%s\n", size, mss, ws, tsv, tse, btxt, padOff, strings.Join(outs, " "), pn, tcpHex(pad))
	}
	for i := 0; i < 300; i++ {
		a := seqnum.Value(r.Uint32())
		n := a + seqnum.Value(r.IntN(200)) - 100
		acc := n + seqnum.Value(r.IntN(200)) - 50
		l := seqnum.Size(r.IntN(3) * r.IntN(100))
		if r.IntN(5) == 0 {
			acc = n
		}
		fmt.Fprintf(w, "acc %d %d %d %d => %t\n", a, l, n, acc, header.Acceptable(a, l, n, acc))
	}
	for i := 0; i < 200; i++ {
		v6 := i%2 == 0
		src, dst := raddr(r, v6), raddr(r, v6)
		opts := tcpOptBytes(r, 40)
		hl := header.TCPMinimumSize + (len(opts)+3)&^3
		b := rbytes(r, hl)
		copy(b[header.TCPMinimumSize:], make([]byte, hl-header.TCPMinimumSize))
		copy(b[header.TCPMinimumSize:], opts)
		t := header.TCP(b)
		t.SetDataOffset(uint8(hl))
		pcs, psize := uint16(r.Uint32()), uint16(r.IntN(2000))
		t.SetChecksum(0)
		xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, src, dst, uint16(hl)+psize)
		xsum = checksumCombine(xsum, pcs)
		t.SetChecksum(^t.CalculateChecksum(xsum))
		switch r.IntN(4) {
		case 0:
			b[r.IntN(hl)] ^= byte(1 + r.IntN(255))
		case 1:
			b[12] = byte(r.Uint32())
		}
		skip := r.IntN(5) == 0
		csum, valid, ok := header.TCPValid(t, func() uint16 { return pcs }, psize, src, dst, skip)
		fmt.Fprintf(w, "tv %s %d %d %s %s %t => %d %t %t\n", tcpHex(b), pcs, psize, tcpHex(src.AsSlice()), tcpHex(dst.AsSlice()), skip, csum, valid, ok)
		if t.DataOffset() >= header.TCPMinimumSize && int(t.DataOffset()) <= len(b) {
			in := tcpHex(b)
			np, nd := uint16(r.Uint32()), uint16(r.Uint32())
			na := raddr(r, v6)
			full := r.IntN(2) == 0
			t.SetSourcePortWithChecksumUpdate(np)
			t.SetDestinationPortWithChecksumUpdate(nd)
			t.UpdateChecksumPseudoHeaderAddress(src, na, full)
			fmt.Fprintf(w, "ut %s %d %d %s %s %t => %s\n", in, np, nd, tcpHex(src.AsSlice()), tcpHex(na.AsSlice()), full, tcpHex(b))
			in = tcpHex(b)
			partial, ln, seq, ack, fl, win := uint16(r.Uint32()), uint16(r.Uint32()), r.Uint32(), r.Uint32(), header.TCPFlags(r.Uint32()), uint16(r.Uint32())
			t.EncodePartial(partial, ln, seq, ack, fl, win)
			fmt.Fprintf(w, "ept %s %d %d %d %d %d %d => %s\n", in, partial, ln, seq, ack, fl, win, tcpHex(b))
		}
	}
	for n := 0; n < 256; n++ {
		f := header.TCPFlags(n)
		fmt.Fprintf(w, "fl %d => %s %t %t\n", n, q(f.String()), f.Intersects(header.TCPFlagSyn|header.TCPFlagAck), f.Contains(header.TCPFlagSyn|header.TCPFlagAck))
	}
	for i := 0; i < 300; i++ {
		var src, dst tcpip.Address
		switch i % 4 {
		case 0:
			src, dst = raddr(r, false), raddr(r, false)
		case 1:
			src, dst = raddr(r, true), raddr(r, true)
		case 2:
			src, dst = raddr(r, false), raddr(r, true)
		case 3:
			src, dst = raddr(r, true), tcpip.Address{}
		}
		if i < 8 {
			src = tcpip.AddrFrom16Slice([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
			dst = src
		}
		proto := tcpip.TransportProtocolNumber(r.IntN(256))
		ln := uint16(r.Uint32())
		if i < 8 {
			proto, ln = 0xff, 0xffff-uint16(i)
		}
		fmt.Fprintf(w, "pc %d %s %s %d => %d\n", proto, tcpHex(src.AsSlice()), tcpHex(dst.AsSlice()), ln, header.PseudoHeaderChecksum(proto, src, dst, ln))
	}
}

func checksumCombine(a, b uint16) uint16 {
	v := uint32(a) + uint32(b)
	return uint16(v + v>>16)
}

func goldenHeaderUDPICMP(w *bufio.Writer, r *rand.Rand) {
	for i := 0; i < 100; i++ {
		f := header.UDPFields{SrcPort: uint16(r.Uint32()), DstPort: uint16(r.Uint32()), Length: uint16(r.Uint32()), Checksum: uint16(r.Uint32())}
		b := make([]byte, header.UDPMinimumSize)
		header.UDP(b).Encode(&f)
		fmt.Fprintf(w, "eu %d %d %d %d => %s\n", f.SrcPort, f.DstPort, f.Length, f.Checksum, tcpHex(b))
	}
	for i := 0; i < 300; i++ {
		v6 := i%2 == 0
		src, dst := raddr(r, v6), raddr(r, v6)
		psize := uint16(r.IntN(100))
		if r.IntN(10) == 0 {
			psize = 0xffff - uint16(r.IntN(8))
		}
		pcs := uint16(r.Uint32())
		b := rbytes(r, 8+r.IntN(8))
		u := header.UDP(b)
		u.SetLength(psize + header.UDPMinimumSize)
		u.SetChecksum(0)
		xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, src, dst, u.Length())
		xsum = checksumCombine(xsum, pcs)
		u.SetChecksum(^u.CalculateChecksum(xsum))
		switch r.IntN(5) {
		case 0:
			u.SetChecksum(0)
		case 1:
			u.SetLength(uint16(r.Uint32()))
		case 2:
			b[r.IntN(8)] ^= byte(1 + r.IntN(255))
		}
		proto := []tcpip.NetworkProtocolNumber{header.IPv4ProtocolNumber, header.IPv6ProtocolNumber}[r.IntN(2)]
		skip := r.IntN(6) == 0
		lv, cv := header.UDPValid(u, func() uint16 { return pcs }, psize, proto, src, dst, skip)
		fmt.Fprintf(w, "uv %s %d %d %d %s %s %t => %t %t %d %d %d %d %s %d\n", tcpHex(b), pcs, psize, proto, tcpHex(src.AsSlice()), tcpHex(dst.AsSlice()), skip, lv, cv,
			u.SourcePort(), u.DestinationPort(), u.Length(), u.Checksum(), tcpHex(u.Payload()), u.CalculateChecksum(0x4321))
		in := tcpHex(b)
		np, nd := uint16(r.Uint32()), uint16(r.Uint32())
		na := raddr(r, v6)
		full := r.IntN(2) == 0
		u.SetSourcePortWithChecksumUpdate(np)
		u.SetDestinationPortWithChecksumUpdate(nd)
		u.UpdateChecksumPseudoHeaderAddress(src, na, full)
		fmt.Fprintf(w, "uu %s %d %d %s %s %t => %s\n", in, np, nd, tcpHex(src.AsSlice()), tcpHex(na.AsSlice()), full, tcpHex(b))
	}
	for i := 0; i < 150; i++ {
		b := rbytes(r, 8+r.IntN(12))
		if r.IntN(4) == 0 {
			binary.BigEndian.PutUint16(b[2:], 0)
		}
		h := header.ICMPv4(b)
		pcs := uint16(r.Uint32())
		out := fmt.Sprintf("%d %d %d %d %s %d %d %d %d %d %d", h.Type(), h.Code(), h.Pointer(), h.Checksum(), tcpHex(h.Payload()), h.MTU(), h.Ident(), h.Sequence(),
			header.ICMPv4Checksum(h[:header.ICMPv4MinimumSize], pcs), h.SourcePort(), h.DestinationPort())
		in := tcpHex(b)
		ni := uint16(r.Uint32())
		h.SetIdentWithChecksumUpdate(ni)
		fmt.Fprintf(w, "i4 %s %d %d => %s %s\n", in, pcs, ni, out, tcpHex(b))
	}
	for i := 0; i < 150; i++ {
		b := rbytes(r, 8+r.IntN(12))
		h := header.ICMPv6(b)
		src, dst := raddr(r, true), raddr(r, true)
		pcs, plen := uint16(r.Uint32()), r.IntN(3000)
		out := fmt.Sprintf("%d %d %d %d %d %d %d %s %s %t %d", h.Type(), h.Code(), h.TypeSpecific(), h.Checksum(), h.MTU(), h.Ident(), h.Sequence(), tcpHex(h.MessageBody()), tcpHex(h.Payload()),
			h.Type().IsErrorType(), header.ICMPv6Checksum(header.ICMPv6ChecksumParams{Header: h[:header.ICMPv6MinimumSize], Src: src, Dst: dst, PayloadCsum: pcs, PayloadLen: plen}))
		in := tcpHex(b)
		ni := uint16(r.Uint32())
		na := raddr(r, true)
		h.SetIdentWithChecksumUpdate(ni)
		h.UpdateChecksumPseudoHeaderAddress(src, na)
		fmt.Fprintf(w, "i6 %s %s %s %d %d %d %s => %s %s\n", in, tcpHex(src.AsSlice()), tcpHex(dst.AsSlice()), pcs, plen, ni, tcpHex(na.AsSlice()), out, tcpHex(b))
	}
}

// ndpOption returns one random NDP option in wire form.
func ndpOption(r *rand.Rand) []byte {
	body := func(kind byte, b []byte) []byte {
		n := (len(b) + 2 + 7) / 8
		out := make([]byte, n*8)
		out[0], out[1] = kind, byte(n)
		copy(out[2:], b)
		return out
	}
	switch r.IntN(14) {
	case 0:
		return body(1, rbytes(r, 6))
	case 1:
		return body(2, rbytes(r, []int{6, 14, 1}[r.IntN(3)]))
	case 2:
		return body(14, rbytes(r, 6+8*r.IntN(2)))
	case 3:
		p := rbytes(r, 30)
		p[0] = byte(r.IntN(140))
		if r.IntN(3) == 0 {
			p = p[:22]
		}
		return body(3, p)
	case 4, 5:
		p := rbytes(r, 6)
		for k := r.IntN(4); k > 0; k-- {
			a := raddr(r, true)
			if r.IntN(6) == 0 {
				a = header.IPv6Any
			}
			p = append(p, a.AsSlice()...)
		}
		if r.IntN(6) == 0 {
			p = append(p, 1, 2, 3)
		}
		return body(25, p)
	case 6, 7:
		p := rbytes(r, 6)
		for k := 1 + r.IntN(3); k > 0; k-- {
			for l := 1 + r.IntN(3); l > 0; l-- {
				label := []byte("abc-D9")[:1+r.IntN(6)]
				label[0] = "aZq"[r.IntN(3)]
				switch r.IntN(12) {
				case 0:
					label[len(label)-1] = '-'
				case 1:
					label[0] = '9'
				case 2:
					label[len(label)-1] = '_'
				case 3:
					label = make([]byte, 64)
					for x := range label {
						label[x] = 'a'
					}
				}
				p = append(append(p, byte(len(label))), label...)
			}
			p = append(p, 0)
		}
		if r.IntN(5) == 0 {
			p = p[:len(p)-1-r.IntN(4)]
		}
		if r.IntN(10) == 0 {
			p = append(p, 63)
		}
		return body(31, p)
	case 8:
		// A long domain name made of many valid labels.
		p := rbytes(r, 6)
		for l := 0; l < 30; l++ {
			p = append(p, 9, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i')
		}
		return body(31, append(p, 0))
	case 9:
		plen := []byte{0, 0, 48, 64, 65, 96, 128, 129}[r.IntN(8)]
		size := []int{6, 14, 22, 5, 30}[r.IntN(5)]
		p := rbytes(r, size)
		p[0] = plen
		return body(24, p)
	case 10:
		return []byte{byte(r.Uint32()), 0}
	case 11:
		return []byte{byte(r.Uint32()), byte(1 + r.IntN(3)), 1, 2, 3}
	case 12:
		return body(byte(r.Uint32()), rbytes(r, r.IntN(12)))
	default:
		return []byte{byte(r.Uint32())}
	}
}

func ndpOptionText(o header.NDPOption) string {
	switch o := o.(type) {
	case header.NDPSourceLinkLayerAddressOption:
		return fmt.Sprintf("%s eth=%s", o, o.EthernetAddress())
	case header.NDPTargetLinkLayerAddressOption:
		return fmt.Sprintf("%s eth=%s", o, o.EthernetAddress())
	case header.NDPPrefixInformation:
		return fmt.Sprintf("%s pl=%d p=%s", o, o.PrefixLength(), o.Prefix())
	case header.NDPRecursiveDNSServer:
		addrs, err := o.Addresses()
		return fmt.Sprintf("%s lt=%s n=%d err=%v", o, o.Lifetime(), len(addrs), err)
	case header.NDPDNSSearchList:
		names, err := o.DomainNames()
		return fmt.Sprintf("%s lt=%s n=%d err=%v", o, o.Lifetime(), len(names), err)
	case header.NDPRouteInformation:
		p, err := o.Prefix()
		return fmt.Sprintf("%s pl=%d pref=%s lt=%s prefix=%s err=%v", o, o.PrefixLength(), o.RoutePreference(), o.RouteLifetime(), p, err)
	default:
		return fmt.Sprintf("%s", o)
	}
}

func ndpIterText(b []byte) string {
	var items []string
	_, err := header.NDPOptions(b).Iter(true)
	items = append(items, fmt.Sprintf("check=%v", err))
	it, _ := header.NDPOptions(b).Iter(false)
	for k := 0; k < 64; k++ {
		opt, done, err := it.Next()
		if err != nil {
			items = append(items, "err:"+err.Error())
			break
		}
		if done {
			items = append(items, "done")
			break
		}
		items = append(items, ndpOptionText(opt))
	}
	return strings.Join(items, " | ")
}

func goldenHeaderNDP(w *bufio.Writer, r *rand.Rand) {
	for i := 0; i < 600; i++ {
		var b []byte
		for k := 1 + r.IntN(4); k > 0; k-- {
			b = append(b, ndpOption(r)...)
		}
		if r.IntN(8) == 0 {
			b = b[:r.IntN(len(b)+1)]
		}
		fmt.Fprintf(w, "no %s => %s\n", tcpHex(b), ndpIterText(b))
	}
	for i := 0; i < 200; i++ {
		var s header.NDPOptionsSerializer
		var spec []string
		var strs []string
		for k := r.IntN(5); k > 0; k-- {
			kind := []byte{1, 2, 3, 14, 24, 25, 31}[r.IntN(7)]
			n := []int{0, 1, 6, 6, 14, 22, 30, 31, 38}[r.IntN(9)]
			if kind == 3 {
				n = []int{30, 30, 34}[r.IntN(3)]
			}
			body := rbytes(r, n)
			if r.IntN(10) == 0 {
				body = rbytes(r, 2050)
			}
			var o header.NDPOption
			switch kind {
			case 1:
				o = header.NDPSourceLinkLayerAddressOption(body)
			case 2:
				o = header.NDPTargetLinkLayerAddressOption(body)
			case 3:
				o = header.NDPPrefixInformation(body)
			case 14:
				o = header.NDPNonceOption(body)
			case 24:
				o = header.NDPRouteInformation(body)
			case 25:
				o = header.NDPRecursiveDNSServer(body)
			case 31:
				o = header.NDPDNSSearchList(body)
			}
			s = append(s, o)
			spec = append(spec, fmt.Sprintf("%d:%s", kind, tcpHex(body)))
			if (kind != 3 || len(body) >= 30) && (kind != 25 && kind != 31 || len(body) >= 6) {
				strs = append(strs, o.String())
			} else {
				strs = append(strs, "?")
			}
		}
		buf := make([]byte, s.Length()+64)
		n := header.NDPOptions(buf).Serialize(s)
		sp := strings.Join(spec, ",")
		if sp == "" {
			sp = "-"
		}
		fmt.Fprintf(w, "ns %s => %d %d %s %s\n", sp, s.Length(), n, tcpHex(buf), strings.Join(strs, " | "))
	}
	for i := 0; i < 60; i++ {
		b := rbytes(r, header.NDPNAMinimumSize+r.IntN(20))
		na := header.NDPNeighborAdvert(b)
		nain := tcpHex(b)
		out := fmt.Sprintf("%s %t %t %t %s", na.TargetAddress(), na.RouterFlag(), na.SolicitedFlag(), na.OverrideFlag(), tcpHex(na.Options()))
		rf, sf, of := r.IntN(2) == 0, r.IntN(2) == 0, r.IntN(2) == 0
		ta := raddr(r, true)
		na.SetRouterFlag(rf)
		na.SetSolicitedFlag(sf)
		na.SetOverrideFlag(of)
		na.SetTargetAddress(ta)
		ns := header.NDPNeighborSolicit(rbytes(r, header.NDPNSMinimumSize+r.IntN(10)))
		fmt.Fprintf(w, "na %s %t %t %t %s %s => %s %s %s %s\n", nain, rf, sf, of, tcpHex(ta.AsSlice()), tcpHex(ns), out, tcpHex(b), ns.TargetAddress(), tcpHex(ns.Options()))
	}
	for i := 0; i < 60; i++ {
		b := rbytes(r, header.NDPRAMinimumSize+r.IntN(20))
		ra := header.NDPRouterAdvert(b)
		rs := header.NDPRouterSolicit(b)
		fmt.Fprintf(w, "ra %s => %d %t %t %s %s %s %s %s %s\n", tcpHex(b), ra.CurrHopLimit(), ra.ManagedAddrConfFlag(), ra.OtherConfFlag(), ra.DefaultRouterPreference(),
			ra.RouterLifetime(), ra.ReachableTime(), ra.RetransTimer(), tcpHex(ra.Options()), tcpHex(rs.Options()))
	}
	for n := 0; n < 8; n++ {
		fmt.Fprintf(w, "rp %d => %s\n", n, header.NDPRoutePreference(n))
	}
	fmt.Fprintf(w, "inf 0 => %s\n", header.NDPInfiniteLifetime)
}

func addrIterText(it header.AddressIterator, ok bool) string {
	if !ok {
		return "!ok"
	}
	var parts []string
	for {
		a, more := it.Next()
		if !more {
			break
		}
		parts = append(parts, a.String())
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func goldenHeaderMulticast(w *bufio.Writer, r *rand.Rand) {
	for i := 0; i < 100; i++ {
		b := rbytes(r, header.IGMPMinimumSize+r.IntN(8))
		h := header.IGMP(b)
		out := fmt.Sprintf("%d %s %d %s %d %s", h.Type(), h.MaxRespTime(), h.Checksum(), h.GroupAddress(), header.IGMPCalculateChecksum(h), tcpHex(h.Payload()))
		in := tcpHex(b)
		g := raddr(r, false)
		h.SetGroupAddress(g)
		h.SetType(header.IGMPType(r.Uint32()))
		h.SetMaxRespTime(byte(r.Uint32()))
		fmt.Fprintf(w, "ig %s %s %d %d => %s %s\n", in, tcpHex(g.AsSlice()), b[0], b[1], out, tcpHex(b))
	}
	for n := 0; n < 256; n++ {
		fmt.Fprintf(w, "mrc %d => %s %s %s\n", n, header.IGMPv3MaximumResponseDelay(uint8(n)), header.DecisecondToDuration(uint16(n*257)), header.IGMPv3Query(append([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, byte(n)}, 0, 0)).QuerierQueryInterval())
	}
	for i := 0; i < 300; i++ {
		c := uint16(r.Uint32())
		if i < 4 {
			c = []uint16{0, 32767, 32768, 65535}[i]
		}
		fmt.Fprintf(w, "mld2d %d => %s\n", c, header.MLDv2MaximumResponseDelay(c))
	}
	for i := 0; i < 100; i++ {
		n := r.IntN(4)
		b := rbytes(r, max(header.IGMPv3QueryMinimumSize, header.IGMPv3QueryMinimumSize+4*n+r.IntN(6)-2))
		binary.BigEndian.PutUint16(b[10:], uint16(n))
		if r.IntN(5) == 0 {
			binary.BigEndian.PutUint16(b[10:], uint16(r.Uint32()))
		}
		qy := header.IGMPv3Query(b)
		it, ok := qy.Sources()
		fmt.Fprintf(w, "q3 %s => %d %s %d %s %s\n", tcpHex(b), qy.MaximumResponseCode(), qy.GroupAddress(), qy.QuerierRobustnessVariable(), qy.QuerierQueryInterval(), addrIterText(it, ok))
	}
	for i := 0; i < 100; i++ {
		var rec []header.IGMPv3ReportGroupAddressRecordSerializer
		var spec []string
		for k := r.IntN(4); k > 0; k-- {
			x := header.IGMPv3ReportGroupAddressRecordSerializer{RecordType: header.IGMPv3ReportRecordType(1 + r.IntN(6)), GroupAddress: raddr(r, false)}
			var srcs []string
			for m := r.IntN(4); m > 0; m-- {
				a := raddr(r, false)
				x.Sources = append(x.Sources, a)
				srcs = append(srcs, tcpHex(a.AsSlice()))
			}
			rec = append(rec, x)
			spec = append(spec, fmt.Sprintf("%d/%s/%s", x.RecordType, tcpHex(x.GroupAddress.AsSlice()), strings.Join(srcs, ".")))
		}
		s := header.IGMPv3ReportSerializer{Records: rec}
		b := make([]byte, s.Length())
		s.SerializeInto(b)
		sp := strings.Join(spec, ",")
		if sp == "" {
			sp = "-"
		}
		// Corrupt some reports so the iterator sees short records and aux data.
		pb := append([]byte(nil), b...)
		switch r.IntN(5) {
		case 0:
			pb = pb[:r.IntN(len(pb)+1)]
		case 1:
			if len(pb) > 9 {
				pb[9] = byte(r.IntN(3))
				pb = append(pb, rbytes(r, 8)...)
			}
		case 2:
			binary.BigEndian.PutUint16(pb[6:], uint16(len(rec)+1))
		}
		var items []string
		if len(pb) >= 8 {
			it := header.IGMPv3Report(pb).GroupAddressRecords()
			for k := 0; k < 16; k++ {
				rr, disp := it.Next()
				if disp != header.IGMPv3ReportGroupAddressRecordIteratorNextOk {
					items = append(items, fmt.Sprintf("disp=%d", disp))
					break
				}
				sit, ok := rr.Sources()
				items = append(items, fmt.Sprintf("%d/%d/%s/%s", rr.RecordType(), rr.AuxDataLen(), rr.GroupAddress(), addrIterText(sit, ok)))
			}
		}
		fmt.Fprintf(w, "r3 %s %s => %d %s %d %s\n", sp, tcpHex(pb), s.Length(), tcpHex(b), header.IGMPv3Report(b).Checksum(), strings.Join(items, " "))
	}
	for i := 0; i < 60; i++ {
		b := rbytes(r, header.MLDMinimumSize+r.IntN(6))
		m := header.MLD(b)
		out := fmt.Sprintf("%s %s", m.MaximumResponseDelay(), m.MulticastAddress())
		d := uint16(r.Uint32())
		a := raddr(r, true)
		in := tcpHex(b)
		m.SetMaximumResponseDelay(d)
		m.SetMulticastAddress(a)
		fmt.Fprintf(w, "ml %s %d %s => %s %s\n", in, d, tcpHex(a.AsSlice()), out, tcpHex(b))
	}
	for i := 0; i < 100; i++ {
		n := r.IntN(4)
		b := rbytes(r, max(header.MLDv2QueryMinimumSize, header.MLDv2QueryMinimumSize+16*n+r.IntN(20)-10))
		binary.BigEndian.PutUint16(b[22:], uint16(n))
		qy := header.MLDv2Query(b)
		it, ok := qy.Sources()
		fmt.Fprintf(w, "q6 %s => %d %s %d %s %s\n", tcpHex(b), qy.MaximumResponseCode(), qy.MulticastAddress(), qy.QuerierRobustnessVariable(), qy.QuerierQueryInterval(), addrIterText(it, ok))
	}
	for i := 0; i < 100; i++ {
		var rec []header.MLDv2ReportMulticastAddressRecordSerializer
		var spec []string
		for k := r.IntN(4); k > 0; k-- {
			x := header.MLDv2ReportMulticastAddressRecordSerializer{RecordType: header.MLDv2ReportRecordType(1 + r.IntN(6)), MulticastAddress: raddr(r, true)}
			var srcs []string
			for m := r.IntN(3); m > 0; m-- {
				a := raddr(r, true)
				x.Sources = append(x.Sources, a)
				srcs = append(srcs, tcpHex(a.AsSlice()))
			}
			rec = append(rec, x)
			spec = append(spec, fmt.Sprintf("%d/%s/%s", x.RecordType, tcpHex(x.MulticastAddress.AsSlice()), strings.Join(srcs, ".")))
		}
		s := header.MLDv2ReportSerializer{Records: rec}
		b := make([]byte, s.Length())
		s.SerializeInto(b)
		sp := strings.Join(spec, ",")
		if sp == "" {
			sp = "-"
		}
		pb := append([]byte(nil), b...)
		switch r.IntN(5) {
		case 0:
			pb = pb[:4+r.IntN(len(pb)-3)]
		case 1:
			if len(pb) > 5 {
				pb[5] = byte(r.IntN(3))
				pb = append(pb, rbytes(r, 8)...)
			}
		case 2:
			binary.BigEndian.PutUint16(pb[2:], uint16(len(rec)+1))
		}
		var items []string
		it := header.MLDv2Report(pb).MulticastAddressRecords()
		for k := 0; k < 16; k++ {
			rr, disp := it.Next()
			if disp != header.MLDv2ReportMulticastAddressRecordIteratorNextOk {
				items = append(items, fmt.Sprintf("disp=%d", disp))
				break
			}
			sit, ok := rr.Sources()
			items = append(items, fmt.Sprintf("%d/%d/%s/%s", rr.RecordType(), rr.AuxDataLen(), rr.MulticastAddress(), addrIterText(sit, ok)))
		}
		fmt.Fprintf(w, "r6 %s %s => %d %s %s\n", sp, tcpHex(pb), s.Length(), tcpHex(b), strings.Join(items, " "))
	}
}

func goldenHeaderLink(w *bufio.Writer, r *rand.Rand) {
	for i := 0; i < 100; i++ {
		f := header.EthernetFields{SrcAddr: tcpip.LinkAddress(rbytes(r, 6)), DstAddr: tcpip.LinkAddress(rbytes(r, 6)), Type: tcpip.NetworkProtocolNumber(r.Uint32())}
		b := make([]byte, header.EthernetMinimumSize)
		e := header.Ethernet(b)
		e.Encode(&f)
		fmt.Fprintf(w, "eth %s %s %d => %s %s %s %d\n", tcpHex([]byte(f.SrcAddr)), tcpHex([]byte(f.DstAddr)), f.Type, tcpHex(b), e.SourceAddress(), e.DestinationAddress(), e.Type())
	}
	for i := 0; i < 100; i++ {
		b := rbytes(r, 6)
		switch r.IntN(4) {
		case 0:
			b = []byte{0, 0, 0, 0, 0, 0}
		case 1:
			b = []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
		}
		a := tcpip.LinkAddress(b)
		if r.IntN(8) == 0 {
			a = a[:r.IntN(6)]
		}
		fmt.Fprintf(w, "mc %s => %t %t\n", tcpHex([]byte(a)), header.IsMulticastEthernetAddress(a), header.IsValidUnicastEthernetAddress(a))
	}
	for i := 0; i < 60; i++ {
		b := rbytes(r, header.ARPSize)
		a := header.ARP(b)
		if r.IntN(2) == 0 {
			a.SetIPv4OverEthernet()
			if r.IntN(4) == 0 {
				b[r.IntN(6)] ^= 1
			}
		}
		out := fmt.Sprintf("%d %t %s %s %s %s", a.Op(), a.IsValid(), tcpHex(a.HardwareAddressSender()), tcpHex(a.ProtocolAddressSender()), tcpHex(a.HardwareAddressTarget()), tcpHex(a.ProtocolAddressTarget()))
		op := header.ARPOp(r.Uint32())
		in := tcpHex(b)
		a.SetOp(op)
		fmt.Fprintf(w, "arp %s %d => %s %s\n", in, op, out, tcpHex(b))
	}
	for i := 0; i < 40; i++ {
		f := header.GUEFields{Type: uint8(r.IntN(8)), Control: r.IntN(2) == 0, HeaderLength: uint8(4 * (1 + r.IntN(32))), Protocol: uint8(r.Uint32())}
		b := make([]byte, header.GUEMinimumSize)
		g := header.GUE(b)
		g.Encode(&f)
		fmt.Fprintf(w, "gue %d %t %d %d => %s %d %d %d\n", f.Type, f.Control, f.HeaderLength, f.Protocol, tcpHex(b), g.TypeAndControl(), g.HeaderLength(), g.Protocol())
	}
	for i := 0; i < 40; i++ {
		f := header.VirtioNetHeaderFields{Flags: uint8(r.Uint32()), GSOType: uint8(r.Uint32()), HdrLen: uint16(r.Uint32()), GSOSize: uint16(r.Uint32()), CSumStart: uint16(r.Uint32()), CSumOffset: uint16(r.Uint32())}
		b := make([]byte, header.VirtioNetHeaderSize)
		v := header.VirtioNetHeader(b)
		v.Encode(&f)
		fmt.Fprintf(w, "vnet %d %d %d %d %d %d => %s %d %d %d %d %d %d\n", f.Flags, f.GSOType, f.HdrLen, f.GSOSize, f.CSumStart, f.CSumOffset, tcpHex(b), v.Flags(), v.GSOType(), v.HdrLen(), v.GSOSize(), v.CSumStart(), v.CSumOffset())
	}
}
