package main

// Golden data for pkg/tcpip/network/ipv4, driven through the real Go stack.
// Each scenario builds a stack with IPv4 and a test transport on two
// channel-style links, then runs random operations: injected packets
// (unicast, broadcast, multicast, ICMP, IGMP, options, fragments, and
// malformed ones), writes that fragment, header-included writes,
// forwarding, multicast routes, group changes, address and NIC changes,
// MTU changes, and clock advances. After each operation it records every
// packet written to a link and every transport delivery and error. Each
// scenario ends with the IP, ICMP, and IGMP counters of each endpoint and
// of the stack. tests/Gvx.Tests/Ipv4Tests.cs replays it.
//
// Go iterates maps in the generic multicast protocol, so a scenario with
// IGMP enabled keeps at most one group that IGMP reports on.

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"

	"golang.org/x/time/rate"
	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/checksum"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/ports"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/waiter"
)

func init() { registerGolden("ipv4", goldenIpv4) }

func goldenIpv4(dir string) error {
	r := rand.New(rand.NewPCG(4040, 4))
	return createText(filepath.Join(dir, "ipv4.txt"), func(w *bufio.Writer) { goldenIpv4Scenarios(w, r) })
}

// ---- deterministic secure RNG ----

// ip4Reader is an endless reader of splitmix64 bytes. It stands in for the
// stack's secure RNG so that IPv4 IDs repeat between runs.
type ip4Reader struct{ s splitMixSource }

func (r *ip4Reader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(r.s.Int63())
	}
	return len(p), nil
}

// ---- test transport ----

const ip4Proto tcpip.TransportProtocolNumber = 253

// ip4Transport parses a 4-byte header of source and destination ports.
type ip4Transport struct{ log *[]string }

func (*ip4Transport) Number() tcpip.TransportProtocolNumber { return ip4Proto }
func (*ip4Transport) NewEndpoint(tcpip.NetworkProtocolNumber, *waiter.Queue) (tcpip.Endpoint, tcpip.Error) {
	return nil, &tcpip.ErrNotSupported{}
}
func (*ip4Transport) NewRawEndpoint(tcpip.NetworkProtocolNumber, *waiter.Queue) (tcpip.Endpoint, tcpip.Error) {
	return nil, &tcpip.ErrNotSupported{}
}
func (*ip4Transport) ParsePorts(b []byte) (uint16, uint16, tcpip.Error) {
	if len(b) < 4 {
		return 0, 0, &tcpip.ErrMalformedHeader{}
	}
	return binary.BigEndian.Uint16(b), binary.BigEndian.Uint16(b[2:]), nil
}
func (p *ip4Transport) HandleUnknownDestinationPacket(id stack.TransportEndpointID, pkt *stack.PacketBuffer) stack.UnknownDestinationPacketDisposition {
	*p.log = append(*p.log, fmt.Sprintf("unknown:%d:%s:%d:%s", id.LocalPort, id.LocalAddress, id.RemotePort, id.RemoteAddress))
	return stack.UnknownDestinationPacketUnhandled
}
func (*ip4Transport) SetOption(tcpip.SettableTransportProtocolOption) tcpip.Error {
	return &tcpip.ErrUnknownProtocolOption{}
}
func (*ip4Transport) Option(tcpip.GettableTransportProtocolOption) tcpip.Error {
	return &tcpip.ErrUnknownProtocolOption{}
}
func (*ip4Transport) Close()   {}
func (*ip4Transport) Wait()    {}
func (*ip4Transport) Pause()   {}
func (*ip4Transport) Resume()  {}
func (*ip4Transport) Restore() {}
func (*ip4Transport) Parse(pkt *stack.PacketBuffer) bool {
	_, ok := pkt.TransportHeader().Consume(4)
	return ok
}

// ip4Endpoint logs packets and errors delivered to it.
type ip4Endpoint struct {
	name string
	log  *[]string
}

func (e *ip4Endpoint) HandlePacket(id stack.TransportEndpointID, pkt *stack.PacketBuffer) {
	*e.log = append(*e.log, fmt.Sprintf("rx:%s:%d:%s:%d:%s:%d:%t/%t:%s", e.name, id.LocalPort, id.LocalAddress, id.RemotePort, id.RemoteAddress,
		pkt.NICID, pkt.NetworkPacketInfo.LocalAddressBroadcast, pkt.NetworkPacketInfo.LocalAddressTemporary, tcpHex(pkt.Data().AsRange().ToSlice())))
}
func (e *ip4Endpoint) HandleError(err stack.TransportError, pkt *stack.PacketBuffer) {
	*e.log = append(*e.log, fmt.Sprintf("err:%s:%d:%d/%d/%d/%d:%s", e.name, err.Kind(), err.Origin(), err.Type(), err.Code(), err.Info(),
		tcpHex(pkt.Data().AsRange().ToSlice())))
}
func (*ip4Endpoint) Abort() {}
func (*ip4Endpoint) Wait()  {}

// ip4Raw logs raw deliveries: the network header and the rest of the packet.
type ip4Raw struct {
	name string
	log  *[]string
}

func (e *ip4Raw) HandlePacket(pkt *stack.PacketBuffer) {
	v := pkt.ToView()
	*e.log = append(*e.log, fmt.Sprintf("raw:%s:%d:%s", e.name, pkt.NICID, tcpHex(v.AsSlice())))
	v.Release()
}

// ip4McastDisp logs multicast forwarding events.
type ip4McastDisp struct{ log *[]string }

func (d *ip4McastDisp) OnMissingRoute(c stack.MulticastPacketContext) {
	*d.log = append(*d.log, fmt.Sprintf("mmiss:%s:%s:%d", c.SourceAndDestination.Source, c.SourceAndDestination.Destination, c.InputInterface))
}
func (d *ip4McastDisp) OnUnexpectedInputInterface(c stack.MulticastPacketContext, expected tcpip.NICID) {
	*d.log = append(*d.log, fmt.Sprintf("mbad:%s:%s:%d:%d", c.SourceAndDestination.Source, c.SourceAndDestination.Destination, c.InputInterface, expected))
}

// ---- stats ----

// ip4StatValues lists every counter of a stats struct in field order.
func ip4StatValues(v reflect.Value) string {
	var out []string
	var walk func(v reflect.Value)
	walk = func(v reflect.Value) {
		for i := 0; i < v.NumField(); i++ {
			f := v.Field(i)
			switch {
			case f.Type() == reflect.TypeOf((*tcpip.StatCounter)(nil)):
				out = append(out, fmt.Sprint(f.Interface().(*tcpip.StatCounter).Value()))
			case f.Kind() == reflect.Struct:
				walk(f)
			}
		}
	}
	walk(v)
	return strings.Join(out, "/")
}

// ---- addresses and packets ----

var ip4Addrs = []tcpip.Address{
	tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), tcpip.AddrFrom4([4]byte{10, 0, 0, 255}),
	tcpip.AddrFrom4([4]byte{192, 168, 1, 1}), tcpip.AddrFrom4([4]byte{192, 168, 1, 7}), tcpip.AddrFrom4([4]byte{127, 0, 0, 1}),
	tcpip.AddrFrom4([4]byte{0, 0, 0, 0}), tcpip.AddrFrom4([4]byte{255, 255, 255, 255}), tcpip.AddrFrom4([4]byte{224, 0, 0, 1}),
	tcpip.AddrFrom4([4]byte{224, 0, 1, 5}), tcpip.AddrFrom4([4]byte{8, 8, 8, 8}), tcpip.AddrFrom4([4]byte{0, 1, 2, 3}),
	tcpip.AddrFrom4([4]byte{192, 168, 1, 255}), tcpip.AddrFrom4([4]byte{10, 0, 0, 254}), tcpip.AddrFrom4([4]byte{224, 0, 0, 2}),
}

// ip4Options returns random IPv4 options, sometimes malformed.
func ip4Options(r *rand.Rand) []byte {
	switch r.IntN(12) {
	case 0: // Record route.
		n := []int{7, 11, 3, 8}[r.IntN(4)]
		b := make([]byte, n)
		b[0] = byte(header.IPv4OptionRecordRouteType)
		b[1] = byte(n)
		if n > 2 {
			b[2] = byte([]int{4, 8, 12, 2}[r.IntN(4)])
		}
		return b
	case 1: // Timestamp.
		n := []int{12, 20, 8, 4}[r.IntN(4)]
		b := make([]byte, n)
		b[0] = byte(header.IPv4OptionTimestampType)
		b[1] = byte(n)
		b[2] = byte([]int{5, 9, 13, 21, 3}[r.IntN(5)])
		b[3] = byte([]int{0, 1, 3, 2, 0xf1, 0xf0}[r.IntN(6)])
		return b
	case 2: // Router alert.
		return []byte{byte(header.IPv4OptionRouterAlertType), 4, 0, byte(r.IntN(2))}
	case 3:
		return []byte{1, 1, 1, 0}
	case 4: // Unknown option.
		return []byte{0x99, 4, 1, 2}
	case 5: // Bad length.
		return []byte{0x07, 9, 4, 0}
	case 6: // Router alert with record route.
		return []byte{byte(header.IPv4OptionRouterAlertType), 4, 0, 0, byte(header.IPv4OptionRecordRouteType), 7, 4, 0, 0, 0, 0, 0}
	case 7: // Duplicate router alert.
		return []byte{byte(header.IPv4OptionRouterAlertType), 4, 0, 0, byte(header.IPv4OptionRouterAlertType), 4, 0, 0}
	}
	return nil
}

// ip4Header builds an IPv4 header with options for payloadLen bytes.
func ip4Header(src, dst tcpip.Address, proto uint8, ttl uint8, id uint16, flags uint8, off uint16, opts []byte, payloadLen int) []byte {
	optLen := (len(opts) + 3) &^ 3
	hlen := header.IPv4MinimumSize + optLen
	b := make([]byte, hlen)
	h := header.IPv4(b)
	h.Encode(&header.IPv4Fields{
		TotalLength: uint16(hlen + payloadLen), ID: id, Flags: flags, FragmentOffset: off, TTL: ttl, Protocol: proto,
		SrcAddr: src, DstAddr: dst,
	})
	h.SetHeaderLength(uint8(hlen))
	copy(b[header.IPv4MinimumSize:], opts)
	h.SetChecksum(^h.CalculateChecksum())
	return b
}

// ip4Payload builds a transport payload for proto.
func ip4Payload(r *rand.Rand, proto uint8, ownSrc tcpip.Address) []byte {
	switch tcpip.TransportProtocolNumber(proto) {
	case ip4Proto:
		b := append([]byte{0x0f, 0xa0, 0, byte([]int{80, 80, 81}[r.IntN(3)])}, rbytes(r, []int{0, 3, 20}[r.IntN(3)])...)
		if r.IntN(10) == 0 {
			b = b[:2]
		}
		return b
	case header.ICMPv4ProtocolNumber:
		var b []byte
		switch r.IntN(6) {
		case 0, 1:
			b = append([]byte{byte(header.ICMPv4Echo), 0, 0, 0, 0, 7, 0, byte(r.IntN(4))}, rbytes(r, r.IntN(12))...)
		case 2:
			b = append([]byte{byte(header.ICMPv4EchoReply), 0, 0, 0, 0, 7, 0, 1}, rbytes(r, 4)...)
		case 3:
			// An error about a packet we sent.
			inner := ip4Header(ownSrc, ip4Addrs[10], uint8([]tcpip.TransportProtocolNumber{ip4Proto, 99}[r.IntN(2)]), 64, 5, 0, 0, nil, 8)
			inner = append(inner, 0, 80, 0x0f, 0xa0, 1, 2, 3, 4)
			code := []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 13, 15, 16}[r.IntN(13)]
			mtu := []int{0, 1200, 50}[r.IntN(3)]
			b = append([]byte{byte(header.ICMPv4DstUnreachable), byte(code), 0, 0, 0, 0, byte(mtu >> 8), byte(mtu)}, inner...)
			if r.IntN(5) == 0 {
				b = b[:12]
			}
		case 4:
			b = append([]byte{byte([]header.ICMPv4Type{header.ICMPv4TimeExceeded, header.ICMPv4SrcQuench, header.ICMPv4Redirect, header.ICMPv4ParamProblem,
				header.ICMPv4Timestamp, header.ICMPv4TimestampReply, header.ICMPv4InfoRequest, header.ICMPv4InfoReply, 42}[r.IntN(9)]), 0, 0, 0, 0, 0, 0, 0},
				rbytes(r, 8)...)
		default:
			b = []byte{8, 0, 0}
		}
		if len(b) >= header.ICMPv4MinimumSize {
			binary.BigEndian.PutUint16(b[2:], ^checksum.Checksum(b, 0))
			if r.IntN(10) == 0 {
				b[2] ^= 1
			}
		}
		return b
	case header.IGMPProtocolNumber:
		var b []byte
		switch r.IntN(6) {
		case 0: // v2 general or group query.
			b = []byte{0x11, byte([]int{0, 10, 100}[r.IntN(3)]), 0, 0}
			b = append(b, ip4Addrs[[]int{6, 9}[r.IntN(2)]].AsSlice()...)
		case 1: // v3 query.
			b = []byte{0x11, byte([]int{0, 10, 200}[r.IntN(3)]), 0, 0}
			b = append(b, ip4Addrs[[]int{6, 9}[r.IntN(2)]].AsSlice()...)
			b = append(b, byte(r.IntN(8)), byte(r.IntN(200)), 0, byte(r.IntN(2)))
			if b[len(b)-1] == 1 {
				b = append(b, 10, 0, 0, 2)
			}
		case 2:
			b = append([]byte{byte([]int{0x12, 0x16}[r.IntN(2)]), 0, 0, 0}, ip4Addrs[9].AsSlice()...)
		case 3:
			b = append([]byte{0x17, 0, 0, 0}, ip4Addrs[9].AsSlice()...)
		case 4:
			b = append([]byte{0x33, 0, 0, 0}, ip4Addrs[9].AsSlice()...)
		default:
			b = []byte{0x11, 0, 0}
		}
		if len(b) >= 4 {
			binary.BigEndian.PutUint16(b[2:], ^checksum.Checksum(b, 0))
			if r.IntN(12) == 0 {
				b[3] ^= 1
			}
		}
		return b
	}
	return rbytes(r, 6)
}

// ip4InPacket builds a random received packet.
func ip4InPacket(r *rand.Rand) []byte {
	srcs := []int{1, 4, 10, 1, 4, 5, 6, 7, 8, 12, 0, 11}
	dsts := []int{0, 0, 3, 3, 7, 2, 12, 8, 9, 10, 5, 4, 14, 1}
	src := ip4Addrs[srcs[r.IntN(len(srcs))]]
	dst := ip4Addrs[dsts[r.IntN(len(dsts))]]
	proto := []tcpip.TransportProtocolNumber{ip4Proto, ip4Proto, header.ICMPv4ProtocolNumber, header.ICMPv4ProtocolNumber, header.IGMPProtocolNumber, 99}[r.IntN(6)]
	ttl := uint8([]int{64, 64, 1, 0, 255}[r.IntN(5)])
	var opts []byte
	if r.IntN(4) == 0 {
		opts = ip4Options(r)
	}
	if proto == header.IGMPProtocolNumber && r.IntN(3) != 0 {
		ttl = 1
		if r.IntN(4) != 0 {
			opts = []byte{byte(header.IPv4OptionRouterAlertType), 4, 0, 0}
		}
	}
	own := ip4Addrs[[]int{0, 3}[r.IntN(2)]]
	payload := ip4Payload(r, uint8(proto), own)
	if proto == header.ICMPv4ProtocolNumber && len(payload) > 0 && payload[0] == byte(header.ICMPv4DstUnreachable) && r.IntN(4) != 0 {
		dst = own
		src = ip4Addrs[10]
	}
	var flags uint8
	if r.IntN(6) == 0 {
		flags = header.IPv4FlagDontFragment
	}
	b := append(ip4Header(src, dst, uint8(proto), ttl, uint16(r.IntN(3)), flags, 0, opts, len(payload)), payload...)
	switch r.IntN(14) {
	case 0:
		b[10] ^= 0x40 // Bad checksum.
	case 1:
		b = b[:r.IntN(len(b))]
	case 2:
		b[0] = 0x65 // Bad version.
	case 3:
		binary.BigEndian.PutUint16(b[2:], uint16(len(b)+8)) // Long total length.
		h := header.IPv4(b)
		h.SetChecksum(0)
		h.SetChecksum(^h.CalculateChecksum())
	}
	return b
}

// ip4Fragments splits a random datagram into fragments and picks some in a
// random order.
func ip4Fragments(r *rand.Rand) [][]byte {
	src := ip4Addrs[[]int{1, 4, 10}[r.IntN(3)]]
	dst := ip4Addrs[[]int{0, 3, 7, 10}[r.IntN(4)]]
	proto := []tcpip.TransportProtocolNumber{ip4Proto, header.ICMPv4ProtocolNumber}[r.IntN(2)]
	var payload []byte
	if proto == ip4Proto {
		payload = append([]byte{0x0f, 0xa0, 0, 80}, rbytes(r, 20+r.IntN(40))...)
	} else {
		payload = append([]byte{8, 0, 0, 0, 0, 9, 0, 1}, rbytes(r, 20+r.IntN(40))...)
		binary.BigEndian.PutUint16(payload[2:], ^checksum.Checksum(payload, 0))
	}
	id := uint16(100 + r.IntN(3))
	var opts []byte
	if r.IntN(5) == 0 {
		opts = ip4Options(r)
	}
	var frags [][]byte
	for off := 0; off < len(payload); {
		n := []int{8, 16, 24}[r.IntN(3)]
		if off+n >= len(payload) {
			n = len(payload) - off
		}
		var flags uint8
		if off+n < len(payload) {
			flags = header.IPv4FlagMoreFragments
		}
		if r.IntN(15) == 0 {
			flags = header.IPv4FlagMoreFragments
		}
		frags = append(frags, append(ip4Header(src, dst, uint8(proto), 64, id, flags, uint16(off), opts, n), payload[off:off+n]...))
		off += n
		if r.IntN(12) == 0 {
			off -= 8 // Overlap.
		}
	}
	r.Shuffle(len(frags), func(i, j int) { frags[i], frags[j] = frags[j], frags[i] })
	if r.IntN(4) == 0 {
		frags = frags[:r.IntN(len(frags))]
	}
	return frags
}

func goldenIpv4Scenarios(w *bufio.Writer, r *rand.Rand) {
	// Scenarios from 120 on install nftables rules.
	for sc := 0; sc < 160; sc++ {
		var log []string
		clock := faketime.NewManualClock()
		igmpOn := r.IntN(2) == 0
		handleLocal := r.IntN(2) == 0
		s := stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocolWithOptions(ipv4.Options{IGMP: ipv4.IGMPOptions{Enabled: igmpOn}})},
			TransportProtocols: []stack.TransportProtocolFactory{func(*stack.Stack) stack.TransportProtocol { return &ip4Transport{log: &log} }},
			Clock:              clock,
			HandleLocal:        handleLocal,
			RandSource:         &splitMixSource{s: uint64(sc)},
			SecureRNG:          &ip4Reader{s: splitMixSource{s: uint64(sc) + 1000}},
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
		a1 := r.IntN(5) != 0
		a2 := r.IntN(2) == 0
		if a1 {
			if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: ip4Addrs[0], PrefixLen: 24}}, stack.AddressProperties{}); err != nil {
				panic(err)
			}
		}
		if a2 {
			if err := s.AddProtocolAddress(2, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: ip4Addrs[3], PrefixLen: 24}}, stack.AddressProperties{}); err != nil {
				panic(err)
			}
		}
		s.SetRouteTable([]tcpip.Route{
			{Destination: tcpip.AddressWithPrefix{Address: ip4Addrs[0], PrefixLen: 24}.Subnet(), NIC: 1},
			{Destination: tcpip.AddressWithPrefix{Address: ip4Addrs[3], PrefixLen: 24}.Subnet(), NIC: 2},
			{Destination: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{}), PrefixLen: 0}.Subnet(), Gateway: ip4Addrs[13], NIC: 1},
		})
		ep := &ip4Endpoint{name: "e80", log: &log}
		if err := s.RegisterTransportEndpoint([]tcpip.NetworkProtocolNumber{ipv4.ProtocolNumber}, ip4Proto, stack.TransportEndpointID{LocalPort: 80}, ep, ports.Flags{}, 0); err != nil {
			panic(err)
		}
		raw := r.IntN(3) == 0
		if raw {
			if err := s.RegisterRawTransportEndpoint(ipv4.ProtocolNumber, ip4Proto, &ip4Raw{name: "r253", log: &log}); err != nil {
				panic(err)
			}
		}
		fmt.Fprintf(w, "4stack %d %t %t %t %t %t => ok\n", sc, igmpOn, handleLocal, a1, a2, raw)
		if sc >= 120 {
			ipNftSetup(w, r, s, clock, "4", false, ip4Addrs)
		}
		mdisp := &ip4McastDisp{log: &log}
		for k := 0; k < 40; k++ {
			var line string
			switch op := r.IntN(40); {
			case op < 14:
				nic := 1 + r.IntN(2)
				b := ip4InPacket(r)
				pt := tcpip.PacketType([]int{0, 0, 0, 0, 1, 2, 3}[r.IntN(7)])
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
				pkt.PktType = pt
				links[nic-1].disp.DeliverNetworkPacket(ipv4.ProtocolNumber, pkt)
				pkt.DecRef()
				line = fmt.Sprintf("4in %d %d %s => ok", nic, pt, tcpHex(b))
			case op < 17:
				nic := 1 + r.IntN(2)
				var hs []string
				for _, b := range ip4Fragments(r) {
					pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
					links[nic-1].disp.DeliverNetworkPacket(ipv4.ProtocolNumber, pkt)
					pkt.DecRef()
					hs = append(hs, tcpHex(b))
				}
				if len(hs) == 0 {
					hs = []string{"-"}
				}
				line = fmt.Sprintf("4frag %d %s => ok", nic, strings.Join(hs, ","))
			case op < 22:
				ai := []int{1, 2, 4, 7, 9, 10, 0, 12, 8}[r.IntN(9)]
				li := []int{6, 6, 6, 0, 3}[r.IntN(5)]
				size := []int{0, 10, 100, 1400, 3000}[r.IntN(5)]
				ttl := uint8([]int{64, 1, 0}[r.IntN(3)])
				tos := uint8(r.IntN(2) * 0x10)
				df := r.IntN(4) == 0
				exp := uint16(r.IntN(6) / 5 * 7)
				var local tcpip.Address
				if li != 6 {
					local = ip4Addrs[li]
				}
				mloop := r.IntN(2) == 0
				rt, err := s.FindRoute(0, local, ip4Addrs[ai], ipv4.ProtocolNumber, mloop)
				out := coreErr(err)
				if err == nil {
					data := make([]byte, size)
					for i := range data {
						data[i] = byte(i)
					}
					pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: int(rt.MaxHeaderLength()) + 4, Payload: buffer.MakeWithData(data)})
					th := pkt.TransportHeader().Push(4)
					binary.BigEndian.PutUint16(th, 4000)
					binary.BigEndian.PutUint16(th[2:], 80)
					pkt.TransportProtocolNumber = ip4Proto
					werr := rt.WritePacket(stack.NetworkHeaderParams{Protocol: ip4Proto, TTL: ttl, TOS: tos, DF: df, ExperimentOptionValue: exp}, pkt)
					pkt.DecRef()
					out = fmt.Sprintf("%s %s>%s", coreErr(werr), rt.LocalAddress(), rt.RemoteAddress())
					rt.Release()
				}
				line = fmt.Sprintf("4write %d %d %d %d %d %t %d %t => %s", ai, li, size, ttl, tos, df, exp, mloop, out)
			case op < 24:
				ai := []int{1, 4, 10, 7}[r.IntN(4)]
				src := ip4Addrs[[]int{6, 0, 4}[r.IntN(3)]]
				id := uint16(r.IntN(2) * 77)
				flags := uint8([]int{0, header.IPv4FlagDontFragment, header.IPv4FlagMoreFragments}[r.IntN(3)])
				size := []int{4, 50, 2000}[r.IntN(3)]
				var opts []byte
				if r.IntN(3) == 0 {
					opts = ip4Options(r)
				}
				data := make([]byte, size)
				for i := range data {
					data[i] = byte(i * 3)
				}
				b := append(ip4Header(src, ip4Addrs[ai], uint8(ip4Proto), 9, id, flags, 0, opts, size), data...)
				if r.IntN(6) == 0 {
					b = b[:10]
				}
				rt, err := s.FindRoute(0, tcpip.Address{}, ip4Addrs[ai], ipv4.ProtocolNumber, false)
				out := coreErr(err)
				if err == nil {
					pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: int(rt.MaxHeaderLength()), Payload: buffer.MakeWithData(b)})
					werr := rt.WriteHeaderIncludedPacket(pkt)
					pkt.DecRef()
					out = coreErr(werr)
					rt.Release()
				}
				line = fmt.Sprintf("4hdr %d %s => %s", ai, tcpHex(b), out)
			case op < 27:
				d := []time.Duration{0, 500 * time.Millisecond, time.Second, 5 * time.Second, 31 * time.Second, 400 * time.Second}[r.IntN(6)]
				clock.Advance(d)
				line = fmt.Sprintf("4advance %d => ok", d)
			case op < 29:
				nic := tcpip.NICID(1 + r.IntN(2))
				ga := ip4Addrs[[]int{9, 9, 10, 8}[r.IntN(4)]]
				join := r.IntN(2) == 0
				var err tcpip.Error
				if join {
					err = s.JoinGroup(ipv4.ProtocolNumber, nic, ga)
				} else {
					err = s.LeaveGroup(ipv4.ProtocolNumber, nic, ga)
				}
				line = fmt.Sprintf("4group %d %s %t => %s", nic, ga, join, coreErr(err))
			case op < 30:
				nic := tcpip.NICID(1 + r.IntN(2))
				v := ipv4.IGMPVersion(1 + r.IntN(3))
				e, err := s.GetNetworkEndpoint(nic, ipv4.ProtocolNumber)
				if err != nil {
					panic(err)
				}
				prev := e.(ipv4.IGMPEndpoint).SetIGMPVersion(v)
				line = fmt.Sprintf("4igmpver %d %d => %d", nic, v, prev)
			case op < 32:
				nic := tcpip.NICID(1 + r.IntN(2))
				if igmpOn {
					line = fmt.Sprintf("4noop %d => ok", nic)
					break
				}
				en := r.IntN(2) == 0
				prev, err := s.SetNICForwarding(nic, ipv4.ProtocolNumber, en)
				line = fmt.Sprintf("4fwd %d %t => %t %s", nic, en, prev, coreErr(err))
			case op < 33:
				nic := tcpip.NICID(1 + r.IntN(2))
				en := r.IntN(3) != 0
				prev, err := s.SetNICMulticastForwarding(nic, ipv4.ProtocolNumber, en)
				line = fmt.Sprintf("4mfwd %d %t => %t %s", nic, en, prev, coreErr(err))
			case op < 34:
				var disp stack.MulticastForwardingEventDispatcher
				on := r.IntN(4) != 0
				if on {
					disp = mdisp
				}
				var res string
				enable := on || r.IntN(2) == 0
				if enable {
					was, err := s.EnableMulticastForwardingForProtocol(ipv4.ProtocolNumber, disp)
					res = fmt.Sprintf("%t %s", was, coreErr(err))
				} else {
					res = coreErr(s.DisableMulticastForwardingForProtocol(ipv4.ProtocolNumber))
				}
				line = fmt.Sprintf("4mcast %t %t => %s", on, enable, res)
			case op < 35:
				src := ip4Addrs[[]int{1, 4, 10, 7}[r.IntN(4)]]
				dst := ip4Addrs[[]int{9, 8, 1}[r.IntN(3)]]
				in := tcpip.NICID(1 + r.IntN(3))
				out := tcpip.NICID([]int{1, 2, 3}[r.IntN(3)])
				minTTL := uint8(r.IntN(3))
				key := stack.UnicastSourceAndMulticastDestination{Source: src, Destination: dst}
				var res string
				kind := r.IntN(3)
				rm := r.IntN(2) == 0
				switch kind {
				case 0, 1:
					res = coreErr(s.AddMulticastRoute(ipv4.ProtocolNumber, key, stack.MulticastRoute{ExpectedInputInterface: in, OutgoingInterfaces: []stack.MulticastRouteOutgoingInterface{{ID: out, MinTTL: minTTL}}}))
				default:
					t, err := s.MulticastRouteLastUsedTime(ipv4.ProtocolNumber, key)
					res = fmt.Sprintf("%d %s", t.Sub(tcpip.MonotonicTime{}), coreErr(err))
					if rm {
						res += " " + coreErr(s.RemoveMulticastRoute(ipv4.ProtocolNumber, key))
					}
				}
				line = fmt.Sprintf("4mroute %s %s %d %d %d %d %t => %s", src, dst, in, out, minTTL, kind, rm, res)
			case op < 36:
				nic := tcpip.NICID(1 + r.IntN(2))
				ai := []int{0, 3, 1, 4}[r.IntN(4)]
				add := r.IntN(2) == 0
				var err tcpip.Error
				if add {
					err = s.AddProtocolAddress(nic, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: ip4Addrs[ai], PrefixLen: 24}}, stack.AddressProperties{})
				} else {
					err = s.RemoveAddress(nic, ip4Addrs[ai])
				}
				line = fmt.Sprintf("4addr %d %d %t => %s", nic, ai, add, coreErr(err))
			case op < 37:
				nic := tcpip.NICID(1 + r.IntN(2))
				up := r.IntN(3) != 0
				var err tcpip.Error
				if up {
					err = s.EnableNIC(nic)
				} else {
					err = s.DisableNIC(nic)
				}
				line = fmt.Sprintf("4up %d %t => %s", nic, up, coreErr(err))
			case op < 38:
				nic := 1 + r.IntN(2)
				mtu := uint32([]int{1500, 576, 100, 68}[r.IntN(4)])
				links[nic-1].mtu = mtu
				line = fmt.Sprintf("4mtu %d %d => ok", nic, mtu)
			case op < 39:
				limit := []float64{1000, 1, 0}[r.IntN(3)]
				burst := []int{50, 1, 0}[r.IntN(3)]
				s.SetICMPLimit(rate.Limit(limit))
				s.SetICMPBurst(burst)
				line = fmt.Sprintf("4icmplimit %g %d => ok", limit, burst)
			default:
				nic := tcpip.NICID(1 + r.IntN(2))
				var res string
				switch r.IntN(3) {
				case 0:
					e, _ := s.GetNetworkEndpoint(nic, ipv4.ProtocolNumber)
					allow := r.IntN(2) == 0
					e.(interface{ SetAllowMartianLoopback(bool) }).SetAllowMartianLoopback(allow)
					res = fmt.Sprintf("martian %t", allow)
				case 1:
					v := tcpip.AllowExternalLoopbackTrafficOption(r.IntN(2) == 0)
					res = fmt.Sprintf("extloop %t %s", bool(v), coreErr(s.SetNetworkProtocolOption(ipv4.ProtocolNumber, &v)))
				default:
					v := tcpip.DefaultTTLOption(uint8([]int{64, 3}[r.IntN(2)]))
					res = fmt.Sprintf("ttl %d %s", uint8(v), coreErr(s.SetNetworkProtocolOption(ipv4.ProtocolNumber, &v)))
				}
				line = fmt.Sprintf("4opt %d %s => ok", nic, res)
			}
			clock.RunImmediatelyScheduledJobs()
			fmt.Fprintln(w, line)
			for i, l := range links {
				for _, o := range l.written {
					log = append(log, fmt.Sprintf("out%d:%s", i+1, o))
				}
				l.written = nil
			}
			sort.Strings(log)
			if len(log) > 0 {
				fmt.Fprintf(w, "4log => %s\n", strings.Join(log, ","))
			}
			log = log[:0]
		}
		var st []string
		for nic := tcpip.NICID(1); nic <= 2; nic++ {
			e, err := s.GetNetworkEndpoint(nic, ipv4.ProtocolNumber)
			if err != nil {
				panic(err)
			}
			st = append(st, ip4StatValues(reflect.ValueOf(e.Stats().(*ipv4.Stats)).Elem()))
		}
		gs := s.Stats()
		st = append(st, ip4StatValues(reflect.ValueOf(gs.IP)), ip4StatValues(reflect.ValueOf(gs.ICMP.V4)), ip4StatValues(reflect.ValueOf(gs.IGMP)))
		fmt.Fprintf(w, "4stats => %s\n", strings.Join(st, " "))
		s.Destroy()
	}
}
