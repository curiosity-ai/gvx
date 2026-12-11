package main

// Golden data for pkg/tcpip/network/ipv6, driven through the real Go stack.
// Each scenario builds a stack with IPv6 and a test transport on two
// channel-style links, with random NDP, DAD, MLD, and SLAAC options, then
// runs random operations: injected packets (unicast, multicast, extension
// headers, ICMPv6 errors, echo, NDP neighbor and router messages, MLD, and
// malformed ones), fragments, writes that fragment, header-included writes,
// forwarding, multicast routes, group changes, address and NIC changes, MTU
// changes, duplicate address checks, and clock advances. After each
// operation it records every packet written to a link, every transport
// delivery and error, and every NDP event. Each scenario ends with the
// addresses and the IP and ICMPv6 counters of each endpoint and of the
// stack. tests/Gvx.Tests/Ipv6Tests.cs replays it.
//
// Go iterates maps in several places, and the manual clock runs timers
// that are due at the same time in map order and timers that are due now on
// their own goroutines. To keep the output deterministic:
//   - every operation first advances the clock by a random tick, so timers
//     of different operations never come due together;
//   - a scenario with MLD keeps at most one reporting group per NIC: no
//     temporary or opaque addresses, no forwarding, and addresses that share
//     one solicited-node group;
//   - with DAD, a NIC is enabled only with at most one unicast address to
//     probe, and a Router Advertisement carries at most one prefix;
//   - prefix lifetimes never make a deprecation and an invalidation coincide.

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
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/ports"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

func init() { registerGolden("ipv6", goldenIpv6) }

func goldenIpv6(dir string) error {
	r := rand.New(rand.NewPCG(6060, 6))
	return createText(filepath.Join(dir, "ipv6.txt"), func(w *bufio.Writer) { goldenIpv6Scenarios(w, r) })
}

// ---- test transport ----

// ip6Proto is the test transport protocol. 253 is the IPv6 experiment
// extension header, so IPv6 uses 250.
const ip6Proto tcpip.TransportProtocolNumber = 250

// ip6Transport is ip4Transport with protocol number 250.
type ip6Transport struct{ ip4Transport }

func (*ip6Transport) Number() tcpip.TransportProtocolNumber { return ip6Proto }

// ---- NDP events ----

func ip6Sub(s tcpip.Subnet) string { return fmt.Sprintf("%s/%d", s.ID(), s.Prefix()) }

func ip6DADResult(r stack.DADResult) string {
	switch r := r.(type) {
	case *stack.DADSucceeded:
		return "ok"
	case *stack.DADAborted:
		return "aborted"
	case *stack.DADError:
		return "error/" + errTypeName(r.Err)
	case *stack.DADDupAddrDetected:
		return "dup/" + string(r.HolderLinkAddress.String())
	}
	panic(fmt.Sprintf("unknown DAD result %T", r))
}

func ip6Lifetimes(l stack.AddressLifetimes) string {
	return fmt.Sprintf("%t/%d/%d", l.Deprecated, l.PreferredUntil.Sub(tcpip.MonotonicTime{}), l.ValidUntil.Sub(tcpip.MonotonicTime{}))
}

// ip6AddrDisp logs the events of one SLAAC address.
type ip6AddrDisp struct {
	addr tcpip.AddressWithPrefix
	log  *[]string
}

func (d *ip6AddrDisp) OnChanged(l stack.AddressLifetimes, s stack.AddressAssignmentState) {
	*d.log = append(*d.log, fmt.Sprintf("adch:%s:%s:%s", d.addr, ip6Lifetimes(l), s))
}

func (d *ip6AddrDisp) OnRemoved(reason stack.AddressRemovalReason) {
	*d.log = append(*d.log, fmt.Sprintf("adrm:%s:%s", d.addr, reason))
}

// ip6NDPDisp logs NDP events.
type ip6NDPDisp struct {
	log      *[]string
	addrDisp bool
}

func (d *ip6NDPDisp) OnDuplicateAddressDetectionResult(nic tcpip.NICID, addr tcpip.Address, r stack.DADResult) {
	*d.log = append(*d.log, fmt.Sprintf("dad:%d:%s:%s", nic, addr, ip6DADResult(r)))
}

func (d *ip6NDPDisp) OnOffLinkRouteUpdated(nic tcpip.NICID, dest tcpip.Subnet, router tcpip.Address, prf header.NDPRoutePreference) {
	*d.log = append(*d.log, fmt.Sprintf("olr:%d:%s:%s:%d", nic, ip6Sub(dest), router, prf))
}

func (d *ip6NDPDisp) OnOffLinkRouteInvalidated(nic tcpip.NICID, dest tcpip.Subnet, router tcpip.Address) {
	*d.log = append(*d.log, fmt.Sprintf("oli:%d:%s:%s", nic, ip6Sub(dest), router))
}

func (d *ip6NDPDisp) OnOnLinkPrefixDiscovered(nic tcpip.NICID, prefix tcpip.Subnet) {
	*d.log = append(*d.log, fmt.Sprintf("opd:%d:%s", nic, ip6Sub(prefix)))
}

func (d *ip6NDPDisp) OnOnLinkPrefixInvalidated(nic tcpip.NICID, prefix tcpip.Subnet) {
	*d.log = append(*d.log, fmt.Sprintf("opi:%d:%s", nic, ip6Sub(prefix)))
}

func (d *ip6NDPDisp) OnAutoGenAddress(nic tcpip.NICID, addr tcpip.AddressWithPrefix) stack.AddressDispatcher {
	*d.log = append(*d.log, fmt.Sprintf("aga:%d:%s", nic, addr))
	if d.addrDisp {
		return &ip6AddrDisp{addr: addr, log: d.log}
	}
	return nil
}

func (d *ip6NDPDisp) OnAutoGenAddressDeprecated(nic tcpip.NICID, addr tcpip.AddressWithPrefix) {
	*d.log = append(*d.log, fmt.Sprintf("agd:%d:%s", nic, addr))
}

func (d *ip6NDPDisp) OnAutoGenAddressInvalidated(nic tcpip.NICID, addr tcpip.AddressWithPrefix) {
	*d.log = append(*d.log, fmt.Sprintf("agi:%d:%s", nic, addr))
}

func (d *ip6NDPDisp) OnRecursiveDNSServerOption(nic tcpip.NICID, addrs []tcpip.Address, lifetime time.Duration) {
	var s []string
	for _, a := range addrs {
		s = append(s, a.String())
	}
	*d.log = append(*d.log, fmt.Sprintf("rdnss:%d:%s:%d", nic, strings.Join(s, ";"), lifetime))
}

func (d *ip6NDPDisp) OnDNSSearchListOption(nic tcpip.NICID, names []string, lifetime time.Duration) {
	*d.log = append(*d.log, fmt.Sprintf("dnssl:%d:%s:%d", nic, strings.Join(names, ";"), lifetime))
}

func (d *ip6NDPDisp) OnDHCPv6Configuration(nic tcpip.NICID, c ipv6.DHCPv6ConfigurationFromNDPRA) {
	*d.log = append(*d.log, fmt.Sprintf("dhcp:%d:%s", nic, c))
}

// ---- addresses ----

func ip6A(s string) tcpip.Address {
	var b [16]byte
	for i, g := range strings.Split(s, ":") {
		var v uint64
		fmt.Sscanf(g, "%x", &v)
		binary.BigEndian.PutUint16(b[2*i:], uint16(v))
	}
	return tcpip.AddrFrom16(b)
}

var ip6Addrs = []tcpip.Address{
	ip6A("fe80:0:0:0:0:0:0:1"),       // 0: link-local of NIC 1.
	ip6A("fe80:0:0:0:0:0:0:2"),       // 1: link-local of NIC 2.
	ip6A("2001:db8:1:0:0:0:0:1"),     // 2: global of NIC 1.
	ip6A("2001:db8:2:0:0:0:0:2"),     // 3: global of NIC 2.
	ip6A("2001:db8:1:0:0:0:0:5"),     // 4: neighbor on NIC 1.
	ip6A("2001:db8:2:0:0:0:0:7"),     // 5: neighbor on NIC 2.
	ip6A("0:0:0:0:0:0:0:0"),          // 6: unspecified.
	ip6A("0:0:0:0:0:0:0:1"),          // 7: loopback.
	ip6A("ff02:0:0:0:0:0:0:1"),       // 8: all nodes.
	ip6A("ff02:0:0:0:0:1:ff00:1"),    // 9: solicited-node of ::1.
	ip6A("ff0e:0:0:0:0:0:0:101"),     // 10: global multicast.
	ip6A("2001:db8:9:0:0:0:0:9"),     // 11: off-link.
	ip6A("0:0:0:0:0:ffff:a00:1"),     // 12: IPv4-mapped.
	ip6A("fe80:0:0:0:0:0:0:99"),      // 13: link-local router.
	ip6A("ff02:0:0:0:0:0:0:2"),       // 14: all routers.
	ip6A("ff05:0:0:0:0:0:1:3"),       // 15: site-local multicast.
	ip6A("ff01:0:0:0:0:0:0:5"),       // 16: interface-local multicast.
	ip6A("2001:db8:1:0:0:0:0:99"),    // 17: other neighbor on NIC 1.
	ip6A("ff02:0:0:0:0:1:ff00:2"),    // 18: solicited-node of ::2.
	ip6A("2001:db8:3:0:0:0:0:1"),     // 19: second global of NIC 1.
	ip6A("2001:db8:3:0:0:0:0:2"),     // 20: second global of NIC 2.
	ip6A("2001:db8:1:0:0:0:0:fe"),    // 21: default gateway.
	ip6A("fe80:0:0:0:0:ff:fe00:1"),   // 22: EUI-64 link-local of NIC 1.
	ip6A("2001:db8:a:0:0:ff:fe00:1"), // 23: EUI-64 SLAAC address of NIC 1.
}

var ip6Macs = []tcpip.LinkAddress{
	tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, 1}), tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, 2}),
	tcpip.LinkAddress([]byte{0x0a, 0, 0, 0, 0, 5}), tcpip.LinkAddress([]byte{0x0a, 0, 0, 0, 0, 0x99}),
}

// ---- packets ----

func ip6Header(src, dst tcpip.Address, next uint8, hop, tc uint8, payloadLen int) []byte {
	b := make([]byte, header.IPv6MinimumSize)
	header.IPv6(b).Encode(&header.IPv6Fields{
		PayloadLength: uint16(payloadLen), TransportProtocol: tcpip.TransportProtocolNumber(next), HopLimit: hop, TrafficClass: tc,
		SrcAddr: src, DstAddr: dst,
	})
	return b
}

// ip6Ext is an extension header: its identifier and its bytes with the
// Next Header byte left zero.
type ip6Ext struct {
	id uint8
	b  []byte
}

// ip6Chain joins extension headers before the protocol final and returns
// the first identifier and the bytes.
func ip6Chain(exts []ip6Ext, final uint8) (uint8, []byte) {
	var out []byte
	next := final
	for i := len(exts) - 1; i >= 0; i-- {
		b := append([]byte(nil), exts[i].b...)
		b[0] = next
		out = append(b, out...)
		next = exts[i].id
	}
	return next, out
}

// ip6Options returns 6 or 14 option bytes for a Hop-by-Hop or Destination
// Options header.
func ip6Options(r *rand.Rand, hbh bool) []byte {
	switch r.IntN(11) {
	case 0, 1:
		if hbh {
			return []byte{5, 2, 0, 0, 1, 0} // Router Alert MLD.
		}
		return []byte{1, 4, 0, 0, 0, 0}
	case 2:
		return []byte{5, 2, 0, 1, 1, 0} // Router Alert RSVP.
	case 3:
		return []byte{0, 0, 0, 0, 0, 0} // Pad1.
	case 4:
		return []byte{0x1e, 4, 1, 2, 3, 4} // Unknown, skip.
	case 5:
		return []byte{0x5e, 4, 1, 2, 3, 4} // Unknown, discard.
	case 6:
		return []byte{0x9e, 4, 1, 2, 3, 4} // Unknown, discard and ICMP.
	case 7:
		return []byte{0xde, 4, 1, 2, 3, 4} // Unknown, ICMP unless multicast.
	case 8:
		return []byte{5, 2, 0, 0, 5, 2, 0, 0, 1, 4, 0, 0, 0, 0} // Two Router Alerts.
	case 9:
		return []byte{5, 9, 0, 0, 0, 0} // Overlong option.
	}
	return []byte{1, 0, 0x1e, 2, 0, 0}
}

func ip6OptsHdr(id uint8, opts []byte) ip6Ext {
	b := append([]byte{0, byte((len(opts)+2)/8 - 1)}, opts...)
	return ip6Ext{id: id, b: b}
}

// ip6Exts returns random extension headers for an incoming packet.
func ip6Exts(r *rand.Rand) []ip6Ext {
	var exts []ip6Ext
	switch r.IntN(10) {
	case 0, 1:
		exts = append(exts, ip6OptsHdr(0, ip6Options(r, true)))
	case 2:
		exts = append(exts, ip6OptsHdr(60, ip6Options(r, false)))
	case 3:
		exts = append(exts, ip6Ext{43, []byte{0, 0, byte(r.IntN(5)), byte(r.IntN(2)), 0, 0, 0, 0}}) // Routing.
	case 4:
		exts = append(exts, ip6Ext{44, []byte{0, 0, 0, 0, 0, 0, 0, byte(1 + r.IntN(9))}}) // Atomic fragment.
	case 5:
		exts = append(exts, ip6Ext{253, []byte{0, 0, 0, byte(r.IntN(3)), 0, 0, 0, 0}}) // Experiment.
	case 6:
		exts = append(exts, ip6OptsHdr(60, ip6Options(r, false)), ip6OptsHdr(0, ip6Options(r, true))) // Misplaced Hop-by-Hop.
	case 7:
		exts = append(exts, ip6OptsHdr(0, ip6Options(r, true)), ip6OptsHdr(60, ip6Options(r, false)))
	}
	return exts
}

func ip6Opt(typ byte, body []byte) []byte {
	n := (2 + len(body) + 7) / 8
	b := make([]byte, n*8)
	b[0] = typ
	b[1] = byte(n)
	copy(b[2:], body)
	return b
}

func ip6PrefixInfo(r *rand.Rand) []byte {
	prefixes := []tcpip.Address{ip6A("2001:db8:a:0:0:0:0:0"), ip6A("2001:db8:b:0:0:0:0:0"), ip6A("fe80:0:0:0:0:0:0:0"), ip6A("2001:db8:1:0:0:0:0:0"), ip6A("0:0:0:0:0:0:0:0")}
	plen := []byte{64, 64, 64, 48, 0}
	i := r.IntN(len(prefixes))
	if i == 4 && r.IntN(2) == 0 {
		i = 0
	}
	vls := []uint32{0, 30, 300, 7201, 0xffffffff}
	pls := []uint32{0, 10, 20, 100, 0xffffffff}
	vl := vls[r.IntN(len(vls))]
	pl := pls[r.IntN(len(pls))]
	body := make([]byte, 30)
	body[0] = plen[i]
	if i == 0 && r.IntN(6) == 0 {
		body[0] = 56
	}
	body[1] = byte([]int{0xc0, 0xc0, 0x80, 0x40, 0}[r.IntN(5)])
	binary.BigEndian.PutUint32(body[2:], vl)
	binary.BigEndian.PutUint32(body[6:], pl)
	copy(body[14:], prefixes[i].AsSlice())
	return ip6Opt(3, body)
}

// ip6NDPOpts returns random NDP options.
func ip6NDPOpts(r *rand.Rand, kind header.ICMPv6Type) []byte {
	var b []byte
	switch r.IntN(8) {
	case 0, 1, 2:
		mac := ip6Macs[2+r.IntN(2)]
		t := byte(1)
		if kind == header.ICMPv6NeighborAdvert {
			t = 2
		}
		b = append(b, ip6Opt(t, []byte(mac))...)
	case 3:
		b = append(b, ip6Opt(14, rbytes(r, 6))...) // Nonce.
	case 4:
		b = append(b, ip6Opt(1, []byte(ip6Macs[2]))...)
		b = append(b, ip6Opt(1, []byte(ip6Macs[3]))...) // Two source options.
	case 5:
		b = append(b, 1, 0, 0, 0, 0, 0, 0, 0) // Zero length.
	case 6:
		b = append(b, ip6Opt(5, []byte{0, 0, 0, 0, 5, 0xdc})...) // MTU, unknown here.
	}
	return b
}

func ip6RAOpts(r *rand.Rand, dad bool) []byte {
	var b []byte
	if r.IntN(2) == 0 {
		b = append(b, ip6Opt(1, []byte(ip6Macs[3]))...)
	}
	npi := r.IntN(3)
	if dad && npi > 1 {
		npi = 1
	}
	for i := 0; i < npi; i++ {
		b = append(b, ip6PrefixInfo(r)...)
	}
	if r.IntN(4) == 0 {
		body := make([]byte, 6+16*(1+r.IntN(2)))
		binary.BigEndian.PutUint32(body[2:], []uint32{0, 600, 0xffffffff}[r.IntN(3)])
		copy(body[6:], ip6Addrs[17].AsSlice())
		if len(body) > 22 {
			copy(body[22:], ip6Addrs[13].AsSlice())
		}
		b = append(b, ip6Opt(25, body)...)
	}
	if r.IntN(5) == 0 {
		body := []byte{0, 0, 0, 0, 2, 0x58}
		body = append(body, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0)
		if r.IntN(2) == 0 {
			body = append(body, 1, 'a', 0)
		}
		b = append(b, ip6Opt(31, body)...)
	}
	if r.IntN(4) == 0 {
		plen := []byte{0, 48, 64, 128}[r.IntN(4)]
		n := map[byte]int{0: 0, 48: 8, 64: 8, 128: 16}[plen]
		body := make([]byte, 6+n)
		body[0] = plen
		body[1] = byte(r.IntN(4) << 3)
		binary.BigEndian.PutUint32(body[2:], []uint32{0, 100, 0xffffffff}[r.IntN(3)])
		rp := ip6A("2001:db8:c:0:0:0:0:0")
		copy(body[6:], rp.AsSlice()[:n])
		b = append(b, ip6Opt(24, body)...)
	}
	if r.IntN(10) == 0 {
		b = append(b, 3, 0, 0, 0, 0, 0, 0, 0) // Malformed.
	}
	return b
}

// ip6ICMP builds an ICMPv6 message without its checksum.
func ip6ICMP(r *rand.Rand, own tcpip.Address, dad bool) []byte {
	var b []byte
	switch r.IntN(20) {
	case 0, 1, 2:
		b = append([]byte{128, 0, 0, 0, 0, 7, 0, byte(r.IntN(4))}, rbytes(r, r.IntN(12))...)
	case 3:
		b = append([]byte{129, 0, 0, 0, 0, 7, 0, 1}, rbytes(r, r.IntN(6))...)
	case 4: // An error about a packet we sent.
		next := uint8([]tcpip.TransportProtocolNumber{ip6Proto, 99, 44}[r.IntN(3)])
		inner := ip6Header(own, ip6Addrs[11], next, 64, 0, 16)
		if next == 44 {
			inner = append(inner, uint8(ip6Proto), 0, 0, byte(r.IntN(2)*8), 0, 0, 0, 9)
		}
		inner = append(inner, 0, 80, 0x0f, 0xa0, 1, 2, 3, 4)
		typ := []byte{1, 1, 1, 2, 2}[r.IntN(5)]
		code := byte(r.IntN(5))
		mtu := []uint32{1280, 1500, 100, 0}[r.IntN(4)]
		hdr := []byte{typ, code, 0, 0, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(hdr[4:], mtu)
		b = append(hdr, inner...)
		if r.IntN(5) == 0 {
			b = b[:20]
		}
	case 5:
		b = append([]byte{[]byte{3, 4, 137, 200, 1}[r.IntN(5)], byte(r.IntN(2)), 0, 0, 0, 0, 0, 0}, rbytes(r, 8)...)
	case 6, 7: // Neighbor Solicitation.
		targets := []tcpip.Address{own, own, ip6Addrs[4], ip6Addrs[8], ip6Addrs[0], ip6Addrs[22], ip6Addrs[23]}
		b = append([]byte{135, 0, 0, 0, 0, 0, 0, 0}, targets[r.IntN(len(targets))].AsSlice()...)
		b = append(b, ip6NDPOpts(r, header.ICMPv6NeighborSolicit)...)
	case 8, 9: // Neighbor Advertisement.
		targets := []tcpip.Address{ip6Addrs[4], ip6Addrs[17], ip6Addrs[13], own, ip6Addrs[22], ip6Addrs[23], ip6Addrs[21]}
		flags := byte([]int{0x60, 0x40, 0x20, 0xe0, 0}[r.IntN(5)])
		b = append([]byte{136, 0, 0, 0, flags, 0, 0, 0}, targets[r.IntN(len(targets))].AsSlice()...)
		b = append(b, ip6NDPOpts(r, header.ICMPv6NeighborAdvert)...)
	case 10: // Router Solicitation.
		b = append([]byte{133, 0, 0, 0, 0, 0, 0, 0}, ip6NDPOpts(r, header.ICMPv6RouterSolicit)...)
	case 11, 12, 13: // Router Advertisement.
		flags := byte([]int{0, 0x80, 0x40, 0x08, 0x18, 0x10}[r.IntN(6)])
		lifetime := []uint16{0, 1800, 60, 9000}[r.IntN(4)]
		b = []byte{134, 0, 0, 0, 64, flags, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
		binary.BigEndian.PutUint16(b[6:], lifetime)
		b = append(b, ip6RAOpts(r, dad)...)
	case 14, 15: // MLD.
		groups := []tcpip.Address{ip6Addrs[6], ip6Addrs[9], ip6Addrs[18], ip6Addrs[15], ip6Addrs[10]}
		g := groups[r.IntN(len(groups))]
		typ := []byte{130, 130, 131, 132, 143}[r.IntN(5)]
		delay := []uint16{0, 1000, 10000}[r.IntN(3)]
		b = []byte{typ, 0, 0, 0, byte(delay >> 8), byte(delay), 0, 0}
		b = append(b, g.AsSlice()...)
		if typ == 130 && r.IntN(2) == 0 { // MLDv2 query.
			b = append(b, byte(r.IntN(8)), byte(r.IntN(130)), 0, byte(r.IntN(2)))
			if b[len(b)-1] == 1 {
				b = append(b, ip6Addrs[4].AsSlice()...)
			}
		}
		if r.IntN(8) == 0 {
			b = b[:12]
		}
	case 16:
		b = []byte{byte(r.IntN(256)), 0, 0}
	default:
		b = append([]byte{128, 0, 0, 0, 0, 3, 0, 9}, rbytes(r, 4)...)
	}
	if len(b) >= 4 && r.IntN(15) == 0 {
		b[1] = 1 // Nonzero code.
	}
	return b
}

// ip6Finish fixes the ICMPv6 checksum of b for src and dst.
func ip6Finish(r *rand.Rand, b []byte, src, dst tcpip.Address) {
	if len(b) < header.ICMPv6MinimumSize {
		return
	}
	h := header.ICMPv6(b)
	h.SetChecksum(0)
	h.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{Header: h, Src: src, Dst: dst}))
	if r.IntN(12) == 0 {
		b[2] ^= 1
	}
}

func ip6TransportPayload(r *rand.Rand) []byte {
	b := append([]byte{0x0f, 0xa0, 0, byte([]int{80, 80, 81}[r.IntN(3)])}, rbytes(r, []int{0, 3, 20}[r.IntN(3)])...)
	if r.IntN(10) == 0 {
		b = b[:2]
	}
	return b
}

// ip6NDPPacket builds a well-formed NDP or MLD message for nic: router
// advertisements, duplicate address probes and replies, and MLD queries.
func ip6NDPPacket(r *rand.Rand, nic int, dad bool) []byte {
	own := []tcpip.Address{ip6Addrs[0], ip6Addrs[2], ip6Addrs[19], ip6Addrs[22], ip6Addrs[23]}
	if nic == 2 {
		own = []tcpip.Address{ip6Addrs[1], ip6Addrs[3], ip6Addrs[20], ip6A("fe80:0:0:0:0:ff:fe00:2"), ip6A("2001:db8:a:0:0:ff:fe00:2")}
	}
	target := own[r.IntN(len(own))]
	src, dst := ip6Addrs[13], ip6Addrs[8]
	hop := uint8(255)
	var exts []ip6Ext
	var b []byte
	switch r.IntN(10) {
	case 0, 1, 2, 3: // Router Advertisement.
		flags := byte([]int{0, 0x80, 0x40, 0x08, 0x18}[r.IntN(5)])
		b = []byte{134, 0, 0, 0, 64, flags, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
		binary.BigEndian.PutUint16(b[6:], []uint16{0, 1800, 60, 9000}[r.IntN(4)])
		if r.IntN(3) != 0 {
			b = append(b, ip6Opt(1, []byte(ip6Macs[3]))...)
		}
		b = append(b, ip6PrefixInfo(r)...)
		if !dad && r.IntN(3) == 0 {
			b = append(b, ip6PrefixInfo(r)...)
		}
	case 4, 5: // A DAD probe for one of our addresses.
		src = ip6Addrs[6]
		dst = header.SolicitedNodeAddr(target)
		b = append([]byte{135, 0, 0, 0, 0, 0, 0, 0}, target.AsSlice()...)
		if r.IntN(4) != 0 {
			b = append(b, ip6Opt(14, rbytes(r, 6))...)
		}
	case 6, 7: // A neighbor that holds one of our addresses.
		src = ip6Addrs[4]
		b = append([]byte{136, 0, 0, 0, byte([]int{0x20, 0x60, 0xa0}[r.IntN(3)]), 0, 0, 0}, target.AsSlice()...)
		b = append(b, ip6Opt(2, []byte(ip6Macs[2]))...)
		if r.IntN(2) == 0 {
			dst = target
		}
	default: // MLD query.
		hop = 1
		exts = []ip6Ext{ip6OptsHdr(0, []byte{5, 2, 0, 0, 1, 0})}
		groups := []tcpip.Address{ip6Addrs[6], ip6Addrs[9], ip6Addrs[18]}
		b = []byte{130, 0, 0, 0, 0, byte(r.IntN(100)), 0, 0}
		b = append(b, groups[r.IntN(len(groups))].AsSlice()...)
		if r.IntN(2) == 0 {
			b = append(b, byte(r.IntN(8)), byte(r.IntN(130)), 0, 0)
		}
	}
	h := header.ICMPv6(b)
	h.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{Header: h, Src: src, Dst: dst}))
	next, eb := ip6Chain(exts, uint8(header.ICMPv6ProtocolNumber))
	body := append(eb, b...)
	return append(ip6Header(src, dst, next, hop, 0, len(body)), body...)
}

// ip6InPacket builds a random received packet.
func ip6InPacket(r *rand.Rand, dad bool) []byte {
	srcs := []int{4, 4, 13, 13, 11, 6, 7, 8, 12, 2, 5, 17}
	dsts := []int{2, 2, 3, 0, 8, 8, 9, 10, 11, 7, 12, 14, 17, 15, 18, 22, 23, 5}
	src := ip6Addrs[srcs[r.IntN(len(srcs))]]
	dst := ip6Addrs[dsts[r.IntN(len(dsts))]]
	proto := []tcpip.TransportProtocolNumber{ip6Proto, ip6Proto, header.ICMPv6ProtocolNumber, header.ICMPv6ProtocolNumber, header.ICMPv6ProtocolNumber, 99}[r.IntN(6)]
	hop := uint8([]int{64, 64, 255, 1, 0}[r.IntN(5)])
	own := ip6Addrs[[]int{2, 3, 0}[r.IntN(3)]]
	var exts []ip6Ext
	if r.IntN(3) == 0 {
		exts = ip6Exts(r)
	}
	var payload []byte
	if proto == header.ICMPv6ProtocolNumber {
		payload = ip6ICMP(r, own, dad)
		if len(payload) > 0 {
			switch payload[0] {
			case 133, 134, 135, 136, 137:
				if r.IntN(5) != 0 {
					hop = 255
				}
				if payload[0] == 134 && r.IntN(3) != 0 {
					src = ip6Addrs[13]
				}
				if payload[0] == 135 && r.IntN(3) == 0 {
					src = ip6Addrs[6]
					dst = header.SolicitedNodeAddr(tcpip.AddrFromSlice(payload[8:24]))
				}
				if (payload[0] == 134 || payload[0] == 135) && r.IntN(3) == 0 {
					dst = ip6Addrs[8]
				}
			case 130, 131, 132, 143:
				if r.IntN(4) != 0 {
					hop = 1
					src = ip6Addrs[13]
					if r.IntN(4) != 0 {
						exts = []ip6Ext{ip6OptsHdr(0, []byte{5, 2, 0, 0, 1, 0})}
					}
				}
			case 1, 2:
				if r.IntN(4) != 0 {
					src = ip6Addrs[11]
					dst = own
				}
			}
		}
		ip6Finish(r, payload, src, dst)
	} else if proto == ip6Proto {
		payload = ip6TransportPayload(r)
	} else {
		payload = rbytes(r, 6)
	}
	next, eb := ip6Chain(exts, uint8(proto))
	body := append(eb, payload...)
	b := append(ip6Header(src, dst, next, hop, byte(r.IntN(2)*0x20), len(body)), body...)
	switch r.IntN(16) {
	case 0:
		b = b[:r.IntN(len(b))]
	case 1:
		b[0] = 0x45 // Bad version.
	case 2:
		binary.BigEndian.PutUint16(b[4:], uint16(len(body)+8)) // Long payload length.
	case 3:
		b = append(b, 0, 0, 0, 0) // Link padding.
	case 4:
		if next == 0 {
			binary.BigEndian.PutUint16(b[4:], 0) // Jumbogram.
		}
	}
	return b
}

// ip6Fragments splits a random datagram into fragments and picks some in a
// random order.
func ip6Fragments(r *rand.Rand) [][]byte {
	src := ip6Addrs[[]int{4, 13, 11}[r.IntN(3)]]
	dst := ip6Addrs[[]int{2, 2, 3, 0, 8, 11}[r.IntN(6)]]
	proto := []tcpip.TransportProtocolNumber{ip6Proto, header.ICMPv6ProtocolNumber}[r.IntN(2)]
	var payload []byte
	if proto == ip6Proto {
		payload = append([]byte{0x0f, 0xa0, 0, 80}, rbytes(r, 20+r.IntN(40))...)
	} else {
		payload = append([]byte{128, 0, 0, 0, 0, 9, 0, 1}, rbytes(r, 20+r.IntN(40))...)
		ip6Finish(r, payload, src, dst)
	}
	// Extension headers that follow the fragment header and travel in the
	// first fragment.
	var inner []ip6Ext
	switch r.IntN(6) {
	case 0:
		inner = []ip6Ext{ip6OptsHdr(60, []byte{1, 4, 0, 0, 0, 0})}
	case 1:
		inner = []ip6Ext{ip6OptsHdr(60, []byte{0x9e, 4, 0, 0, 0, 0})}
	}
	innerNext, innerBytes := ip6Chain(inner, uint8(proto))
	payload = append(innerBytes, payload...)
	var outer []ip6Ext
	if r.IntN(5) == 0 {
		outer = []ip6Ext{ip6OptsHdr(0, []byte{1, 4, 0, 0, 0, 0})}
	}
	id := uint32(100 + r.IntN(3))
	var frags [][]byte
	for off := 0; off < len(payload); {
		n := []int{8, 16, 24}[r.IntN(3)]
		if off+n >= len(payload) {
			n = len(payload) - off
		}
		more := off+n < len(payload)
		if r.IntN(15) == 0 {
			more = true
		}
		if r.IntN(20) == 0 && n > 3 {
			n -= 3 // Not a multiple of 8.
		}
		fh := []byte{innerNext, 0, 0, 0, 0, 0, 0, 0}
		binary.BigEndian.PutUint16(fh[2:], uint16(off/8)<<3)
		if more {
			fh[3] |= 1
		}
		binary.BigEndian.PutUint32(fh[4:], id)
		exts := append(append([]ip6Ext(nil), outer...), ip6Ext{44, fh})
		next, eb := ip6Chain(exts, innerNext)
		body := append(eb, payload[off:off+n]...)
		frags = append(frags, append(ip6Header(src, dst, next, 64, 0, len(body)), body...))
		off += n
		if r.IntN(12) == 0 && off >= 8 {
			off -= 8 // Overlap.
		}
	}
	if r.IntN(12) == 0 { // Past the largest payload.
		fh := []byte{innerNext, 0, 0xff, 0xf9, 0, 0, 0, byte(id)}
		frags = append(frags, append(ip6Header(src, dst, 44, 64, 0, 24), append(fh, rbytes(r, 16)...)...))
	}
	r.Shuffle(len(frags), func(i, j int) { frags[i], frags[j] = frags[j], frags[i] })
	if r.IntN(4) == 0 {
		frags = frags[:r.IntN(len(frags))]
	}
	return frags
}

// ip6StatValues lists every counter of a stats struct in field order,
// including counters behind pointers.
func ip6StatValues(v reflect.Value) string {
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

// ip6UnicastCount counts the unicast addresses of a NIC, assigned or not.
func ip6UnicastCount(s *stack.Stack, nic tcpip.NICID) int {
	e, err := s.GetNetworkEndpoint(nic, ipv6.ProtocolNumber)
	if err != nil {
		panic(err)
	}
	n := 0
	for _, a := range e.(stack.AddressableEndpoint).PermanentAddresses() {
		if header.IsV6UnicastAddress(a.Address) {
			n++
		}
	}
	return n
}

func ip6Addresses(s *stack.Stack, nic tcpip.NICID) string {
	e, err := s.GetNetworkEndpoint(nic, ipv6.ProtocolNumber)
	if err != nil {
		panic(err)
	}
	var out []string
	for _, a := range e.(stack.AddressableEndpoint).AddressInfos() {
		out = append(out, fmt.Sprintf("%s/%t", a.AddressWithPrefix, a.Permanent))
	}
	sort.Strings(out)
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, ",")
}

func goldenIpv6Scenarios(w *bufio.Writer, r *rand.Rand) {
	// Scenarios from 140 on install nftables rules.
	for sc := 0; sc < 180; sc++ {
		var log []string
		clock := faketime.NewManualClock()
		mldOn := r.IntN(2) == 0
		dadN := uint8([]int{0, 0, 1, 2}[r.IntN(4)])
		dadRetrans := []time.Duration{time.Second, 300 * time.Millisecond}[r.IntN(2)]
		autoLL := r.IntN(2) == 0
		handleLocal := r.IntN(2) == 0
		resolve := r.IntN(3) == 0
		raw := r.IntN(3) == 0
		addrDisp := r.IntN(2) == 0
		extLoop := r.IntN(4) == 0
		opaque := !mldOn && r.IntN(3) == 0
		seed := r.IntN(2) == 0
		cfg := ipv6.DefaultNDPConfigurations()
		cfg.MaxRtrSolicitations = uint8(r.IntN(4))
		cfg.RtrSolicitationInterval = []time.Duration{4 * time.Second, 700 * time.Millisecond, 100 * time.Millisecond}[r.IntN(3)]
		cfg.MaxRtrSolicitationDelay = []time.Duration{time.Second, 3 * time.Second}[r.IntN(2)]
		cfg.HandleRAs = ipv6.HandleRAsConfiguration([]int{1, 1, 0, 2}[r.IntN(4)])
		cfg.DiscoverDefaultRouters = r.IntN(4) != 0
		cfg.DiscoverMoreSpecificRoutes = r.IntN(4) != 0
		cfg.DiscoverOnLinkPrefixes = r.IntN(4) != 0
		cfg.AutoGenGlobalAddresses = r.IntN(4) != 0
		cfg.AutoGenAddressConflictRetries = uint8(r.IntN(3))
		cfg.AutoGenTempGlobalAddresses = !mldOn && r.IntN(2) == 0
		cfg.MaxTempAddrValidLifetime = []time.Duration{7 * 24 * time.Hour, 3 * time.Hour, time.Hour}[r.IntN(3)]
		cfg.MaxTempAddrPreferredLifetime = []time.Duration{24 * time.Hour, 2 * time.Hour, 30 * time.Minute}[r.IntN(3)]
		cfg.RegenAdvanceDuration = []time.Duration{5 * time.Second, 0, time.Hour}[r.IntN(3)]
		cfgS := fmt.Sprintf("%d,%d,%d,%d,%t,%t,%t,%t,%d,%t,%d,%d,%d", cfg.MaxRtrSolicitations, cfg.RtrSolicitationInterval, cfg.MaxRtrSolicitationDelay,
			cfg.HandleRAs, cfg.DiscoverDefaultRouters, cfg.DiscoverMoreSpecificRoutes, cfg.DiscoverOnLinkPrefixes, cfg.AutoGenGlobalAddresses,
			cfg.AutoGenAddressConflictRetries, cfg.AutoGenTempGlobalAddresses, cfg.MaxTempAddrValidLifetime, cfg.MaxTempAddrPreferredLifetime, cfg.RegenAdvanceDuration)
		ndpDisp := &ip6NDPDisp{log: &log, addrDisp: addrDisp}
		opts := ipv6.Options{
			NDPConfigs:                   cfg,
			AutoGenLinkLocal:             autoLL,
			NDPDisp:                      ndpDisp,
			MLD:                          ipv6.MLDOptions{Enabled: mldOn},
			DADConfigs:                   stack.DADConfigurations{DupAddrDetectTransmits: dadN, RetransmitTimer: dadRetrans},
			AllowExternalLoopbackTraffic: extLoop,
		}
		if opaque {
			opts.OpaqueIIDOpts = ipv6.OpaqueInterfaceIdentifierOptions{
				NICNameFromID: func(id tcpip.NICID, _ string) string { return fmt.Sprintf("nic%d", id) },
				SecretKey:     []byte("0123456789abcdef"),
			}
		}
		if seed {
			opts.TempIIDSeed = []byte{1, 2, 3, 4, 5, 6, 7, 8, 9}
		}
		s := stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv6.NewProtocolWithOptions(opts)},
			TransportProtocols: []stack.TransportProtocolFactory{func(*stack.Stack) stack.TransportProtocol { return &ip6Transport{ip4Transport{log: &log}} }},
			Clock:              clock,
			HandleLocal:        handleLocal,
			RandSource:         &splitMixSource{s: uint64(sc)},
			SecureRNG:          &ip4Reader{s: splitMixSource{s: uint64(sc) + 1000}},
		})
		var caps stack.LinkEndpointCapabilities
		if resolve {
			caps = stack.CapabilityResolutionRequired
		}
		links := []*chanLink{
			{addr: ip6Macs[0], mtu: 1500, caps: caps},
			{addr: ip6Macs[1], mtu: 1500, caps: caps},
		}
		// Setup steps are a microsecond apart, so their timers never
		// come due together.
		step := func() {
			clock.RunImmediatelyScheduledJobs()
			clock.Advance(time.Microsecond)
		}
		for i, l := range links {
			if err := s.CreateNIC(tcpip.NICID(i+1), l); err != nil {
				panic(err)
			}
			step()
		}
		a1 := r.IntN(5) != 0
		a2 := r.IntN(2) == 0
		ll1 := !autoLL && r.IntN(2) == 0
		add := func(nic tcpip.NICID, a tcpip.Address) {
			if err := s.AddProtocolAddress(nic, tcpip.ProtocolAddress{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: a, PrefixLen: 64}}, stack.AddressProperties{}); err != nil {
				panic(err)
			}
			step()
		}
		if a1 {
			add(1, ip6Addrs[2])
		}
		if a2 {
			add(2, ip6Addrs[3])
		}
		if ll1 {
			add(1, ip6Addrs[0])
		}
		s.SetRouteTable([]tcpip.Route{
			{Destination: tcpip.AddressWithPrefix{Address: ip6Addrs[2], PrefixLen: 64}.Subnet(), NIC: 1},
			{Destination: tcpip.AddressWithPrefix{Address: ip6Addrs[3], PrefixLen: 64}.Subnet(), NIC: 2},
			{Destination: header.IPv6LinkLocalPrefix.Subnet(), NIC: 1},
			{Destination: header.IPv6EmptySubnet, Gateway: ip6Addrs[21], NIC: 1},
		})
		ep := &ip4Endpoint{name: "e80", log: &log}
		if err := s.RegisterTransportEndpoint([]tcpip.NetworkProtocolNumber{ipv6.ProtocolNumber}, ip6Proto, stack.TransportEndpointID{LocalPort: 80}, ep, ports.Flags{}, 0); err != nil {
			panic(err)
		}
		if raw {
			if err := s.RegisterRawTransportEndpoint(ipv6.ProtocolNumber, ip6Proto, &ip4Raw{name: "r250", log: &log}); err != nil {
				panic(err)
			}
		}
		flush := func() {
			for i, l := range links {
				for _, o := range l.written {
					log = append(log, fmt.Sprintf("out%d:%s", i+1, o))
				}
				l.written = nil
			}
			sort.Strings(log)
		}
		flush()
		fmt.Fprintf(w, "6stack %d %t %d %d %t %t %t %t %t %t %t %t %t %t %t %s => ok\n", sc, mldOn, dadN, dadRetrans, autoLL, handleLocal, resolve, raw, addrDisp,
			extLoop, opaque, seed, a1, a2, ll1, cfgS)
		if len(log) > 0 {
			fmt.Fprintf(w, "6log => %s\n", strings.Join(log, ","))
		}
		log = log[:0]
		if sc >= 140 {
			ipNftSetup(w, r, s, clock, "6", true, ip6Addrs)
		}
		mdisp := &ip4McastDisp{log: &log}
		// nicAddrs are the addresses an operation may add to a NIC. With MLD,
		// they share the NIC's solicited-node group.
		nicAddrs := func(nic tcpip.NICID) []tcpip.Address {
			if mldOn {
				if nic == 1 {
					return []tcpip.Address{ip6Addrs[0], ip6Addrs[2], ip6Addrs[19]}
				}
				return []tcpip.Address{ip6Addrs[1], ip6Addrs[3], ip6Addrs[20]}
			}
			return []tcpip.Address{ip6Addrs[0], ip6Addrs[2], ip6Addrs[3], ip6Addrs[19], ip6Addrs[4], ip6Addrs[1]}
		}
		for k := 0; k < 45; k++ {
			tick := time.Duration(1 + r.IntN(999999))
			clock.Advance(tick)
			var line string
			switch op := r.IntN(44); {
			case op < 14:
				nic := 1 + r.IntN(2)
				var b []byte
				pt := tcpip.PacketType(0)
				if r.IntN(3) == 0 {
					b = ip6NDPPacket(r, nic, dadN > 0)
				} else {
					b = ip6InPacket(r, dadN > 0)
					pt = tcpip.PacketType([]int{0, 0, 0, 0, 0, 1, 2, 3}[r.IntN(8)])
				}
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
				pkt.PktType = pt
				links[nic-1].disp.DeliverNetworkPacket(ipv6.ProtocolNumber, pkt)
				pkt.DecRef()
				line = fmt.Sprintf("6in %d %d %d %s => ok", tick, nic, pt, tcpHex(b))
			case op < 17:
				nic := 1 + r.IntN(2)
				var hs []string
				for _, b := range ip6Fragments(r) {
					pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
					links[nic-1].disp.DeliverNetworkPacket(ipv6.ProtocolNumber, pkt)
					pkt.DecRef()
					hs = append(hs, tcpHex(b))
				}
				if len(hs) == 0 {
					hs = []string{"-"}
				}
				line = fmt.Sprintf("6frag %d %d %s => ok", tick, nic, strings.Join(hs, ","))
			case op < 22:
				ai := []int{4, 5, 11, 8, 10, 13, 17, 2, 7, 0, 14}[r.IntN(11)]
				li := []int{6, 6, 6, 2, 0, 3}[r.IntN(6)]
				size := []int{0, 10, 100, 1400, 3000}[r.IntN(5)]
				ttl := uint8([]int{64, 1, 0}[r.IntN(3)])
				tos := uint8(r.IntN(2) * 0x10)
				exp := uint16(r.IntN(6) / 5 * 7)
				var local tcpip.Address
				if li != 6 {
					local = ip6Addrs[li]
				}
				mloop := r.IntN(2) == 0
				rt, err := s.FindRoute(0, local, ip6Addrs[ai], ipv6.ProtocolNumber, mloop)
				out := coreErr(err)
				if err == nil {
					data := make([]byte, size)
					for i := range data {
						data[i] = byte(i)
					}
					// MaxHeaderLength leaves out extension headers, such as the experiment header.
					pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: int(rt.MaxHeaderLength()) + 4 + header.IPv6ExperimentHdrLength, Payload: buffer.MakeWithData(data)})
					th := pkt.TransportHeader().Push(4)
					binary.BigEndian.PutUint16(th, 4000)
					binary.BigEndian.PutUint16(th[2:], 80)
					pkt.TransportProtocolNumber = ip6Proto
					werr := rt.WritePacket(stack.NetworkHeaderParams{Protocol: ip6Proto, TTL: ttl, TOS: tos, ExperimentOptionValue: exp}, pkt)
					pkt.DecRef()
					out = fmt.Sprintf("%s %s>%s", coreErr(werr), rt.LocalAddress(), rt.RemoteAddress())
					rt.Release()
				}
				line = fmt.Sprintf("6write %d %d %d %d %d %d %d %t => %s", tick, ai, li, size, ttl, tos, exp, mloop, out)
			case op < 24:
				ai := []int{4, 5, 11, 8}[r.IntN(4)]
				src := ip6Addrs[[]int{6, 2, 4}[r.IntN(3)]]
				size := []int{4, 50, 2000}[r.IntN(3)]
				var exts []ip6Ext
				if r.IntN(3) == 0 {
					exts = ip6Exts(r)
				}
				data := make([]byte, size)
				for i := range data {
					data[i] = byte(i * 3)
				}
				next, eb := ip6Chain(exts, uint8(ip6Proto))
				body := append(eb, data...)
				b := append(ip6Header(src, ip6Addrs[ai], next, 9, 0, len(body)), body...)
				if r.IntN(6) == 0 {
					b = b[:10]
				}
				rt, err := s.FindRoute(0, tcpip.Address{}, ip6Addrs[ai], ipv6.ProtocolNumber, false)
				out := coreErr(err)
				if err == nil {
					pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: int(rt.MaxHeaderLength()), Payload: buffer.MakeWithData(b)})
					werr := rt.WriteHeaderIncludedPacket(pkt)
					pkt.DecRef()
					out = coreErr(werr)
					rt.Release()
				}
				line = fmt.Sprintf("6hdr %d %d %s => %s", tick, ai, tcpHex(b), out)
			case op < 28:
				d := []time.Duration{0, 500 * time.Millisecond, time.Second, 3 * time.Second, 15 * time.Second, 61 * time.Second, 10 * time.Minute, 2*time.Hour + time.Minute}[r.IntN(8)]
				clock.Advance(d)
				line = fmt.Sprintf("6advance %d %d => ok", tick, d)
			case op < 30:
				nic := tcpip.NICID(1 + r.IntN(2))
				var groups []int
				if mldOn {
					groups = []int{16, 8, 9}
					if nic == 2 {
						groups = []int{16, 8, 18}
					}
				} else {
					groups = []int{10, 15, 16, 9, 8, 4}
				}
				ga := ip6Addrs[groups[r.IntN(len(groups))]]
				join := r.IntN(2) == 0
				var err tcpip.Error
				if join {
					err = s.JoinGroup(ipv6.ProtocolNumber, nic, ga)
				} else {
					err = s.LeaveGroup(ipv6.ProtocolNumber, nic, ga)
				}
				line = fmt.Sprintf("6group %d %d %s %t => %s", tick, nic, ga, join, coreErr(err))
			case op < 31:
				nic := tcpip.NICID(1 + r.IntN(2))
				v := ipv6.MLDVersion(1 + r.IntN(2))
				e, err := s.GetNetworkEndpoint(nic, ipv6.ProtocolNumber)
				if err != nil {
					panic(err)
				}
				prev := e.(ipv6.MLDEndpoint).SetMLDVersion(v)
				line = fmt.Sprintf("6mldver %d %d %d => %d", tick, nic, v, prev)
			case op < 33:
				nic := tcpip.NICID(1 + r.IntN(2))
				if mldOn {
					line = fmt.Sprintf("6noop %d %d => ok", tick, nic)
					break
				}
				en := r.IntN(2) == 0
				prev, err := s.SetNICForwarding(nic, ipv6.ProtocolNumber, en)
				line = fmt.Sprintf("6fwd %d %d %t => %t %s", tick, nic, en, prev, coreErr(err))
			case op < 34:
				nic := tcpip.NICID(1 + r.IntN(2))
				en := r.IntN(3) != 0
				prev, err := s.SetNICMulticastForwarding(nic, ipv6.ProtocolNumber, en)
				line = fmt.Sprintf("6mfwd %d %d %t => %t %s", tick, nic, en, prev, coreErr(err))
			case op < 35:
				var disp stack.MulticastForwardingEventDispatcher
				on := r.IntN(4) != 0
				if on {
					disp = mdisp
				}
				var res string
				enable := on || r.IntN(2) == 0
				if enable {
					was, err := s.EnableMulticastForwardingForProtocol(ipv6.ProtocolNumber, disp)
					res = fmt.Sprintf("%t %s", was, coreErr(err))
				} else {
					res = coreErr(s.DisableMulticastForwardingForProtocol(ipv6.ProtocolNumber))
				}
				line = fmt.Sprintf("6mcast %d %t %t => %s", tick, on, enable, res)
			case op < 36:
				src := ip6Addrs[[]int{4, 5, 11, 13}[r.IntN(4)]]
				dst := ip6Addrs[[]int{10, 15, 8, 4}[r.IntN(4)]]
				in := tcpip.NICID(1 + r.IntN(3))
				out := tcpip.NICID([]int{1, 2, 3}[r.IntN(3)])
				minTTL := uint8(r.IntN(3))
				key := stack.UnicastSourceAndMulticastDestination{Source: src, Destination: dst}
				var res string
				kind := r.IntN(3)
				rm := r.IntN(2) == 0
				switch kind {
				case 0, 1:
					res = coreErr(s.AddMulticastRoute(ipv6.ProtocolNumber, key, stack.MulticastRoute{ExpectedInputInterface: in, OutgoingInterfaces: []stack.MulticastRouteOutgoingInterface{{ID: out, MinTTL: minTTL}}}))
				default:
					t, err := s.MulticastRouteLastUsedTime(ipv6.ProtocolNumber, key)
					res = fmt.Sprintf("%d %s", t.Sub(tcpip.MonotonicTime{}), coreErr(err))
					if rm {
						res += " " + coreErr(s.RemoveMulticastRoute(ipv6.ProtocolNumber, key))
					}
				}
				line = fmt.Sprintf("6mroute %d %s %s %d %d %d %d %t => %s", tick, src, dst, in, out, minTTL, kind, rm, res)
			case op < 38:
				nic := tcpip.NICID(1 + r.IntN(2))
				choices := nicAddrs(nic)
				a := choices[r.IntN(len(choices))]
				add := r.IntN(2) == 0
				peb := stack.PrimaryEndpointBehavior(r.IntN(3))
				var err tcpip.Error
				if add {
					err = s.AddProtocolAddress(nic, tcpip.ProtocolAddress{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: a, PrefixLen: 64}}, stack.AddressProperties{PEB: peb})
				} else {
					err = s.RemoveAddress(nic, a)
				}
				line = fmt.Sprintf("6addr %d %d %s %t %d => %s", tick, nic, a, add, peb, coreErr(err))
			case op < 39:
				nic := tcpip.NICID(1 + r.IntN(2))
				up := r.IntN(3) != 0
				if up && dadN > 0 {
					n := ip6UnicastCount(s, nic)
					if autoLL {
						n++
					}
					if n > 1 {
						line = fmt.Sprintf("6noop %d %d => ok", tick, nic)
						break
					}
				}
				var err tcpip.Error
				if up {
					err = s.EnableNIC(nic)
				} else {
					err = s.DisableNIC(nic)
				}
				line = fmt.Sprintf("6up %d %d %t => %s", tick, nic, up, coreErr(err))
			case op < 40:
				nic := 1 + r.IntN(2)
				mtu := uint32([]int{1500, 1280, 1300, 2000}[r.IntN(4)])
				links[nic-1].mtu = mtu
				line = fmt.Sprintf("6mtu %d %d %d => ok", tick, nic, mtu)
			case op < 41:
				limit := []float64{1000, 1, 0}[r.IntN(3)]
				burst := []int{50, 1, 0}[r.IntN(3)]
				s.SetICMPLimit(rate.Limit(limit))
				s.SetICMPBurst(burst)
				line = fmt.Sprintf("6icmplimit %d %g %d => ok", tick, limit, burst)
			case op < 42:
				nic := tcpip.NICID(1 + r.IntN(2))
				e, _ := s.GetNetworkEndpoint(nic, ipv6.ProtocolNumber)
				var res string
				switch r.IntN(4) {
				case 0:
					v := tcpip.DefaultTTLOption(uint8([]int{64, 3}[r.IntN(2)]))
					res = fmt.Sprintf("ttl %d %s", uint8(v), coreErr(s.SetNetworkProtocolOption(ipv6.ProtocolNumber, &v)))
				case 1:
					c := e.(ipv6.NDPEndpoint).NDPConfigurations()
					c.HandleRAs = ipv6.HandleRAsConfiguration(r.IntN(3))
					c.AutoGenGlobalAddresses = r.IntN(2) == 0
					c.DiscoverOnLinkPrefixes = r.IntN(2) == 0
					e.(ipv6.NDPEndpoint).SetNDPConfigurations(c)
					res = fmt.Sprintf("ndp %d %t %t", c.HandleRAs, c.AutoGenGlobalAddresses, c.DiscoverOnLinkPrefixes)
				case 2:
					// Changing the probe count would break the rules above.
					rt := []time.Duration{time.Second, 300 * time.Millisecond}[r.IntN(2)]
					e.(stack.DuplicateAddressDetector).SetDADConfigurations(stack.DADConfigurations{DupAddrDetectTransmits: dadN, RetransmitTimer: rt})
					res = fmt.Sprintf("dad %d %d", dadN, rt)
				default:
					rtr := ip6Addrs[[]int{13, 21}[r.IntN(2)]]
					e.(stack.NDPEndpoint).InvalidateDefaultRouter(rtr)
					res = fmt.Sprintf("invrtr %s", rtr)
				}
				line = fmt.Sprintf("6opt %d %d %s => ok", tick, nic, res)
			case op < 43:
				nic := tcpip.NICID(1 + r.IntN(3))
				a := ip6Addrs[[]int{4, 17, 2, 8}[r.IntN(4)]]
				disp, err := s.CheckDuplicateAddress(nic, ipv6.ProtocolNumber, a, func(res stack.DADResult) {
					log = append(log, fmt.Sprintf("check:%d:%s:%s", nic, a, ip6DADResult(res)))
				})
				line = fmt.Sprintf("6dad %d %d %s => %d %s", tick, nic, a, disp, coreErr(err))
			default:
				ai := []int{4, 5, 11, 13, 8, 10, 2, 9, 23, 14}[r.IntN(10)]
				nic := tcpip.NICID(r.IntN(3))
				rt, err := s.FindRoute(nic, tcpip.Address{}, ip6Addrs[ai], ipv6.ProtocolNumber, false)
				out := coreErr(err)
				if err == nil {
					out = coreRoute(rt)
					rt.Release()
				}
				line = fmt.Sprintf("6route %d %d %d => %s", tick, nic, ai, out)
			}
			clock.RunImmediatelyScheduledJobs()
			fmt.Fprintln(w, line)
			flush()
			if len(log) > 0 {
				fmt.Fprintf(w, "6log => %s\n", strings.Join(log, ","))
			}
			log = log[:0]
		}
		var st []string
		for nic := tcpip.NICID(1); nic <= 2; nic++ {
			e, err := s.GetNetworkEndpoint(nic, ipv6.ProtocolNumber)
			if err != nil {
				panic(err)
			}
			st = append(st, ip6Addresses(s, nic), ip6StatValues(reflect.ValueOf(e.Stats().(*ipv6.Stats)).Elem()))
		}
		gs := s.Stats()
		st = append(st, ip6StatValues(reflect.ValueOf(gs.IP)), ip6StatValues(reflect.ValueOf(gs.ICMP.V6)))
		fmt.Fprintf(w, "6stats => %s\n", strings.Join(st, " "))
		s.Destroy()
	}
}
