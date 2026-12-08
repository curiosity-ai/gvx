package main

// Golden data for the pkg/tcpip/stack core (stages b and c): the real Go
// Stack with NICs, addresses, the route table, FindRoute, the transport
// demuxer, and packet delivery. It uses a test network protocol, a test
// transport protocol, and a channel-style link endpoint, mirrored by the C#
// tests (tests/Gvx.Tests/StackCoreTests.cs).
//
// Test network header (10 bytes): dst[4] src[4] transport[1] ttl[1].
// Test transport header (4 bytes): srcPort[2] dstPort[2], big endian.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"sort"
	"strings"
	"sync"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/ports"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/waiter"
)

const (
	tnProto  tcpip.NetworkProtocolNumber   = 0x88b5
	ttProto  tcpip.TransportProtocolNumber = 253
	tnHdrLen                               = 10
	ttHdrLen                               = 4
)

// ---- test network protocol ----

// tnProtocol numbers itself tnProto unless num is set; the neighbor scenarios
// use 0x0800 so the stack keeps an IPv4 neighbor table for GC.
type tnProtocol struct {
	num   tcpip.NetworkProtocolNumber
	eps   []*tnEndpoint
	lg    *nudLog
	noRes bool
}

// tnPlainEndpoint hides the link address resolver of tnEndpoint: the method
// with another signature takes LinkAddressRequest out of its method set, so a
// real resolver such as ARP serves the protocol.
type tnPlainEndpoint struct{ *tnEndpoint }

func (*tnPlainEndpoint) LinkAddressRequest() {}

func (p *tnProtocol) Number() tcpip.NetworkProtocolNumber {
	if p.num != 0 {
		return p.num
	}
	return tnProto
}
func (*tnProtocol) ParseAddresses(b []byte) (src, dst tcpip.Address) {
	return tcpip.AddrFrom4Slice(b[4:8]), tcpip.AddrFrom4Slice(b[0:4])
}
func (p *tnProtocol) NewEndpoint(nic stack.NetworkInterface, d stack.TransportDispatcher) stack.NetworkEndpoint {
	e := &tnEndpoint{nic: nic, disp: d, num: p.Number(), lg: p.lg}
	e.AddressableEndpointState.Init(e, stack.AddressableEndpointStateOptions{HiddenWhileDisabled: false})
	if p.noRes {
		return &tnPlainEndpoint{e}
	}
	p.eps = append(p.eps, e)
	return e
}
func (*tnProtocol) SetOption(tcpip.SettableNetworkProtocolOption) tcpip.Error {
	return &tcpip.ErrUnknownProtocolOption{}
}
func (*tnProtocol) Option(tcpip.GettableNetworkProtocolOption) tcpip.Error {
	return &tcpip.ErrUnknownProtocolOption{}
}
func (*tnProtocol) Close() {}
func (*tnProtocol) Wait()  {}
func (*tnProtocol) Parse(pkt *stack.PacketBuffer) (tcpip.TransportProtocolNumber, bool, bool) {
	h, ok := pkt.NetworkHeader().Consume(tnHdrLen)
	if !ok {
		return 0, false, false
	}
	return tcpip.TransportProtocolNumber(h[8]), true, true
}

type tnEndpoint struct {
	stack.AddressableEndpointState
	nic     stack.NetworkInterface
	disp    stack.TransportDispatcher
	enabled bool
	num     tcpip.NetworkProtocolNumber
	lg      *nudLog
}

// LinkAddressRequest logs the request; the oracle answers with probes and
// confirmations.
func (e *tnEndpoint) LinkAddressRequest(target, local tcpip.Address, remoteLink tcpip.LinkAddress) tcpip.Error {
	if e.lg != nil {
		e.lg.line(fmt.Sprintf("req:%s:%s:%s", target, local, remoteLink))
	}
	return nil
}

func (e *tnEndpoint) ResolveStaticAddress(addr tcpip.Address) (tcpip.LinkAddress, bool) {
	if addr == tcpip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return tcpip.LinkAddress([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}), true
	}
	return "", false
}

func (e *tnEndpoint) LinkAddressProtocol() tcpip.NetworkProtocolNumber { return e.num }

func (e *tnEndpoint) Enable() tcpip.Error { e.enabled = true; return nil }
func (e *tnEndpoint) Enabled() bool       { return e.enabled }
func (e *tnEndpoint) Disable()            { e.enabled = false }
func (*tnEndpoint) DefaultTTL() uint8     { return 64 }
func (*tnEndpoint) MTU() uint32           { return 1500 - tnHdrLen }
func (*tnEndpoint) EndpointHeaderSize() uint32 {
	return tnHdrLen
}
func (*tnEndpoint) MaxHeaderLength() uint16 { return tnHdrLen }
func (e *tnEndpoint) WritePacket(r *stack.Route, params stack.NetworkHeaderParams, pkt *stack.PacketBuffer) tcpip.Error {
	h := pkt.NetworkHeader().Push(tnHdrLen)
	dst, src := r.RemoteAddress(), r.LocalAddress()
	copy(h[0:4], dst.AsSlice())
	copy(h[4:8], src.AsSlice())
	h[8] = byte(params.Protocol)
	h[9] = params.TTL
	pkt.NetworkProtocolNumber = e.num
	if r.Loop()&stack.PacketLoop != 0 {
		in := pkt.CloneToInbound()
		e.HandlePacket(in)
		in.DecRef()
	}
	if r.Loop()&stack.PacketOut == 0 {
		return nil
	}
	return e.nic.WritePacket(r, pkt)
}
func (*tnEndpoint) WriteHeaderIncludedPacket(*stack.Route, *stack.PacketBuffer) tcpip.Error {
	return &tcpip.ErrNotSupported{}
}
func (e *tnEndpoint) HandlePacket(pkt *stack.PacketBuffer) {
	h, ok := pkt.NetworkHeader().Consume(tnHdrLen)
	if !ok {
		return
	}
	dst := tcpip.AddrFrom4Slice(h[0:4])
	if ep := e.AcquireAssignedAddress(dst, e.nic.Promiscuous(), stack.CanBePrimaryEndpoint, false); ep != nil {
		ep.DecRef()
	} else {
		return
	}
	pkt.NetworkProtocolNumber = e.num
	if _, ok := pkt.TransportHeader().Consume(ttHdrLen); !ok {
		return
	}
	e.disp.DeliverTransportPacket(tcpip.TransportProtocolNumber(h[8]), pkt)
}
func (e *tnEndpoint) Close()                                             { e.AddressableEndpointState.Cleanup() }
func (e *tnEndpoint) NetworkProtocolNumber() tcpip.NetworkProtocolNumber { return e.num }
func (*tnEndpoint) Stats() stack.NetworkEndpointStats                    { return nil }

// ---- test transport protocol ----

type ttProtocol struct{ unknown int }

func (*ttProtocol) Number() tcpip.TransportProtocolNumber { return ttProto }
func (*ttProtocol) NewEndpoint(tcpip.NetworkProtocolNumber, *waiter.Queue) (tcpip.Endpoint, tcpip.Error) {
	return nil, &tcpip.ErrNotSupported{}
}
func (*ttProtocol) NewRawEndpoint(tcpip.NetworkProtocolNumber, *waiter.Queue) (tcpip.Endpoint, tcpip.Error) {
	return nil, &tcpip.ErrNotSupported{}
}
func (*ttProtocol) ParsePorts(b []byte) (uint16, uint16, tcpip.Error) {
	if len(b) < ttHdrLen {
		return 0, 0, &tcpip.ErrMalformedHeader{}
	}
	return binary.BigEndian.Uint16(b), binary.BigEndian.Uint16(b[2:]), nil
}
func (p *ttProtocol) HandleUnknownDestinationPacket(stack.TransportEndpointID, *stack.PacketBuffer) stack.UnknownDestinationPacketDisposition {
	p.unknown++
	return stack.UnknownDestinationPacketUnhandled
}
func (*ttProtocol) SetOption(tcpip.SettableTransportProtocolOption) tcpip.Error {
	return &tcpip.ErrUnknownProtocolOption{}
}
func (*ttProtocol) Option(tcpip.GettableTransportProtocolOption) tcpip.Error {
	return &tcpip.ErrUnknownProtocolOption{}
}
func (*ttProtocol) Close()                         {}
func (*ttProtocol) Wait()                          {}
func (*ttProtocol) Pause()                         {}
func (*ttProtocol) Resume()                        {}
func (*ttProtocol) Restore()                       {}
func (*ttProtocol) Parse(*stack.PacketBuffer) bool { return true }

type ttEndpoint struct {
	name string
	log  *[]string
}

func (e *ttEndpoint) HandlePacket(id stack.TransportEndpointID, pkt *stack.PacketBuffer) {
	v := pkt.Data().AsRange().ToSlice()
	*e.log = append(*e.log, fmt.Sprintf("%s:%d:%s:%d:%s:%d:%s", e.name, id.LocalPort, id.LocalAddress, id.RemotePort, id.RemoteAddress, pkt.NICID, tcpHex(v)))
}
func (*ttEndpoint) HandleError(stack.TransportError, *stack.PacketBuffer) {}
func (*ttEndpoint) Abort()                                                {}
func (*ttEndpoint) Wait()                                                 {}

// ---- channel-style link endpoint ----

type chanLink struct {
	disp    stack.NetworkDispatcher
	addr    tcpip.LinkAddress
	caps    stack.LinkEndpointCapabilities
	written []string
	onClose func()
	mtu     uint32
	// wmu serializes writes from timers that run on their own goroutines.
	wmu sync.Mutex
}

func (l *chanLink) MTU() uint32                        { return l.mtu }
func (l *chanLink) SetMTU(m uint32)                    { l.mtu = m }
func (*chanLink) MaxHeaderLength() uint16              { return 0 }
func (l *chanLink) LinkAddress() tcpip.LinkAddress     { return l.addr }
func (l *chanLink) SetLinkAddress(a tcpip.LinkAddress) { l.addr = a }
func (l *chanLink) Capabilities() stack.LinkEndpointCapabilities {
	return l.caps
}
func (l *chanLink) Attach(d stack.NetworkDispatcher) { l.disp = d }
func (l *chanLink) IsAttached() bool                 { return l.disp != nil }
func (*chanLink) Wait()                              {}
func (*chanLink) ARPHardwareType() header.ARPHardwareType {
	return header.ARPHardwareNone
}
func (*chanLink) AddHeader(*stack.PacketBuffer)        {}
func (*chanLink) ParseHeader(*stack.PacketBuffer) bool { return true }
func (*chanLink) Close()                               {}
func (l *chanLink) SetOnCloseAction(f func())          { l.onClose = f }
func (l *chanLink) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	l.wmu.Lock()
	defer l.wmu.Unlock()
	for _, p := range pkts.AsSlice() {
		v := p.ToView()
		l.written = append(l.written, fmt.Sprintf("%d:%s:%s", p.NetworkProtocolNumber, p.EgressRoute.RemoteLinkAddress, tcpHex(v.AsSlice())))
		v.Release()
	}
	return pkts.Len(), nil
}

// ---- scenario driver ----

var coreAddrs = []tcpip.Address{
	tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), tcpip.AddrFrom4([4]byte{10, 0, 1, 1}),
	tcpip.AddrFrom4([4]byte{192, 168, 1, 5}), tcpip.AddrFrom4([4]byte{127, 0, 0, 1}), tcpip.AddrFrom4([4]byte{10, 0, 0, 255}),
	{}, tcpip.AddrFrom4([4]byte{224, 0, 0, 1}), tcpip.AddrFrom4([4]byte{255, 255, 255, 255}), tcpip.AddrFrom4([4]byte{8, 8, 8, 8}),
}

func coreErr(e tcpip.Error) string {
	if e == nil {
		return "nil"
	}
	return errTypeName(e)
}

func coreRoute(r *stack.Route) string {
	f := r.Fields()
	return fmt.Sprintf("%s>%s/%s/%d/%d/%d/%t", r.LocalAddress(), r.RemoteAddress(), r.NextHop(), r.OutgoingNIC(), r.NICID(), f.Loop, r.IsOutboundBroadcast())
}

func goldenStackCore(w *bufio.Writer, r *rand.Rand) {
	for sc := 0; sc < 120; sc++ {
		handleLocal := r.IntN(2) == 0
		seedBytes := rbytes(r, 64)
		var log []string
		tp := &ttProtocol{}
		s := stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{func(*stack.Stack) stack.NetworkProtocol { return &tnProtocol{} }},
			TransportProtocols: []stack.TransportProtocolFactory{func(*stack.Stack) stack.TransportProtocol { return tp }},
			HandleLocal:        handleLocal,
			Clock:              faketime.NewManualClock(),
			RandSource:         &splitMixSource{s: 7},
			SecureRNG:          bytes.NewReader(seedBytes),
		})
		fmt.Fprintf(w, "stack %t %s => %d\n", handleLocal, tcpHex(seedBytes), s.Seed())
		links := map[tcpip.NICID]*chanLink{}
		eps := map[int]*ttEndpoint{}
		type reg struct {
			id    stack.TransportEndpointID
			flags ports.Flags
			dev   tcpip.NICID
		}
		regs := map[int]reg{}
		nextEP := 0
		for k := 0; k < 60; k++ {
			switch op := r.IntN(20); {
			case op < 2:
				id := tcpip.NICID(1 + r.IntN(3))
				loop := r.IntN(6) == 0
				disabled := r.IntN(6) == 0
				l := &chanLink{addr: tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, byte(id)}), mtu: 1500}
				if loop {
					l.caps = stack.CapabilityLoopback
				}
				err := s.CreateNICWithOptions(id, l, stack.NICOptions{Name: fmt.Sprintf("n%d", id), Disabled: disabled})
				if err == nil {
					links[id] = l
				}
				fmt.Fprintf(w, "nic %d %t %t => %s\n", id, loop, disabled, coreErr(err))
			case op < 5:
				// Each NIC draws from its own addresses: Go iterates NICs in map
				// order, so shared addresses would make lookups random.
				id := tcpip.NICID(1 + r.IntN(3))
				ai := [][]int{{0, 3}, {1, 5}, {2, 4}}[id-1][r.IntN(2)]
				prefix := []int{8, 16, 24, 32}[r.IntN(4)]
				peb := stack.PrimaryEndpointBehavior(r.IntN(3))
				err := s.AddProtocolAddress(id, tcpip.ProtocolAddress{Protocol: tnProto, AddressWithPrefix: tcpip.AddressWithPrefix{Address: coreAddrs[ai], PrefixLen: prefix}}, stack.AddressProperties{PEB: peb})
				fmt.Fprintf(w, "addaddr %d %d %d %d => %s\n", id, ai, prefix, peb, coreErr(err))
			case op < 6:
				id := tcpip.NICID(1 + r.IntN(3))
				ai := r.IntN(6)
				fmt.Fprintf(w, "rmaddr %d %d => %s\n", id, ai, coreErr(s.RemoveAddress(id, coreAddrs[ai])))
			case op < 8:
				var specs []string
				var table []tcpip.Route
				for n := r.IntN(4); n > 0; n-- {
					di := r.IntN(10)
					prefix := []int{0, 8, 16, 24, 32}[r.IntN(5)]
					dst := tcpip.AddressWithPrefix{Address: coreAddrs[di], PrefixLen: prefix}.Subnet()
					gi := 6
					if r.IntN(2) == 0 {
						gi = r.IntN(4)
					}
					nic := tcpip.NICID(1 + r.IntN(3))
					metric := uint32(r.IntN(3))
					typ := tcpip.RouteType(0)
					if r.IntN(8) == 0 {
						typ = []tcpip.RouteType{tcpip.RouteTypeBlackhole, tcpip.RouteTypeUnreachable, tcpip.RouteTypeThrow}[r.IntN(3)]
					}
					rt := tcpip.Route{Destination: dst, Gateway: coreAddrs[gi], NIC: nic}
					rt.Metric = metric
					rt.Type = typ
					table = append(table, rt)
					specs = append(specs, fmt.Sprintf("%d.%d.%d.%d.%d.%d", di, prefix, gi, nic, metric, typ))
				}
				s.SetRouteTable(table)
				var got []string
				for _, rt := range s.GetRouteTable() {
					got = append(got, rt.String())
				}
				if len(specs) == 0 {
					specs = []string{"-"}
				}
				fmt.Fprintf(w, "routes %s => %s\n", strings.Join(specs, ","), strings.Join(got, ";"))
			case op < 11:
				id := tcpip.NICID(r.IntN(4))
				li := 6
				if r.IntN(3) == 0 {
					li = r.IntN(6)
				}
				ri := r.IntN(10)
				ml := r.IntN(2) == 0
				payload := rbytes(r, r.IntN(5))
				dport := uint16(80 + r.IntN(2))
				rt, err := s.FindRoute(id, coreAddrs[li], coreAddrs[ri], tnProto, ml)
				out := coreErr(err)
				if err == nil {
					out = coreRoute(rt)
					pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: tnHdrLen + ttHdrLen, Payload: buffer.MakeWithData(payload)})
					th := pkt.TransportHeader().Push(ttHdrLen)
					binary.BigEndian.PutUint16(th, 4000)
					binary.BigEndian.PutUint16(th[2:], dport)
					werr := rt.WritePacket(stack.NetworkHeaderParams{Protocol: ttProto, TTL: 64}, pkt)
					pkt.DecRef()
					out += " " + coreErr(werr)
					rt.Release()
				}
				fmt.Fprintf(w, "route %d %d %d %t %s %d => %s\n", id, li, ri, ml, tcpHex(payload), dport, out)
			case op < 14:
				lp := []uint16{0, 80, 81}[r.IntN(3)]
				li := []int{6, 0, 1}[r.IntN(3)]
				rp := []uint16{0, 0, 4000}[r.IntN(3)]
				ri := []int{6, 6, 3}[r.IntN(3)]
				if lp == 0 {
					lp = 80
				}
				var fl ports.Flags
				switch r.IntN(4) {
				case 0:
					fl.MostRecent = true
				case 1:
					fl.LoadBalanced = true
				}
				dev := tcpip.NICID(r.IntN(3))
				id := stack.TransportEndpointID{LocalPort: lp, LocalAddress: coreAddrs[li], RemotePort: rp, RemoteAddress: coreAddrs[ri]}
				name := fmt.Sprintf("e%d", nextEP)
				ep := &ttEndpoint{name: name, log: &log}
				err := s.RegisterTransportEndpoint([]tcpip.NetworkProtocolNumber{tnProto}, ttProto, id, ep, fl, dev)
				if err == nil {
					eps[nextEP] = ep
					regs[nextEP] = reg{id, fl, dev}
				}
				fmt.Fprintf(w, "reg %d %d %d %d %d %t %t %d => %s\n", nextEP, lp, li, rp, ri, fl.MostRecent, fl.LoadBalanced, dev, coreErr(err))
				nextEP++
			case op < 15:
				if len(regs) == 0 {
					continue
				}
				keys := make([]int, 0, len(regs))
				for k := range regs {
					keys = append(keys, k)
				}
				sort.Ints(keys)
				e := keys[r.IntN(len(keys))]
				rg := regs[e]
				s.UnregisterTransportEndpoint([]tcpip.NetworkProtocolNumber{tnProto}, ttProto, rg.id, eps[e], rg.flags, rg.dev)
				delete(regs, e)
				fmt.Fprintf(w, "unreg %d => ok\n", e)
			case op < 18:
				id := tcpip.NICID(1 + r.IntN(3))
				l, ok := links[id]
				if !ok {
					continue
				}
				di := r.IntN(10)
				if r.IntN(2) == 0 {
					di = [][]int{{0, 3}, {1, 5}, {2, 4}}[id-1][r.IntN(2)]
				}
				si := []int{3, 9, 1}[r.IntN(3)]
				dp := uint16(80 + r.IntN(2))
				sp := uint16([]int{4000, 4001, 5000}[r.IntN(3)])
				payload := rbytes(r, 1+r.IntN(4))
				b := make([]byte, tnHdrLen+ttHdrLen+len(payload))
				copy(b[0:4], coreAddrs[di].AsSlice())
				copy(b[4:8], coreAddrs[si].AsSlice())
				b[8] = byte(ttProto)
				b[9] = 64
				binary.BigEndian.PutUint16(b[10:], sp)
				binary.BigEndian.PutUint16(b[12:], dp)
				copy(b[14:], payload)
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
				pkt.NICID = id
				if l.disp != nil {
					l.disp.DeliverNetworkPacket(tnProto, pkt)
				}
				pkt.DecRef()
				fmt.Fprintf(w, "inject %d %s => %d\n", id, tcpHex(b), tp.unknown)
			case op < 19:
				id := tcpip.NICID(1 + r.IntN(3))
				var err tcpip.Error
				what := r.IntN(4)
				val := id == 1 && r.IntN(2) == 0
				switch what {
				case 0:
					err = s.EnableNIC(id)
				case 1:
					err = s.DisableNIC(id)
				case 2:
					// Only NIC 1 spoofs: CheckLocalAddress returns the first spoofing NIC in map order.
					err = s.SetSpoofing(id, val)
				case 3:
					err = s.SetPromiscuousMode(id, true)
				}
				fmt.Fprintf(w, "nicop %d %d %t => %s %t\n", id, what, val, coreErr(err), s.CheckNIC(id))
			default:
				id := tcpip.NICID(1 + r.IntN(3))
				ai := r.IntN(10)
				addr, err := s.GetMainNICAddress(id, tnProto)
				var prim []string
				if info, ok := s.NICInfo()[id]; ok {
					for _, a := range info.ProtocolAddresses {
						prim = append(prim, a.AddressWithPrefix.String())
					}
				}
				var perm []string
				for _, a := range s.AllAddresses()[id] {
					perm = append(perm, a.AddressWithPrefix.String())
				}
				sort.Strings(perm)
				fmt.Fprintf(w, "query %d %d => %s %s %s %s %d %t\n", id, ai, coreErr(err), addr, strings.Join(prim, ","), strings.Join(perm, ","),
					s.CheckLocalAddress(id, tnProto, coreAddrs[ai]), s.IsSubnetBroadcast(0, tnProto, coreAddrs[ai]))
			}
			// Flush what the link endpoints and transport endpoints saw.
			var ids []int
			for id := range links {
				ids = append(ids, int(id))
			}
			sort.Ints(ids)
			for _, id := range ids {
				l := links[tcpip.NICID(id)]
				if len(l.written) > 0 {
					fmt.Fprintf(w, "out %d => %s\n", id, strings.Join(l.written, ","))
					l.written = nil
				}
			}
			if len(log) > 0 {
				fmt.Fprintf(w, "rx => %s\n", strings.Join(log, ","))
				log = nil
			}
		}
		st := s.Stats().NICs
		fmt.Fprintf(w, "stats => %d %d %d %d %d %d\n", st.Rx.Packets.Value(), st.Rx.Bytes.Value(), st.Tx.Packets.Value(), st.Tx.Bytes.Value(), st.DisabledRx.Packets.Value(), st.MalformedL4RcvdPackets.Value())
		s.Destroy()
	}
}
