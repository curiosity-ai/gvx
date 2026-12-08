package main

// Golden data for the private NAT relay and its packet meter
// (pkg/tcpip/stack/nat_bandwidth_xplat.go, the metered paths of nic.go,
// ipv4.go, ipv6.go, and fragmentation's nat_reassembly_xplat.go, the UDP
// forwarder's relay owner, and tcp's relay_owner_xplat.go).
//
// Each scenario builds a real Go stack as a private NAT peer: a pipe NIC
// (10.0.0.1, fd00::1) where the guest's packets arrive, and an uplink NIC
// (192.168.1.1, fd01::1) with default routes. UDP and TCP forwarders are the
// relay handlers (SetNATRelayTransportHandler). A local UDP endpoint, two
// multicast UDP endpoints (one owned by the relay), and a local TCP listener
// are packet-only recipients. A scripted meter records every admission and
// delivers or drops queued packets when the driver says so.
//
// The driver draws packets (UDP, TCP, ICMP, an unknown protocol, and IPv4 and
// IPv6 fragments) with or without the epoch's NATPacketInput, meter drains,
// new epochs, meter switches, clock advances (reassembly timeouts), and TCP
// relay decisions (accept, cancel, reject with a reset or a reply). Every
// operation line carries its inputs; TCP ACK lines carry the sequence numbers
// the driver read from the stack's SYN-ACK. After each operation the driver
// records every packet each link wrote with its owner, every meter call, and
// every datagram the UDP endpoints read. tests/Gvx.Tests/NatRelayTests.cs
// replays the file.
//
// Determinism: the stack runs with GOMAXPROCS=1, one TCP processor, the
// tcpClock of golden_tcp.go, and Pause/Resume as a barrier, as golden_tcp.go
// does.

import (
	"bufio"
	"context"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"time"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/checksum"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
	"z.gfire.dev/gvx/pkg/tcpip/transport/udp"
	"z.gfire.dev/gvx/pkg/waiter"
)

func init() { registerGolden("natrelay", goldenNatRelay) }

// nrlIPs lists the addresses of each family: the stack on the pipe, the
// guest, a host behind the uplink, a multicast group, the uplink address, and
// (IPv4 only) the pipe broadcast address.
var nrlIPs = [2][]tcpip.Address{
	{tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), tcpip.AddrFrom4([4]byte{8, 8, 8, 8}),
		tcpip.AddrFrom4([4]byte{224, 0, 0, 251}), tcpip.AddrFrom4([4]byte{192, 168, 1, 1}), tcpip.AddrFrom4([4]byte{10, 0, 0, 255})},
	{brgV6(0xfd00, 1), brgV6(0xfd00, 2), brgV6(0x2001, 8), nrlV6Group(), brgV6(0xfd01, 1)},
}

func nrlV6Group() tcpip.Address {
	var b [16]byte
	b[0], b[1], b[15] = 0xff, 0x02, 0xfb
	return tcpip.AddrFrom16(b)
}

// nrlLink records what the stack writes, with the owner of each packet.
type nrlLink struct {
	t    *nrlWorld
	name string
	disp stack.NetworkDispatcher
}

func (l *nrlLink) MTU() uint32                                { return 1500 }
func (*nrlLink) SetMTU(uint32)                                {}
func (*nrlLink) MaxHeaderLength() uint16                      { return 0 }
func (*nrlLink) LinkAddress() tcpip.LinkAddress               { return "" }
func (*nrlLink) SetLinkAddress(tcpip.LinkAddress)             {}
func (*nrlLink) Capabilities() stack.LinkEndpointCapabilities { return 0 }
func (l *nrlLink) Attach(d stack.NetworkDispatcher)           { l.disp = d }
func (l *nrlLink) IsAttached() bool                           { return l.disp != nil }
func (*nrlLink) Wait()                                        {}
func (*nrlLink) ARPHardwareType() header.ARPHardwareType      { return header.ARPHardwareNone }
func (*nrlLink) AddHeader(*stack.PacketBuffer)                {}
func (*nrlLink) ParseHeader(*stack.PacketBuffer) bool         { return true }
func (*nrlLink) Close()                                       {}
func (*nrlLink) SetOnCloseAction(func())                      {}
func (l *nrlLink) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	for _, p := range pkts.AsSlice() {
		v := p.ToView()
		b := append([]byte(nil), v.AsSlice()...)
		v.Release()
		l.t.add(" out %s %s %x", l.name, l.t.ownerName(p.Owner), b)
		if l.name == "pipe" {
			l.t.notePipe(b)
		}
	}
	return pkts.Len(), nil
}

// nrlPending is a packet the meter holds.
type nrlPending struct {
	pkt     *stack.PacketBuffer
	deliver func(*stack.PacketBuffer)
	release func()
}

// nrlMeter is a scripted NATPacketMeter.
type nrlMeter struct {
	t       *nrlWorld
	enabled bool
	allow   bool
	queue   []nrlPending
}

func (m *nrlMeter) Enabled() bool { return m.enabled }

func (m *nrlMeter) Enqueue(pkt *stack.PacketBuffer, bytes int, deliver func(*stack.PacketBuffer), release func()) {
	pkt.IncRef()
	m.queue = append(m.queue, nrlPending{pkt: pkt, deliver: deliver, release: release})
	m.t.add(" enq %d %d %t", len(m.queue), bytes, release != nil)
}

func (m *nrlMeter) Allows(*stack.PacketBuffer) bool {
	m.t.add(" allows %t", m.allow)
	return m.allow
}

func (m *nrlMeter) Run(deliver func()) bool {
	m.t.add(" run")
	deliver()
	return true
}

// nrlCreate is a CreateNATRelayEndpoint call in progress.
type nrlCreate struct {
	slot     int
	req      *tcp.ForwarderRequest
	wq       *waiter.Queue
	done     chan struct{}
	cancel   context.CancelFunc
	ep       tcpip.Endpoint
	err      tcpip.Error
	notified bool
}

type nrlWorld struct {
	w      *bufio.Writer
	r      *rand.Rand
	s      *stack.Stack
	clock  *tcpClock
	links  [2]*nrlLink
	meter  *nrlMeter
	relay  *stack.NATRelayOwner
	input  *stack.NATPacketInput
	epochs int
	logMu  sync.Mutex
	log    []string

	udps     []tcpip.Endpoint
	udpNames []string

	fwd        *tcp.Forwarder
	fwdCh      chan *tcp.ForwarderRequest
	fwdPending []*tcp.ForwarderRequest
	creates    []*nrlCreate
	tcps       []tcpip.Endpoint
	listener   tcpip.Endpoint

	// The last SYN-ACK sequence number the stack sent to each guest port.
	synAck map[uint16]uint32
}

func (t *nrlWorld) add(format string, args ...any) {
	t.logMu.Lock()
	t.log = append(t.log, fmt.Sprintf(format, args...))
	t.logMu.Unlock()
}

func (t *nrlWorld) ownerName(o tcpip.PacketOwner) string {
	switch o := o.(type) {
	case nil:
		return "nil"
	case *stack.NATRelayOwner:
		if o == t.relay {
			return "relay"
		}
		return "otherrelay"
	case *stack.NATPacketInput:
		return "input"
	}
	return "other"
}

// notePipe remembers the sequence number of a SYN-ACK to the guest.
func (t *nrlWorld) notePipe(b []byte) {
	var proto tcpip.TransportProtocolNumber
	var l4 []byte
	if b[0]>>4 == 6 {
		h := header.IPv6(b)
		proto, l4 = h.TransportProtocol(), b[header.IPv6MinimumSize:]
	} else {
		h := header.IPv4(b)
		proto, l4 = h.TransportProtocol(), b[h.HeaderLength():]
	}
	if proto != header.TCPProtocolNumber || len(l4) < header.TCPMinimumSize {
		return
	}
	h := header.TCP(l4)
	if h.Flags() == header.TCPFlagSyn|header.TCPFlagAck {
		t.logMu.Lock()
		t.synAck[h.DestinationPort()] = h.SequenceNumber()
		t.logMu.Unlock()
	}
}

func (t *nrlWorld) settle() {
	t.s.Pause()
	t.s.Resume()
}

func (t *nrlWorld) barrier() {
	t.settle()
	t.clock.advance(0, t.settle)
}

func newNrlWorld(w *bufio.Writer, r *rand.Rand, seed uint64) *nrlWorld {
	t := &nrlWorld{w: w, r: r, clock: &tcpClock{now: int64(seed) * int64(time.Second)}, relay: &stack.NATRelayOwner{}, synAck: map[uint16]uint32{}}
	t.meter = &nrlMeter{t: t, enabled: true, allow: true}
	t.input = stack.NewNATPacketInput(t.meter, t.relay)
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol, tcp.NewProtocol},
		Clock:              t.clock,
		RandSource:         &splitMixSource{s: seed},
		SecureRNG:          &ip4Reader{s: splitMixSource{s: seed + 1000}},
	})
	t.s = s
	for i, name := range []string{"pipe", "uplink"} {
		l := &nrlLink{t: t, name: name}
		t.links[i] = l
		if err := s.CreateNICWithOptions(tcpip.NICID(i+1), l, stack.NICOptions{Name: name}); err != nil {
			panic(err)
		}
	}
	for v6 := 0; v6 < 2; v6++ {
		pl := 24
		if v6 == 1 {
			pl = 64
		}
		for _, a := range []struct {
			nic  tcpip.NICID
			addr tcpip.Address
		}{{1, nrlIPs[v6][0]}, {2, nrlIPs[v6][4]}} {
			pa := tcpip.ProtocolAddress{Protocol: brgProto(v6), AddressWithPrefix: tcpip.AddressWithPrefix{Address: a.addr, PrefixLen: pl}}
			if err := s.AddProtocolAddress(a.nic, pa, stack.AddressProperties{}); err != nil {
				panic(err)
			}
		}
		if err := s.SetForwardingDefaultAndAllNICs(brgProto(v6), true); err != nil {
			panic(err)
		}
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: tcpip.AddressWithPrefix{Address: nrlIPs[0][0], PrefixLen: 24}.Subnet(), NIC: 1},
		{Destination: tcpip.AddressWithPrefix{Address: nrlIPs[1][0], PrefixLen: 64}.Subnet(), NIC: 1},
		{Destination: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{}), PrefixLen: 0}.Subnet(), NIC: 2},
		{Destination: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom16([16]byte{}), PrefixLen: 0}.Subnet(), NIC: 2},
	})

	// Packet-only recipients: a local UDP socket on port 53 and, for each
	// family, two sockets on port 5353 in the multicast group, the second
	// owned by the relay.
	for v6 := 0; v6 < 2; v6++ {
		t.newUDP(fmt.Sprintf("L%d", v6), v6, nrlIPs[v6][0], 53, nil)
		for k, owner := range []tcpip.PacketOwner{nil, t.relay} {
			ep := t.newUDP(fmt.Sprintf("M%d%d", v6, k), v6, tcpip.Address{}, 5353, owner)
			if err := ep.SetSockOpt(&tcpip.AddMembershipOption{NIC: 1, MulticastAddr: nrlIPs[v6][3]}); err != nil {
				panic(err)
			}
		}
	}
	var lwq waiter.Queue
	l, err := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &lwq)
	if err != nil {
		panic(err)
	}
	if err := l.Bind(tcpip.FullAddress{Addr: nrlIPs[0][0], Port: 22}); err != nil {
		panic(err)
	}
	if err := l.Listen(4); err != nil {
		panic(err)
	}
	t.listener = l

	ufwd := udp.NewForwarder(s, func(r *udp.ForwarderRequest) bool {
		id := r.ID()
		if id.LocalPort == 9 {
			// Port 9 discards: the forwarder declines it.
			t.add(" udpdecline %d", id.RemotePort)
			return false
		}
		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		t.add(" udpfwd %d>%d %s", id.RemotePort, id.LocalPort, coreErr(err))
		if err == nil {
			t.udps = append(t.udps, ep)
			t.udpNames = append(t.udpNames, fmt.Sprintf("F%d", len(t.udps)))
		}
		return true
	})
	t.fwdCh = make(chan *tcp.ForwarderRequest, 1)
	t.fwd = tcp.NewForwarder(s, 0, 2, func(r *tcp.ForwarderRequest) { t.fwdCh <- r })
	s.SetNATRelayTransportHandler(udp.ProtocolNumber, ufwd.HandlePacket)
	s.SetNATRelayTransportHandler(tcp.ProtocolNumber, t.fwdHandle)
	return t
}

func (t *nrlWorld) newUDP(name string, v6 int, addr tcpip.Address, port uint16, owner tcpip.PacketOwner) tcpip.Endpoint {
	var wq waiter.Queue
	ep, err := t.s.NewEndpoint(udp.ProtocolNumber, brgProto(v6), &wq)
	if err != nil {
		panic(err)
	}
	if v6 == 1 {
		ep.SocketOptions().SetV6Only(true)
	}
	ep.SocketOptions().SetReusePort(true)
	if owner != nil {
		ep.SetOwner(owner)
	}
	if err := ep.Bind(tcpip.FullAddress{Addr: addr, Port: port}); err != nil {
		panic(err)
	}
	t.udps = append(t.udps, ep)
	t.udpNames = append(t.udpNames, name)
	return ep
}

// fwdHandle wraps the TCP forwarder and waits for the handler it starts.
func (t *nrlWorld) fwdHandle(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
	f := header.TCP(pkt.TransportHeader().Slice()).Flags()
	// The forwarder's in-flight set decides; a rejection that waits in the
	// meter keeps its entry until the meter delivers or drops it.
	inFlight := reflect.ValueOf(t.fwd).Elem().FieldByName("inFlight")
	spawn := f.Contains(header.TCPFlagSyn) && !f.Contains(header.TCPFlagAck) && !inFlight.MapIndex(reflect.ValueOf(id)).IsValid() && inFlight.Len() < 2
	ok := t.fwd.HandlePacket(id, pkt)
	if spawn {
		req := <-t.fwdCh
		t.fwdPending = append(t.fwdPending, req)
		t.add(" tcpreq %d>%d", req.ID().RemotePort, req.ID().LocalPort)
	}
	return ok
}

// finishCreates collects relay handshakes whose queue was notified.
func (t *nrlWorld) finishCreates(all bool) {
	kept := t.creates[:0]
	for _, c := range t.creates {
		t.logMu.Lock()
		n := c.notified
		t.logMu.Unlock()
		if !n && !all {
			kept = append(kept, c)
			continue
		}
		<-c.done
		t.add(" tcpep %d %s", c.slot, coreErr(c.err))
		if c.err == nil {
			t.tcps = append(t.tcps, c.ep)
			if owner, ok := c.ep.(interface{ NATRelayOwner() *stack.NATRelayOwner }); ok {
				t.add(" tcpowner %t", owner.NATRelayOwner() == t.relay)
			}
		}
		c.req.Complete(false)
	}
	t.creates = kept
}

// nrlTCP builds a TCP segment from the guest.
func nrlTCP(v6 int, src, dst tcpip.Address, sport, dport uint16, seq, ack uint32, flags header.TCPFlags, payload []byte) []byte {
	thl := header.TCPMinimumSize
	if flags&header.TCPFlagSyn != 0 {
		thl += 4
	}
	l4 := make([]byte, thl+len(payload))
	h := header.TCP(l4)
	h.Encode(&header.TCPFields{SrcPort: sport, DstPort: dport, SeqNum: seq, AckNum: ack, DataOffset: uint8(thl), Flags: flags, WindowSize: 30000})
	if flags&header.TCPFlagSyn != 0 {
		header.EncodeMSSOption(1400, l4[header.TCPMinimumSize:])
	}
	copy(l4[thl:], payload)
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, src, dst, uint16(len(l4)))
	h.SetChecksum(^checksum.Checksum(l4, xsum))
	return nrlWrap(v6, header.TCPProtocolNumber, src, dst, l4)
}

// nrlWrap puts an IP header of the family around l4.
func nrlWrap(v6 int, proto tcpip.TransportProtocolNumber, src, dst tcpip.Address, l4 []byte) []byte {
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
	copy(b[header.IPv4MinimumSize:], l4)
	return b
}

// nrlFragment returns piece k (0 or 1) of a UDP datagram split after 16
// bytes of its transport data, with fragment ID id.
func nrlFragment(v6 int, src, dst tcpip.Address, dport uint16, n, k int, id uint32) []byte {
	full := brgIPPacket(v6, "udp", src, dst, 40000, dport, brgPayload(n), false)
	var l4 []byte
	if v6 == 1 {
		l4 = full[header.IPv6MinimumSize:]
	} else {
		l4 = full[header.IPv4MinimumSize:]
	}
	piece, off, more := l4[:16], 0, true
	if k == 1 {
		piece, off, more = l4[16:], 16, false
	}
	if v6 == 1 {
		b := make([]byte, header.IPv6MinimumSize+header.IPv6FragmentHeaderSize+len(piece))
		header.IPv6(b).Encode(&header.IPv6Fields{
			PayloadLength:     uint16(header.IPv6FragmentHeaderSize + len(piece)),
			TransportProtocol: header.UDPProtocolNumber,
			HopLimit:          64, SrcAddr: src, DstAddr: dst,
			ExtensionHeaders: header.IPv6ExtHdrSerializer{&header.IPv6SerializableFragmentExtHdr{FragmentOffset: uint16(off / 8), M: more, Identification: id}},
		})
		copy(b[header.IPv6MinimumSize+header.IPv6FragmentHeaderSize:], piece)
		return b
	}
	b := make([]byte, header.IPv4MinimumSize+len(piece))
	ip := header.IPv4(b)
	var flags uint8
	if more {
		flags = header.IPv4FlagMoreFragments
	}
	ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(b)), ID: uint16(id), Flags: flags, FragmentOffset: uint16(off), Protocol: uint8(header.UDPProtocolNumber), TTL: 64, SrcAddr: src, DstAddr: dst})
	ip.SetChecksum(^ip.CalculateChecksum())
	copy(b[header.IPv4MinimumSize:], piece)
	return b
}

func (t *nrlWorld) inject(v6 int, nat bool, b []byte) {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	if nat {
		pkt.Owner = t.input
	}
	t.links[0].disp.DeliverNetworkPacket(brgProto(v6), pkt)
	pkt.DecRef()
}

func (t *nrlWorld) exec(f []string) string {
	a := func(i int) int { return iptAtoi(f[i]) }
	switch f[0] {
	case "udp", "icmp", "proto":
		// <kind> <v6> <nat> <src> <dst> <dport> <len>
		v6, nat := a(1), f[2] == "1"
		src, dst := nrlIPs[v6][a(3)], nrlIPs[v6][a(4)]
		var b []byte
		switch f[0] {
		case "udp", "icmp":
			b = brgIPPacket(v6, f[0], src, dst, 40000, uint16(a(5)), brgPayload(a(6)), false)
		case "proto":
			b = nrlWrap(v6, 99, src, dst, brgPayload(a(6)))
		}
		t.inject(v6, nat, b)
		return "ok"
	case "frag":
		// frag <v6> <nat> <dst> <dport> <len> <piece> <id>
		v6 := a(1)
		t.inject(v6, f[2] == "1", nrlFragment(v6, nrlIPs[v6][1], nrlIPs[v6][a(3)], uint16(a(4)), a(5), a(6), uint32(a(7))))
		return "ok"
	case "tcp":
		// tcp <v6> <nat> <dst> <sport> <dport> <seq> <ack> <flags> <len>
		v6 := a(1)
		b := nrlTCP(v6, nrlIPs[v6][1], nrlIPs[v6][a(3)], uint16(a(4)), uint16(a(5)), uint32(a(6)), uint32(a(7)), header.TCPFlags(a(8)), brgPayload(a(9)))
		t.inject(v6, f[2] == "1", b)
		return "ok"
	case "drain":
		// drain <deliver 0/1>
		m := t.meter
		if len(m.queue) == 0 {
			return "empty"
		}
		p := m.queue[0]
		m.queue = m.queue[1:]
		if f[1] == "1" {
			p.deliver(p.pkt)
		}
		if p.release != nil {
			p.release()
		}
		p.pkt.DecRef()
		return fmt.Sprintf("%d", len(m.queue))
	case "epoch":
		t.input.RetireReassembly()
		t.epochs++
		t.input = stack.NewNATPacketInput(t.meter, t.relay)
		return fmt.Sprintf("%d", t.epochs)
	case "meter":
		t.meter.enabled, t.meter.allow = f[1] == "1", f[2] == "1"
		return "ok"
	case "adv":
		t.clock.advance(int64(a(1)), t.settle)
		return "ok"
	case "accept", "cancel":
		if len(t.fwdPending) == 0 {
			return "none"
		}
		req := t.fwdPending[0]
		t.fwdPending = t.fwdPending[1:]
		ctx, cancel := context.WithCancel(context.Background())
		if f[0] == "cancel" {
			cancel()
		}
		c := &nrlCreate{slot: len(t.creates) + len(t.tcps), req: req, wq: &waiter.Queue{}, done: make(chan struct{}), cancel: cancel}
		e := waiter.NewFunctionEntry(waiter.EventMask(0xffff), func(m waiter.EventMask) {
			t.logMu.Lock()
			c.notified = true
			t.logMu.Unlock()
		})
		c.wq.EventRegister(&e)
		t.logMu.Lock()
		before := len(t.log)
		t.logMu.Unlock()
		go func() {
			c.ep, c.err = req.CreateNATRelayEndpoint(ctx, c.wq)
			cancel()
			close(c.done)
		}()
		for {
			select {
			case <-c.done:
				t.creates = append(t.creates, c)
				t.logMu.Lock()
				c.notified = true
				t.logMu.Unlock()
				return "started"
			default:
			}
			t.logMu.Lock()
			n := len(t.log)
			t.logMu.Unlock()
			if n > before {
				t.creates = append(t.creates, c)
				return "started"
			}
			time.Sleep(time.Millisecond)
		}
	case "reject":
		if len(t.fwdPending) == 0 {
			return "none"
		}
		req := t.fwdPending[0]
		t.fwdPending = t.fwdPending[1:]
		var reply func(stack.TransportEndpointID)
		if f[1] == "1" {
			reply = func(id stack.TransportEndpointID) { t.add(" reply %d>%d", id.RemotePort, id.LocalPort) }
		}
		req.CompleteNATRejection(reply)
		return "ok"
	case "cancelall":
		// Cancels the relay handshakes still waiting for the guest, one at
		// a time, so their resets come out in order.
		n := 0
		for _, c := range t.creates {
			select {
			case <-c.done:
				continue
			default:
			}
			c.cancel()
			<-c.done
			t.logMu.Lock()
			c.notified = true
			t.logMu.Unlock()
			n++
		}
		return fmt.Sprintf("%d", n)
	case "tread":
		i := a(1)
		if i >= len(t.tcps) {
			return "none"
		}
		var b strings.Builder
		res, err := t.tcps[i].Read(&b, tcpip.ReadOptions{})
		return fmt.Sprintf("%d %x %s", res.Count, b.String(), coreErr(err))
	}
	panic("unknown op " + f[0])
}

func (t *nrlWorld) run(op string) {
	fmt.Fprintf(t.w, "op %s\n", op)
	t.logMu.Lock()
	t.log = t.log[:0]
	t.logMu.Unlock()
	res := t.exec(strings.Fields(op))
	t.barrier()
	t.finishCreates(false)
	for i, ep := range t.udps {
		for {
			var b strings.Builder
			rr, err := ep.Read(&b, tcpip.ReadOptions{NeedRemoteAddr: true})
			if err != nil {
				break
			}
			t.add(" rx %s %x %s:%d", t.udpNames[i], b.String(), rr.RemoteAddr.Addr, rr.RemoteAddr.Port)
		}
	}
	fmt.Fprintf(t.w, " = %s\n", res)
	t.logMu.Lock()
	for _, l := range t.log {
		fmt.Fprintln(t.w, l)
	}
	t.logMu.Unlock()
}

func goldenNatRelay(dir string) error {
	old := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(old)
	r := rand.New(rand.NewPCG(6262, 31))
	return createText(filepath.Join(dir, "natrelay.txt"), func(w *bufio.Writer) {
		for sc := 0; sc < 12; sc++ {
			nrlScenario(w, r, sc)
		}
	})
}

// nrlPick draws the next operation.
func (t *nrlWorld) nrlPick(fragID *int) string {
	r := t.r
	v6 := r.IntN(2)
	nat := r.IntN(6)/5 ^ 1
	switch c := r.IntN(100); {
	case c < 22:
		dst := []int{0, 0, 2, 3, 0}[r.IntN(5)]
		if v6 == 0 && r.IntN(6) == 0 {
			dst = 5
		}
		dport := []int{53, 53, 5353, 7000, 9}[r.IntN(5)]
		if dst == 3 || dst == 5 {
			dport = 5353
		}
		return fmt.Sprintf("udp %d %d 1 %d %d %d", v6, nat, dst, dport, r.IntN(40))
	case c < 27:
		return fmt.Sprintf("icmp %d %d 1 %d 0 %d", v6, nat, []int{0, 2}[r.IntN(2)], r.IntN(20))
	case c < 30:
		return fmt.Sprintf("proto %d %d 1 0 0 %d", v6, nat, r.IntN(20))
	case c < 38:
		piece := r.IntN(2)
		if piece == 0 {
			*fragID++
		}
		return fmt.Sprintf("frag %d %d %d %d 40 %d %d", v6, nat, []int{0, 2}[r.IntN(2)], []int{53, 7000}[r.IntN(2)], piece, *fragID)
	case c < 50:
		// A TCP segment to a relay port, to the local listener (IPv4 port
		// 22), or behind the uplink.
		sport := 41000 + r.IntN(4)
		dst, dport := 0, []int{80, 80, 443, 22}[r.IntN(4)]
		if r.IntN(5) == 0 {
			dst = 2
		}
		if dport == 22 {
			v6 = 0
		}
		seq := uint32(sport) * 1000
		t.logMu.Lock()
		isn, ok := t.synAck[uint16(sport)]
		t.logMu.Unlock()
		switch k := r.IntN(4); {
		case k == 0 || !ok:
			return fmt.Sprintf("tcp %d %d %d %d %d %d 0 %d 0", v6, nat, dst, sport, dport, seq, header.TCPFlagSyn)
		case k == 1:
			return fmt.Sprintf("tcp %d %d %d %d %d %d %d %d 0", v6, nat, dst, sport, dport, seq+1, isn+1, header.TCPFlagAck)
		case k == 2:
			n := r.IntN(30)
			return fmt.Sprintf("tcp %d %d %d %d %d %d %d %d %d", v6, nat, dst, sport, dport, seq+1, isn+1, header.TCPFlagAck|header.TCPFlagPsh, n)
		default:
			return fmt.Sprintf("tcp %d %d %d %d %d %d %d %d 0", v6, nat, dst, sport, dport, seq+1, 0, header.TCPFlagRst)
		}
	case c < 70:
		return fmt.Sprintf("drain %d", r.IntN(5)/4^1)
	case c < 74:
		return "epoch"
	case c < 78:
		return fmt.Sprintf("meter %d %d", r.IntN(4)/3^1, r.IntN(3)/2^1)
	case c < 82:
		return fmt.Sprintf("adv %d", []int{1e6, 100e6, 1e9, 31e9, 61e9}[r.IntN(5)])
	case c < 90:
		if len(t.fwdPending) > 0 {
			return []string{"accept", "accept", "accept", "cancel"}[r.IntN(4)]
		}
		return fmt.Sprintf("drain %d", 1)
	case c < 94:
		if len(t.fwdPending) > 0 {
			return fmt.Sprintf("reject %d", r.IntN(2))
		}
		return "epoch"
	default:
		return fmt.Sprintf("tread %d", r.IntN(3))
	}
}

func nrlScenario(w *bufio.Writer, r *rand.Rand, sc int) {
	fmt.Fprintf(w, "scenario %d\n", sc)
	t := newNrlWorld(w, r, uint64(sc))
	fragID := sc * 100
	nOps := 150 + r.IntN(100)
	for k := 0; k < nOps; k++ {
		t.run(t.nrlPick(&fragID))
	}
	// Drain what the meter holds, then let the timers run out.
	for len(t.meter.queue) > 0 {
		t.run("drain 1")
	}
	for len(t.fwdPending) > 0 {
		t.run("reject 0")
	}
	t.run("cancelall")
	t.run("adv 61000000000")
	t.finishCreates(true)
	for _, ep := range t.tcps {
		ep.Abort()
	}
	for _, ep := range t.udps {
		ep.Close()
	}
	t.listener.Close()
	t.barrier()
	t.s.Close()
	t.s.Wait()
	fmt.Fprintln(w, "end")
}
