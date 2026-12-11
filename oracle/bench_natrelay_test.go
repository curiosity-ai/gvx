package main

// Go side of the NAT relay benchmarks: a datagram from the private pipe to a
// relay-owned UDP endpoint (no admission), and a datagram the private stack
// forwards through a meter that admits at once. C# twins:
// bench/Gvx.Benchmarks/NatRelayBench.cs.

import (
	"io"
	"testing"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/udp"
	"z.gfire.dev/gvx/pkg/waiter"
)

// nrlBenchLink discards what the stack writes.
type nrlBenchLink struct{ disp stack.NetworkDispatcher }

func (*nrlBenchLink) MTU() uint32                                  { return 1500 }
func (*nrlBenchLink) SetMTU(uint32)                                {}
func (*nrlBenchLink) MaxHeaderLength() uint16                      { return 0 }
func (*nrlBenchLink) LinkAddress() tcpip.LinkAddress               { return "" }
func (*nrlBenchLink) SetLinkAddress(tcpip.LinkAddress)             {}
func (*nrlBenchLink) Capabilities() stack.LinkEndpointCapabilities { return 0 }
func (l *nrlBenchLink) Attach(d stack.NetworkDispatcher)           { l.disp = d }
func (l *nrlBenchLink) IsAttached() bool                           { return l.disp != nil }
func (*nrlBenchLink) Wait()                                        {}
func (*nrlBenchLink) ARPHardwareType() header.ARPHardwareType      { return header.ARPHardwareNone }
func (*nrlBenchLink) AddHeader(*stack.PacketBuffer)                {}
func (*nrlBenchLink) ParseHeader(*stack.PacketBuffer) bool         { return true }
func (*nrlBenchLink) Close()                                       {}
func (*nrlBenchLink) SetOnCloseAction(func())                      {}
func (*nrlBenchLink) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	return pkts.Len(), nil
}

// nrlNowMeter admits every packet at once.
type nrlNowMeter struct{}

func (nrlNowMeter) Enabled() bool { return true }
func (nrlNowMeter) Enqueue(pkt *stack.PacketBuffer, _ int, deliver func(*stack.PacketBuffer), release func()) {
	deliver(pkt)
	if release != nil {
		release()
	}
}
func (nrlNowMeter) Allows(*stack.PacketBuffer) bool { return true }
func (nrlNowMeter) Run(deliver func()) bool         { deliver(); return true }

type nrlBench struct {
	pipe  *nrlBenchLink
	input *stack.NATPacketInput
	ep    tcpip.Endpoint
	local []byte
	away  []byte
}

func newNrlBench(b *testing.B) *nrlBench {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
	})
	t := &nrlBench{pipe: &nrlBenchLink{}}
	relay := &stack.NATRelayOwner{}
	t.input = stack.NewNATPacketInput(nrlNowMeter{}, relay)
	for i, l := range []*nrlBenchLink{t.pipe, {}} {
		if err := s.CreateNIC(tcpip.NICID(i+1), l); err != nil {
			b.Fatal(err)
		}
		addr := []tcpip.Address{nrlIPs[0][0], nrlIPs[0][4]}[i]
		if err := s.AddProtocolAddress(tcpip.NICID(i+1), tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: addr, PrefixLen: 24}}, stack.AddressProperties{}); err != nil {
			b.Fatal(err)
		}
	}
	if err := s.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, true); err != nil {
		b.Fatal(err)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: tcpip.AddressWithPrefix{Address: nrlIPs[0][0], PrefixLen: 24}.Subnet(), NIC: 1},
		{Destination: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{}), PrefixLen: 0}.Subnet(), NIC: 2},
	})
	var wq waiter.Queue
	ep, err := s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if err != nil {
		b.Fatal(err)
	}
	ep.SetOwner(relay)
	if err := ep.Bind(tcpip.FullAddress{Addr: nrlIPs[0][0], Port: 7000}); err != nil {
		b.Fatal(err)
	}
	t.ep = ep
	t.local = brgIPPacket(0, "udp", nrlIPs[0][1], nrlIPs[0][0], 40000, 7000, make([]byte, 64), false)
	t.away = brgIPPacket(0, "udp", nrlIPs[0][1], nrlIPs[0][2], 40000, 7000, make([]byte, 64), false)
	return t
}

func (t *nrlBench) inject(b []byte) {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	pkt.Owner = t.input
	t.pipe.disp.DeliverNetworkPacket(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()
}

func BenchmarkNATRelayUDPDeliver(b *testing.B) {
	t := newNrlBench(b)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		t.inject(t.local)
		if _, err := t.ep.Read(io.Discard, tcpip.ReadOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkNATMeteredForward(b *testing.B) {
	t := newNrlBench(b)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		t.inject(t.away)
	}
}
