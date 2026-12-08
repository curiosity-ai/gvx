package main

// Go side of the ARP and policy routing benchmarks. C# twins:
// bench/Gvx.Benchmarks/ArpBench.cs.

import (
	"bytes"
	"testing"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/network/arp"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

func BenchmarkArpHandle(b *testing.B) {
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			arp.NewProtocol,
			func(*stack.Stack) stack.NetworkProtocol {
				return &tnProtocol{num: header.IPv4ProtocolNumber, noRes: true}
			},
		},
		Clock:      faketime.NewManualClock(),
		RandSource: &splitMixSource{s: 7},
		SecureRNG:  bytes.NewReader(make([]byte, 64)),
	})
	defer s.Destroy()
	l := &chanLink{addr: tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, 1}), mtu: 1500, caps: stack.CapabilityResolutionRequired}
	if err := s.CreateNIC(1, l); err != nil {
		b.Fatal(err)
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: header.IPv4ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), PrefixLen: 24}}, stack.AddressProperties{}); err != nil {
		b.Fatal(err)
	}
	frame := make([]byte, header.ARPSize)
	h := header.ARP(frame)
	h.SetIPv4OverEthernet()
	h.SetOp(header.ARPReply)
	copy(h.HardwareAddressSender(), []byte{2, 0, 0, 0, 0, 0xa})
	copy(h.ProtocolAddressSender(), []byte{10, 0, 0, 2})
	copy(h.HardwareAddressTarget(), []byte{2, 0, 0, 0, 0, 1})
	copy(h.ProtocolAddressTarget(), []byte{10, 0, 0, 1})
	b.Run("Reply", func(b *testing.B) {
		for b.Loop() {
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
			l.disp.DeliverNetworkPacket(arp.ProtocolNumber, pkt)
			pkt.DecRef()
		}
	})
}

func BenchmarkStackLookupRoute(b *testing.B) {
	s, _, _ := benchStack()
	defer s.Destroy()
	for i, prio := range []uint32{100, 200, 300} {
		r := stack.PolicyRule{Priority: prio, Action: stack.RuleActionToTable, Table: uint32(100 + i), SuppressPrefixLen: -1, MarkMask: 0xff, Mark: uint32(i + 1)}
		if err := s.AddRule(tnProto, r, stack.RuleInsert{}); err != nil {
			b.Fatal(err)
		}
	}
	dst := tcpip.AddrFrom4([4]byte{172, 16, 9, 7})
	b.Run("Rules", func(b *testing.B) {
		for b.Loop() {
			rt, err := s.LookupRoute(stack.RouteFlow{}, 0, tcpip.Address{}, dst, tnProto)
			if err != nil {
				b.Fatal(err)
			}
			sink += uint64(rt.NIC)
		}
	})
}
