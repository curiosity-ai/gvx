package main

// Go side of the datagram transport benchmarks: a connected UDP send, a UDP
// receive (deliver and read), and an ICMP echo request and reply. C# twins:
// bench/Gvx.Benchmarks/UdpBench.cs.

import (
	"bytes"
	"testing"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/icmp"
	"z.gfire.dev/gvx/pkg/tcpip/transport/udp"
	"z.gfire.dev/gvx/pkg/waiter"
)

func udpBenchStack(b *testing.B) (*stack.Stack, *ip4NullLink) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol, icmp.NewProtocol4},
		Clock:              faketime.NewManualClock(),
		RandSource:         &splitMixSource{s: 7},
		SecureRNG:          &ip4Reader{s: splitMixSource{s: 8}},
	})
	l := &ip4NullLink{chanLink: chanLink{addr: tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, 1}), mtu: 1500}}
	if err := s.CreateNIC(1, l); err != nil {
		b.Fatal(err)
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: udpAddrs[0], PrefixLen: 24}}, stack.AddressProperties{}); err != nil {
		b.Fatal(err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: tcpip.AddressWithPrefix{Address: udpAddrs[0], PrefixLen: 24}.Subnet(), NIC: 1}})
	return s, l
}

// udpBenchEndpoint returns an endpoint bound to 10.0.0.1:port and connected
// to 10.0.0.2:53.
func udpBenchEndpoint(b *testing.B, s *stack.Stack, proto tcpip.TransportProtocolNumber, port uint16) tcpip.Endpoint {
	var wq waiter.Queue
	ep, err := s.NewEndpoint(proto, ipv4.ProtocolNumber, &wq)
	if err != nil {
		b.Fatal(err)
	}
	if err := ep.Bind(tcpip.FullAddress{Addr: udpAddrs[0], Port: port}); err != nil {
		b.Fatal(err)
	}
	if err := ep.Connect(tcpip.FullAddress{Addr: udpAddrs[1], Port: 53}); err != nil {
		b.Fatal(err)
	}
	return ep
}

func BenchmarkUdpSend(b *testing.B) {
	s, _ := udpBenchStack(b)
	defer s.Destroy()
	ep := udpBenchEndpoint(b, s, udp.ProtocolNumber, 4000)
	defer ep.Close()
	data := ip4BenchPayload(64)
	var r bytes.Reader
	b.Run("Small", func(b *testing.B) {
		for b.Loop() {
			r.Reset(data)
			if _, err := ep.Write(&r, tcpip.WriteOptions{}); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkUdpReceive(b *testing.B) {
	s, l := udpBenchStack(b)
	defer s.Destroy()
	ep := udpBenchEndpoint(b, s, udp.ProtocolNumber, 4000)
	defer ep.Close()
	frame := udpPacket(udpAddrs[1], udpAddrs[0], 53, 4000, 0, 64, ip4BenchPayload(64), 0, 0)
	buf := make([]byte, 2048)
	b.Run("DeliverRead", func(b *testing.B) {
		for b.Loop() {
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
			l.disp.DeliverNetworkPacket(ipv4.ProtocolNumber, pkt)
			pkt.DecRef()
			w := tcpip.SliceWriter(buf)
			if _, err := ep.Read(&w, tcpip.ReadOptions{NeedRemoteAddr: true}); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkIcmpEcho(b *testing.B) {
	s, l := udpBenchStack(b)
	defer s.Destroy()
	ep := udpBenchEndpoint(b, s, icmp.ProtocolNumber4, 77)
	defer ep.Close()
	req := append([]byte{byte(header.ICMPv4Echo), 0, 0, 0, 0, 0, 0, 1}, ip4BenchPayload(56)...)
	reply := udpICMP(udpAddrs[1], udpAddrs[0], append([]byte{byte(header.ICMPv4EchoReply), 0, 0, 0, 0, 77, 0, 1}, ip4BenchPayload(56)...))
	var r bytes.Reader
	buf := make([]byte, 2048)
	b.Run("Request", func(b *testing.B) {
		for b.Loop() {
			r.Reset(req)
			if _, err := ep.Write(&r, tcpip.WriteOptions{}); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Reply", func(b *testing.B) {
		for b.Loop() {
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(reply)})
			l.disp.DeliverNetworkPacket(ipv4.ProtocolNumber, pkt)
			pkt.DecRef()
			w := tcpip.SliceWriter(buf)
			if _, err := ep.Read(&w, tcpip.ReadOptions{NeedRemoteAddr: true}); err != nil {
				b.Fatal(err)
			}
		}
	})
}
