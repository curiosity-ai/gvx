package main

// Go side of the TCP benchmarks: bulk transfer, a request and response on an
// established connection, and connection setup and teardown between two
// stacks. A pump moves packets between the stacks and waits for the TCP
// processors after each batch. C# twins: bench/Gvx.Benchmarks/TcpBench.cs.

import (
	"bytes"
	"testing"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
	"z.gfire.dev/gvx/pkg/waiter"
)

type tcpBenchPair struct {
	stacks [2]*stack.Stack
	links  [2]*tcpLink
	wire   [2][][]byte
}

func newTcpBenchPair(b *testing.B) *tcpBenchPair {
	p := &tcpBenchPair{}
	clock := faketime.NewManualClock()
	for side, addr := range []tcpip.Address{tcpAddrA, tcpAddrB} {
		s := stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
			Clock:              clock,
			RandSource:         &splitMixSource{s: uint64(side + 7)},
			SecureRNG:          &ip4Reader{s: splitMixSource{s: uint64(side + 8)}},
		})
		side := side
		l := &tcpLink{mtu: 1500, out: func(v []byte) { p.wire[side] = append(p.wire[side], v) }}
		if err := s.CreateNIC(1, l); err != nil {
			b.Fatal(err)
		}
		if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: addr, PrefixLen: 24}}, stack.AddressProperties{}); err != nil {
			b.Fatal(err)
		}
		s.SetRouteTable([]tcpip.Route{{Destination: tcpip.AddressWithPrefix{Address: addr, PrefixLen: 24}.Subnet(), NIC: 1}})
		ack := tcpip.TCPDelayedACKEnabled(false)
		if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &ack); err != nil {
			b.Fatal(err)
		}
		p.stacks[side] = s
		p.links[side] = l
	}
	return p
}

// pump delivers queued packets until both wires are empty.
func (p *tcpBenchPair) pump() {
	for len(p.wire[0])+len(p.wire[1]) > 0 {
		for side := 0; side < 2; side++ {
			q := p.wire[side]
			p.wire[side] = nil
			for _, v := range q {
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(v)})
				p.links[1-side].disp.DeliverNetworkPacket(ipv4.ProtocolNumber, pkt)
				pkt.DecRef()
			}
			p.stacks[1-side].Pause()
			p.stacks[1-side].Resume()
		}
	}
}

func (p *tcpBenchPair) close() {
	for _, s := range p.stacks {
		s.Close()
		s.Wait()
	}
}

// connect returns a connected client on A and its accepted peer on B.
func (p *tcpBenchPair) connect(b *testing.B, listener tcpip.Endpoint) (tcpip.Endpoint, tcpip.Endpoint) {
	var wq waiter.Queue
	c, err := p.stacks[0].NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if err != nil {
		b.Fatal(err)
	}
	if err := c.Connect(tcpip.FullAddress{Addr: tcpAddrB, Port: 80}); err != nil {
		if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
			b.Fatal(err)
		}
	}
	p.pump()
	var srv tcpip.Endpoint
	for srv == nil {
		var aerr tcpip.Error
		srv, _, aerr = listener.Accept(nil)
		if aerr != nil {
			p.pump()
		}
	}
	return c, srv
}

func (p *tcpBenchPair) listen(b *testing.B) tcpip.Endpoint {
	var wq waiter.Queue
	l, err := p.stacks[1].NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if err != nil {
		b.Fatal(err)
	}
	if err := l.Bind(tcpip.FullAddress{Addr: tcpAddrB, Port: 80}); err != nil {
		b.Fatal(err)
	}
	if err := l.Listen(64); err != nil {
		b.Fatal(err)
	}
	return l
}

// tcpBenchTransfer writes data on w and pumps until r has read all of it.
func tcpBenchTransfer(b *testing.B, p *tcpBenchPair, w, r tcpip.Endpoint, data []byte, sink *bytes.Buffer) {
	var rd bytes.Reader
	rd.Reset(data)
	got := 0
	for got < len(data) {
		if rd.Len() > 0 {
			if _, err := w.Write(&rd, tcpip.WriteOptions{}); err != nil {
				if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
					b.Fatal(err)
				}
			}
		}
		p.pump()
		sink.Reset()
		res, err := r.Read(sink, tcpip.ReadOptions{})
		if err != nil {
			if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
				b.Fatal(err)
			}
		}
		got += res.Count
	}
	p.pump()
}

func BenchmarkTcpBulk(b *testing.B) {
	p := newTcpBenchPair(b)
	defer p.close()
	l := p.listen(b)
	c, srv := p.connect(b, l)
	data := ip4BenchPayload(64 << 10)
	var sink bytes.Buffer
	b.Run("64KiB", func(b *testing.B) {
		b.SetBytes(int64(len(data)))
		for b.Loop() {
			tcpBenchTransfer(b, p, c, srv, data, &sink)
		}
	})
	c.Abort()
	srv.Abort()
	l.Close()
}

func BenchmarkTcpRequestResponse(b *testing.B) {
	p := newTcpBenchPair(b)
	defer p.close()
	l := p.listen(b)
	c, srv := p.connect(b, l)
	data := ip4BenchPayload(1024)
	var sink bytes.Buffer
	b.Run("1KiB", func(b *testing.B) {
		for b.Loop() {
			tcpBenchTransfer(b, p, c, srv, data, &sink)
			tcpBenchTransfer(b, p, srv, c, data, &sink)
		}
	})
	c.Abort()
	srv.Abort()
	l.Close()
}

func BenchmarkTcpConnect(b *testing.B) {
	p := newTcpBenchPair(b)
	defer p.close()
	l := p.listen(b)
	b.Run("Setup", func(b *testing.B) {
		for b.Loop() {
			c, srv := p.connect(b, l)
			c.Abort()
			p.pump()
			srv.Close()
			p.pump()
		}
	})
	l.Close()
}
