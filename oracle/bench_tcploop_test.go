package main

// Go side of the loopback TCP stream benchmark: a writer goroutine and a
// reader goroutine move data through one stack over a loopback NIC, with
// the real clock. Segments that arrive while the reader holds its endpoint
// queue until it releases the endpoint. The C# twin lives in
// bench/Gvx.Benchmarks/TcpLoopBench.cs under the same name.

import (
	"bytes"
	"testing"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
	"z.gfire.dev/gvx/pkg/waiter"
)

// tcpLoopTotal is the number of bytes one op streams.
const tcpLoopTotal = 1 << 20

// tcpLoopChunk is the size of each write.
const tcpLoopChunk = 16 << 10

func BenchmarkTcpLoopback(b *testing.B) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
		HandleLocal:        true,
	})
	defer func() {
		s.Close()
		s.Wait()
	}()
	if err := s.CreateNIC(1, loopback.New()); err != nil {
		b.Fatal(err)
	}
	addr := tcpip.AddrFrom4([4]byte{127, 0, 0, 1})
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: addr, PrefixLen: 8}}, stack.AddressProperties{}); err != nil {
		b.Fatal(err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: tcpip.AddressWithPrefix{Address: addr, PrefixLen: 8}.Subnet(), NIC: 1}})

	var lwq waiter.Queue
	l, terr := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &lwq)
	if terr != nil {
		b.Fatal(terr)
	}
	defer l.Close()
	if err := l.Bind(tcpip.FullAddress{Addr: addr, Port: 80}); err != nil {
		b.Fatal(err)
	}
	if err := l.Listen(8); err != nil {
		b.Fatal(err)
	}
	le, lch := waiter.NewChannelEntry(waiter.ReadableEvents)
	lwq.EventRegister(&le)
	var cwq waiter.Queue
	c, terr := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &cwq)
	if terr != nil {
		b.Fatal(terr)
	}
	defer c.Abort()
	if err := c.Connect(tcpip.FullAddress{Addr: addr, Port: 80}); err != nil {
		if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
			b.Fatal(err)
		}
	}
	var srv tcpip.Endpoint
	var swq *waiter.Queue
	for srv == nil {
		var aerr tcpip.Error
		srv, swq, aerr = l.Accept(nil)
		if aerr != nil {
			<-lch
		}
	}
	lwq.EventUnregister(&le)
	defer srv.Abort()

	data := ip4BenchPayload(tcpLoopChunk)
	// The server writes; the client reads.
	ow, wch := waiter.NewChannelEntry(waiter.WritableEvents)
	swq.EventRegister(&ow)
	defer swq.EventUnregister(&ow)
	ir, rch := waiter.NewChannelEntry(waiter.ReadableEvents)
	cwq.EventRegister(&ir)
	defer cwq.EventUnregister(&ir)

	start := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		var rd bytes.Reader
		for range start {
			for sent := 0; sent < tcpLoopTotal; {
				rd.Reset(data)
				for rd.Len() > 0 {
					n, err := srv.Write(&rd, tcpip.WriteOptions{})
					if err != nil {
						if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
							panic(err)
						}
						<-wch
						continue
					}
					sent += int(n)
				}
			}
			finished <- struct{}{}
		}
	}()
	defer close(start)
	var sink tcpLoopSink
	b.Run("Stream1MiB", func(b *testing.B) {
		b.SetBytes(tcpLoopTotal)
		for b.Loop() {
			start <- struct{}{}
			for got := 0; got < tcpLoopTotal; {
				res, err := c.Read(&sink, tcpip.ReadOptions{})
				if err != nil {
					if _, ok := err.(*tcpip.ErrWouldBlock); !ok {
						b.Fatal(err)
					}
					<-rch
					continue
				}
				got += res.Count
			}
			<-finished
		}
	})
}

// tcpLoopSink drops what it gets.
type tcpLoopSink struct{}

func (tcpLoopSink) Write(p []byte) (int, error) { return len(p), nil }
