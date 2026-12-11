package main

// Go side of the ports, internal/tcp, and buffer-based IPv6 iterator
// benchmarks. The C# twins live in bench/Gvx.Benchmarks/TcpipExtBench.cs.

import (
	"testing"
	_ "unsafe" // go:linkname

	"z.gfire.dev/gvx/pkg/buffer"
	gvxrand "z.gfire.dev/gvx/pkg/rand"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/ports"
)

// countingReader yields 0, 1, 2, ... forever, so both sides draw the same
// ephemeral port offsets.
type countingReader struct{ n byte }

func (c *countingReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = c.n
		c.n++
	}
	return len(p), nil
}

func benchPortManager() *ports.PortManager {
	pm := ports.NewPortManager()
	for i := 0; i < 32; i++ {
		res := ports.Reservation{
			Networks:  []tcpip.NetworkProtocolNumber{header.IPv4ProtocolNumber, header.IPv6ProtocolNumber},
			Transport: header.TCPProtocolNumber, Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, byte(i)}), Port: uint16(20000 + i),
		}
		if _, err := pm.ReservePort(gvxrand.RNGFrom(&countingReader{}), res, nil); err != nil {
			panic(err)
		}
	}
	return pm
}

// benchIPv6Payload is a hop-by-hop header with a router alert, a fragment
// header at offset 0, and 64 bytes of TCP payload.
func benchIPv6Payload() []byte {
	p := []byte{
		44, 0, 5, 2, 0, 0, 1, 0, // hop-by-hop: next fragment, router alert, PadN
		6, 0, 0, 1, 0xde, 0xad, 0xbe, 0xef, // fragment: next TCP, offset 0, M set
	}
	return append(p, make([]byte, 64)...)
}

func BenchmarkTcpipPorts(b *testing.B) {
	b.Run("ReserveRelease", func(b *testing.B) {
		pm := benchPortManager()
		rng := gvxrand.RNGFrom(&countingReader{})
		res := ports.Reservation{
			Networks:  []tcpip.NetworkProtocolNumber{header.IPv4ProtocolNumber, header.IPv6ProtocolNumber},
			Transport: header.TCPProtocolNumber, Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, 200}), Port: 8080,
		}
		for b.Loop() {
			p, err := pm.ReservePort(rng, res, nil)
			if err != nil {
				b.Fatal(err)
			}
			sink += uint64(p)
			pm.ReleasePort(res)
		}
	})
	b.Run("ReserveEphemeral", func(b *testing.B) {
		pm := benchPortManager()
		rng := gvxrand.RNGFrom(&countingReader{})
		res := ports.Reservation{
			Networks:  []tcpip.NetworkProtocolNumber{header.IPv4ProtocolNumber},
			Transport: header.UDPProtocolNumber, Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, 200}),
		}
		for b.Loop() {
			p, err := pm.ReservePort(rng, res, nil)
			if err != nil {
				b.Fatal(err)
			}
			sink += uint64(p)
			r := res
			r.Port = p
			pm.ReleasePort(r)
		}
	})
}

func BenchmarkTcpipTSOffset(b *testing.B) {
	now := tcpip.MonotonicTime{}.Add(987654321000)
	for b.Loop() {
		sink += uint64(tsOffsetTSVal(12345, now))
		sink += uint64(tsOffsetElapsed(12345, now, uint32(sink)))
	}
}

func BenchmarkTcpipIPv6Iter(b *testing.B) {
	b.Run("Buffer", func(b *testing.B) {
		payload := benchIPv6Payload()
		for b.Loop() {
			it := header.MakeIPv6PayloadIterator(header.IPv6HopByHopOptionsExtHdrIdentifier, buffer.MakeWithData(payload))
			for {
				h, done, err := it.Next()
				if err != nil || done {
					break
				}
				sink++
				h.Release()
			}
			it.Release()
		}
	})
}
