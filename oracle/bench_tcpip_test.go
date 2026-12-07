package main

// Go side of the tcpip and tcpip/header benchmarks. The C# twins live in
// bench/Gvx.Benchmarks/TcpipBench.cs and carry the same names.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
)

var (
	benchV4a = tcpip.AddrFrom4([4]byte{192, 168, 1, 254})
	benchV4b = tcpip.AddrFrom4([4]byte{192, 168, 1, 254})
	benchV6a = tcpip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0x01, 0, 0, 0, 0, 0xab, 0xcd})
	benchV6b = tcpip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0x01, 0, 0, 0, 0, 0xab, 0xcd})
)

// benchTCPOptions is a SYN-ACK style option block: MSS, SACK-permitted, timestamp, NOP, window scale.
var benchTCPOptions = []byte{2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2, 1, 3, 3, 7}

func benchIPv4Fields() header.IPv4Fields {
	return header.IPv4Fields{
		TOS: 0x10, TotalLength: 1500, ID: 0x1234, Flags: header.IPv4FlagDontFragment,
		TTL: 64, Protocol: uint8(header.TCPProtocolNumber), Checksum: 0,
		SrcAddr: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), DstAddr: tcpip.AddrFrom4([4]byte{10, 0, 0, 2}),
	}
}

func benchTCPFields() header.TCPFields {
	return header.TCPFields{
		SrcPort: 443, DstPort: 51234, SeqNum: 0x01020304, AckNum: 0x0a0b0c0d,
		DataOffset: header.TCPMinimumSize + 20, Flags: header.TCPFlagAck | header.TCPFlagPsh,
		WindowSize: 65535, UrgentPointer: 0,
	}
}

func BenchmarkTcpip(b *testing.B) {
	b.Run("Address/StringV4", func(b *testing.B) {
		for b.Loop() {
			sink += uint64(len(benchV4a.String()))
		}
	})
	b.Run("Address/StringV6", func(b *testing.B) {
		for b.Loop() {
			sink += uint64(len(benchV6a.String()))
		}
	})
	b.Run("Address/Equal", func(b *testing.B) {
		for b.Loop() {
			if benchV6a.Equal(benchV6b) {
				sink++
			}
			if benchV4a.Equal(benchV4b) {
				sink++
			}
		}
	})
	b.Run("Subnet/Contains", func(b *testing.B) {
		s4 := tcpip.AddressWithPrefix{Address: benchV4a, PrefixLen: 20}.Subnet()
		s6 := tcpip.AddressWithPrefix{Address: benchV6a, PrefixLen: 56}.Subnet()
		for b.Loop() {
			if s4.Contains(benchV4b) {
				sink++
			}
			if s6.Contains(benchV6b) {
				sink++
			}
		}
	})
	b.Run("IPv4/Encode", func(b *testing.B) {
		buf := make([]byte, header.IPv4MinimumSize)
		f := benchIPv4Fields()
		for b.Loop() {
			ip := header.IPv4(buf)
			ip.Encode(&f)
			ip.SetChecksum(^ip.CalculateChecksum())
			sink += uint64(buf[10])
		}
	})
	b.Run("IPv4/Parse", func(b *testing.B) {
		buf := make([]byte, 1500)
		f := benchIPv4Fields()
		ip := header.IPv4(buf)
		ip.Encode(&f)
		ip.SetChecksum(^ip.CalculateChecksum())
		for b.Loop() {
			ip := header.IPv4(buf)
			if ip.IsValid(len(buf)) && ip.IsChecksumValid() {
				src, dst := ip.SourceAddress(), ip.DestinationAddress()
				sink += uint64(ip.TotalLength()) + uint64(ip.TTL()) + uint64(ip.Protocol()) + uint64(ip.ID()) + uint64(src.Len()) + uint64(dst.Len())
			}
		}
	})
	b.Run("TCP/Encode", func(b *testing.B) {
		buf := make([]byte, header.TCPMinimumSize+len(benchTCPOptions))
		f := benchTCPFields()
		for b.Loop() {
			t := header.TCP(buf)
			t.Encode(&f)
			copy(buf[header.TCPMinimumSize:], benchTCPOptions)
			sink += uint64(buf[13])
		}
	})
	b.Run("TCP/Parse", func(b *testing.B) {
		buf := make([]byte, header.TCPMinimumSize+len(benchTCPOptions))
		f := benchTCPFields()
		header.TCP(buf).Encode(&f)
		copy(buf[header.TCPMinimumSize:], benchTCPOptions)
		for b.Loop() {
			t := header.TCP(buf)
			sink += uint64(t.SourcePort()) + uint64(t.DestinationPort()) + uint64(t.SequenceNumber()) + uint64(t.AckNumber()) +
				uint64(t.DataOffset()) + uint64(t.Flags()) + uint64(t.WindowSize()) + uint64(t.Checksum()) + uint64(len(t.Options()))
		}
	})
	b.Run("TCP/ParseOptions", func(b *testing.B) {
		// Established-segment options: NOP, NOP, timestamp. No SACK blocks, so no allocation.
		opts := []byte{1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2}
		for b.Loop() {
			o := header.ParseTCPOptions(opts)
			sink += uint64(o.TSVal) + uint64(o.TSEcr)
		}
	})
	b.Run("TCP/ParseSynOptions", func(b *testing.B) {
		for b.Loop() {
			o := header.ParseSynOptions(benchTCPOptions, true)
			sink += uint64(o.MSS) + uint64(o.WS) + uint64(o.TSVal)
		}
	})
	b.Run("PseudoHeaderChecksum/v4", func(b *testing.B) {
		for b.Loop() {
			sink += uint64(header.PseudoHeaderChecksum(header.TCPProtocolNumber, benchV4a, benchV4b, 1480))
		}
	})
	b.Run("PseudoHeaderChecksum/v6", func(b *testing.B) {
		for b.Loop() {
			sink += uint64(header.PseudoHeaderChecksum(header.TCPProtocolNumber, benchV6a, benchV6b, 1460))
		}
	})
}
