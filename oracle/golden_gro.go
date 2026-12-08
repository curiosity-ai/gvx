package main

// Golden data for pkg/tcpip/stack/gro: random sequences of IPv4 and IPv6
// segments (TCP flows, options, extension headers, fragments, bad
// checksums, other protocols) go through the real GRO engine. Each line
// records what GRO delivered and its bucket state. The C# replay is
// tests/Gvx.Tests/GroTests.cs.

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"strings"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/checksum"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/stack/gro"
)

// groSink records the packets GRO delivers.
type groSink struct{ n int }

func (d *groSink) DeliverNetworkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) { d.n++ }

func (d *groSink) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

// groRecorder records each delivered packet as text.
type groRecorder struct{ out []string }

func (d *groRecorder) DeliverNetworkPacket(p tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	d.out = append(d.out, fmt.Sprintf("%d:%d:%t:%s", p, pkt.GROSegmentSize, pkt.RXChecksumValidated, tcpHex(pkt.Data().AsRange().ToSlice())))
}

func (d *groRecorder) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

type groSeg struct {
	v6         bool
	src, dst   tcpip.Address
	sport      uint16
	dport      uint16
	seq, ack   uint32
	flags      header.TCPFlags
	payload    int
	tsOpt      uint32
	ttl, tos   uint8
	flowLabel  uint32
	ext        int // IPv6: 0 none, 1 hop-by-hop, 2 destination options, 3 fragment
	frag       bool
	ipOpt      bool
	udp        bool
	badCsum    bool
	dataOffBad bool
}

func groBuild(s *groSeg) []byte {
	thl := header.TCPMinimumSize
	if s.tsOpt != 0 {
		thl += 12
	}
	proto := header.TCPProtocolNumber
	var trans []byte
	if s.udp {
		proto = header.UDPProtocolNumber
		trans = make([]byte, 8+s.payload)
		header.UDP(trans).Encode(&header.UDPFields{SrcPort: s.sport, DstPort: s.dport, Length: uint16(len(trans))})
	} else {
		trans = make([]byte, thl+s.payload)
		header.TCP(trans).Encode(&header.TCPFields{SrcPort: s.sport, DstPort: s.dport, SeqNum: s.seq, AckNum: s.ack, DataOffset: uint8(thl), Flags: s.flags, WindowSize: 5000})
		if s.tsOpt != 0 {
			copy(trans[20:], []byte{1, 1, 8, 10})
			binary.BigEndian.PutUint32(trans[24:], s.tsOpt)
			binary.BigEndian.PutUint32(trans[28:], 77)
		}
	}
	for i := len(trans) - s.payload; i < len(trans); i++ {
		trans[i] = byte(i*7 + int(s.seq))
	}
	csum := ^checksum.Checksum(trans, header.PseudoHeaderChecksum(proto, s.src, s.dst, uint16(len(trans))))
	if s.udp {
		header.UDP(trans).SetChecksum(csum)
	} else {
		header.TCP(trans).SetChecksum(csum)
		if s.dataOffBad {
			trans[12] = 4 << 4
		}
	}
	if s.badCsum {
		trans[len(trans)-1] ^= 0x10
	}
	if s.v6 {
		var ext []byte
		next := uint8(proto)
		switch s.ext {
		case 1, 2:
			ext = []byte{uint8(proto), 0, 1, 4, 0, 0, 0, 0}
			next = []uint8{0, 0, 60}[s.ext]
		case 3:
			ext = []byte{uint8(proto), 0, 0, 0, 0, 0, 0, 9}
			next = 44
		}
		b := make([]byte, header.IPv6MinimumSize+len(ext)+len(trans))
		header.IPv6(b).Encode(&header.IPv6Fields{PayloadLength: uint16(len(ext) + len(trans)), TransportProtocol: tcpip.TransportProtocolNumber(next), HopLimit: s.ttl,
			TrafficClass: s.tos, FlowLabel: s.flowLabel, SrcAddr: s.src, DstAddr: s.dst})
		copy(b[40:], ext)
		copy(b[40+len(ext):], trans)
		return b
	}
	hl := header.IPv4MinimumSize
	if s.ipOpt {
		hl += 4
	}
	b := make([]byte, hl+len(trans))
	b[0] = 0x40 | byte(hl/4)
	b[1] = s.tos
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	binary.BigEndian.PutUint16(b[4:], 9)
	if s.frag {
		binary.BigEndian.PutUint16(b[6:], 0x2000)
	}
	b[8] = s.ttl
	b[9] = uint8(proto)
	copy(b[12:16], s.src.AsSlice())
	copy(b[16:20], s.dst.AsSlice())
	if s.ipOpt {
		copy(b[20:24], []byte{1, 1, 1, 0})
	}
	ip := header.IPv4(b)
	ip.SetChecksum(^ip.CalculateChecksum())
	copy(b[hl:], trans)
	return b
}

// groBenchSegments returns 64 MSS-sized segments of one IPv4 flow.
func groBenchSegments() [][]byte {
	var segs [][]byte
	for i := 0; i < 64; i++ {
		s := groSeg{src: iptV4.remotes[0], dst: iptV4.locals[0], sport: 40000, dport: 80, seq: uint32(1000 + i*1448), ack: 5, flags: header.TCPFlagAck, payload: 1448, ttl: 64}
		segs = append(segs, groBuild(&s))
	}
	return segs
}

func goldenGRO(w *bufio.Writer, r *rand.Rand) {
	type flow struct {
		seg  groSeg
		next uint32
	}
	for sc := 0; sc < 60; sc++ {
		enabled := r.IntN(8) != 0
		var rec groRecorder
		var g gro.GRO
		g.Init(enabled)
		g.Dispatcher = &rec
		fmt.Fprintf(w, "gro %t => ok\n", enabled)
		var flows []*flow
		for i := 0; i < 1+r.IntN(6); i++ {
			v6 := r.IntN(3) == 0
			a := &iptV4
			if v6 {
				a = &iptV6
			}
			f := &flow{seg: groSeg{v6: v6, src: a.remotes[r.IntN(len(a.remotes))], dst: a.locals[r.IntN(2)], sport: uint16(1000 + r.IntN(4)), dport: 80,
				ack: uint32(r.IntN(3)), flags: header.TCPFlagAck, ttl: 64}}
			if r.IntN(3) == 0 {
				f.seg.tsOpt = uint32(1 + r.IntN(3))
			}
			if v6 && r.IntN(3) == 0 {
				f.seg.ext = 1 + r.IntN(2)
			}
			f.next = uint32(r.IntN(1000))
			flows = append(flows, f)
		}
		mss := []int{100, 536, 1448}[r.IntN(3)]
		for k := 0; k < 40; k++ {
			if r.IntN(10) == 0 {
				g.Flush()
				fmt.Fprintf(w, "flush => %s %s\n", groOut(&rec), groState(&g))
				continue
			}
			f := flows[r.IntN(len(flows))]
			s := f.seg
			s.seq = f.next
			s.payload = mss
			switch x := r.IntN(30); {
			case x < 3:
				s.payload = r.IntN(mss)
			case x < 5:
				s.flags |= []header.TCPFlags{header.TCPFlagPsh, header.TCPFlagFin, header.TCPFlagSyn, header.TCPFlagRst, header.TCPFlagUrg, header.TCPFlagCwr, header.TCPFlagEce}[r.IntN(7)]
			case x < 6:
				s.seq += 7
			case x < 7:
				s.ack++
			case x < 8:
				s.ttl = 63
			case x < 9:
				s.tos = 4
			case x < 10:
				s.flowLabel = 5
			case x < 11:
				s.tsOpt++
			case x < 12:
				s.badCsum = true
			case x < 13:
				s.frag = true
			case x < 14:
				s.ipOpt = true
			case x < 15:
				s.udp = true
			case x < 16:
				if s.v6 {
					s.ext = 3
				}
			case x < 17:
				s.dataOffBad = true
			case x < 18:
				s.payload = 0
			case x < 19:
				s.payload = 20000
			}
			b := groBuild(&s)
			rx := r.IntN(4) == 0
			// A prefix of the bytes in a first view, the rest in a second.
			// The first view holds every header: when GRO must merge views
			// to read the headers, Go keeps a header slice into a chunk that
			// goes back to the pool and is reused (see "Upstream Defects" in
			// docs/port/divergences.md).
			split := len(b)
			if r.IntN(4) == 0 {
				split = min(len(b), []int{80, 100, 300}[r.IntN(3)])
			}
			buf := buffer.MakeWithData(b[:split])
			if split < len(b) {
				buf.Append(buffer.NewViewWithData(b[split:]))
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buf})
			netProto := iptNetProtoNum(s.v6)
			if r.IntN(15) == 0 {
				netProto = 0x0806
			}
			pkt.NetworkProtocolNumber = netProto
			pkt.RXChecksumValidated = rx
			g.Enqueue(pkt)
			pkt.DecRef()
			if !s.badCsum && !s.udp && s.payload != 0 {
				f.next = s.seq + uint32(s.payload)
			}
			fmt.Fprintf(w, "enq %d %t %d %s => %s %s\n", netProto, rx, split, tcpHex(b), groOut(&rec), groState(&g))
		}
		g.Flush()
		fmt.Fprintf(w, "flush => %s %s\n", groOut(&rec), groState(&g))
	}
}

func groOut(rec *groRecorder) string {
	if len(rec.out) == 0 {
		return "-"
	}
	s := strings.Join(rec.out, ",")
	rec.out = nil
	return s
}

func groState(g *gro.GRO) string {
	return strings.ReplaceAll(strings.ReplaceAll(g.String(), " ", "_"), "\n", "|")
}
