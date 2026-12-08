package main

// Golden data for pkg/tcpip/link/fdbased. Each scenario builds a real Go
// endpoint over socketpairs (and pipes), writes random packets through it and
// records the frames the peers read, then queues random frames at a peer,
// attaches a recording dispatcher, and records every delivered packet. The
// frames are all queued before the dispatcher starts, and a sentinel frame
// ends each read phase, so batching and GRO merges do not depend on timing.
// tests/Gvx.Tests/FdbasedTests.cs replays the scenarios.
//
//	ep <mode> <eth> <gso> <gro> <rxcsum> <nfds> <pipe> <maxhdr> <mtu> <addr> => <props>
//	w <pkt;pkt;...> => <n> <err> | <fd0 frames> | <fd1 frames> ...
//	r <frame,frame,...> <sentinel> => <attached> <deliveries> | <closed errors> | <attached>
//	inj <frame> => <result>
//	new <case> => <error>
//
// Packets are hash.proto.gsotype.csum.csumoff.mss.l3len.nethdr.payload; frames
// and payloads are hex.

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/fdbased"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

func init() {
	fdlSteps = append(fdlSteps, struct {
		file string
		fn   func(w *bufio.Writer, r *rand.Rand)
	}{"fdbased.txt", fdlFdbased})
}

// fdlRec records deliveries; done reports when the sentinel arrives.
type fdlRec struct {
	mu   sync.Mutex
	out  []string
	done chan struct{}
	once sync.Once
}

var fdlSentinelPayload = []byte{0xfd, 0x1d, 0xfd, 0x1d}

func (d *fdlRec) DeliverNetworkPacket(proto tcpip.NetworkProtocolNumber, p *stack.PacketBuffer) {
	data := p.Data().AsRange().ToSlice()
	d.mu.Lock()
	d.out = append(d.out, fmt.Sprintf("N%d/%s/%d/%t", proto, lnkPkt(p), p.GROSegmentSize, p.RXChecksumValidated))
	d.mu.Unlock()
	if len(data) >= 4 && string(data[len(data)-4:]) == string(fdlSentinelPayload) {
		d.once.Do(func() { close(d.done) })
	}
}

func (d *fdlRec) DeliverLinkPacket(proto tcpip.NetworkProtocolNumber, p *stack.PacketBuffer) {
	d.mu.Lock()
	d.out = append(d.out, fmt.Sprintf("L%d/%s", proto, lnkPkt(p)))
	d.mu.Unlock()
}

// fdlSentinel is a frame every configuration delivers: UDP over IPv4, behind
// an ethernet header to the broadcast address when the link has one.
func fdlSentinel(eth, vnet bool) []byte {
	udp := make([]byte, 8+len(fdlSentinelPayload))
	header.UDP(udp).Encode(&header.UDPFields{SrcPort: 9, DstPort: 9, Length: uint16(len(udp))})
	copy(udp[8:], fdlSentinelPayload)
	f := lnkIPv4(tcpip.AddrFrom4([4]byte{10, 0, 0, 9}), tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), 17, 1, 0, 0, udp)
	if eth {
		e := make([]byte, header.EthernetMinimumSize)
		header.Ethernet(e).Encode(&header.EthernetFields{SrcAddr: lnkMACs[1], DstAddr: header.EthernetBroadcastAddress, Type: header.IPv4ProtocolNumber})
		f = append(e, f...)
	}
	if vnet {
		f = append(make([]byte, 10), f...)
	}
	return f
}

// fdlReadPeer reads every queued frame of a non-blocking descriptor.
func fdlReadPeer(fd int, stream bool) string {
	var out []string
	buf := make([]byte, 70000)
	var all []byte
	for {
		n, err := unix.Read(fd, buf)
		if err != nil || n <= 0 {
			break
		}
		if stream {
			all = append(all, buf[:n]...)
		} else {
			out = append(out, tcpHex(buf[:n]))
		}
	}
	if stream {
		return tcpHex(all)
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, ",")
}

// fdlInboundFrame builds a random inbound frame for the link shape.
func fdlInboundFrame(r *rand.Rand, eth bool, addr tcpip.LinkAddress, seg *groSeg) []byte {
	var f []byte
	switch k := r.IntN(10); {
	case k < 5 && seg != nil:
		f = groBuild(seg)
	case k < 7:
		v4 := []tcpip.Address{tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), tcpip.AddrFrom4([4]byte{10, 0, 0, 1})}
		f = lnkIPv4(v4[0], v4[1], []uint8{6, 17, 1}[r.IntN(3)], uint16(r.IntN(65536)), []uint8{0, 0, 1, 2}[r.IntN(4)], uint16(r.IntN(3))*8, rbytes(r, 4+r.IntN(40)))
	case k < 9:
		v6 := []tcpip.Address{iptV6Addr(0xfd00, 2), iptV6Addr(0xfd00, 1)}
		ext := []byte(nil)
		next := []uint8{6, 17}[r.IntN(2)]
		switch r.IntN(4) {
		case 1:
			ext = []byte{next, 0, 1, 4, 0, 0, 0, 0}
			next = 0
		case 2:
			ext = []byte{next, 0, 0, byte(r.IntN(2)), 0, 0, 0, 9}
			next = 44
		}
		f = lnkIPv6(v6[0], v6[1], next, ext, rbytes(r, 4+r.IntN(40)))
	default:
		f = rbytes(r, r.IntN(30))
	}
	if eth {
		e := make([]byte, header.EthernetMinimumSize)
		dst := []tcpip.LinkAddress{addr, addr, lnkMACs[2], lnkMACs[3], lnkMACs[1]}[r.IntN(5)]
		typ := header.IPv4ProtocolNumber
		if len(f) > 0 && f[0]>>4 == 6 {
			typ = header.IPv6ProtocolNumber
		}
		if r.IntN(8) == 0 {
			typ = header.ARPProtocolNumber
		}
		header.Ethernet(e).Encode(&header.EthernetFields{SrcAddr: lnkMACs[1], DstAddr: dst, Type: typ})
		f = append(e, f...)
		if r.IntN(12) == 0 {
			f = f[:r.IntN(len(f))]
		}
	}
	return f
}

func fdlFdbased(w *bufio.Writer, r *rand.Rand) {
	// Option and descriptor errors from New.
	fdlNewErrors(w)

	for run := 0; run < 64; run++ {
		mode := fdbased.PacketDispatchMode(r.IntN(2))
		eth := r.IntN(3) != 0
		gso := r.IntN(3) // 0 none, 1 host, 2 gvisor
		gro := r.IntN(2) == 1
		rxcsum := r.IntN(2) == 1
		nfds := 1 + r.IntN(2)
		withPipe := r.IntN(5) == 0
		maxhdr := []int{0, 0, 0, 16, 200}[r.IntN(5)]
		mtu := uint32(1280 + r.IntN(400))
		addr := lnkMACs[0]
		if r.IntN(4) == 0 {
			addr = ""
		}
		fdlScenario(w, r, mode, eth, gso, gro, rxcsum, nfds, withPipe, maxhdr, mtu, addr)
	}

	fdlClosedPeer(w)

	// Injectable endpoints.
	for i := 0; i < 4; i++ {
		fds := fdlSocketpair()
		unix.SetNonblock(fds[1], true)
		e, err := fdbased.NewInjectable(fds[0], 1500, stack.CapabilityResolutionRequired)
		if err != nil {
			panic(err)
		}
		rec := &fdlRec{done: make(chan struct{})}
		e.Attach(rec)
		frame := rbytes(r, 1+r.IntN(30))
		e.InjectInbound(header.IPv4ProtocolNumber, lnkInbound(frame))
		werr := e.InjectOutbound(tcpip.Address{}, buffer.NewViewWithData(frame))
		fmt.Fprintf(w, "inj %s => %s %s %t %s | %s\n", tcpHex(frame), lnkProps(e), strings.Join(rec.out, ","), e.IsAttached(), lnkErr(werr), fdlReadPeer(fds[1], false))
		unix.Close(fds[0])
		unix.Close(fds[1])
	}
}

// fdlClosedPeer writes to a socket and to a pipe whose peers are gone.
func fdlClosedPeer(w *bufio.Writer) {
	sp := fdlSocketpair()
	var pp [2]int
	if err := unix.Pipe2(pp[:], 0); err != nil {
		panic(err)
	}
	unix.Close(sp[1])
	unix.Close(pp[0])
	for i, fd := range []int{sp[0], pp[1]} {
		ep, err := fdbased.New(&fdbased.Options{FDs: []int{fd}, MTU: 1500, ProcessorsPerChannel: 1})
		if err != nil {
			panic(err)
		}
		pkts := []*stack.PacketBuffer{
			lnkNewPkt(header.IPv4ProtocolNumber, []byte{1, 2, 3}, "", "", tcpip.Address{}),
			lnkNewPkt(header.IPv4ProtocolNumber, []byte{4, 5}, "", "", tcpip.Address{}),
		}
		fmt.Fprintf(w, "wclosed %d => %s\n", i, lnkWrite(ep, pkts))
		ep.Close()
		unix.Close(fd)
	}
}

func fdlSocketpair() [2]int {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
	if err != nil {
		panic(err)
	}
	return fds
}

func fdlNewErrors(w *bufio.Writer) {
	try := func(name string, opts *fdbased.Options) {
		_, err := fdbased.New(opts)
		fmt.Fprintf(w, "new %s => %v\n", name, err)
	}
	try("empty", &fdbased.Options{MTU: 1500})
	fds := fdlSocketpair()
	try("neghdr", &fdbased.Options{FDs: []int{fds[0]}, MaxSyscallHeaderBytes: -1})
	try("badfd", &fdbased.Options{FDs: []int{-1}})
	try("preconf", &fdbased.Options{FDs: []int{fds[0]}, PreConfigured: true, ProcessorsPerChannel: 1})
	try("badmode", &fdbased.Options{FDs: []int{fds[0]}, PacketDispatchMode: 7, ProcessorsPerChannel: 1})
	unix.Close(fds[0])
	unix.Close(fds[1])
}

func fdlScenario(w *bufio.Writer, r *rand.Rand, mode fdbased.PacketDispatchMode, eth bool, gso int, gro, rxcsum bool, nfds int, withPipe bool, maxhdr int, mtu uint32, addr tcpip.LinkAddress) {
	var epFDs, peers []int
	var stream []bool
	for i := 0; i < nfds; i++ {
		fds := fdlSocketpair()
		unix.SetNonblock(fds[1], true)
		epFDs = append(epFDs, fds[0])
		peers = append(peers, fds[1])
		stream = append(stream, false)
	}
	if withPipe {
		var p [2]int
		if err := unix.Pipe2(p[:], unix.O_NONBLOCK); err != nil {
			panic(err)
		}
		epFDs = append(epFDs, p[1])
		peers = append(peers, p[0])
		stream = append(stream, true)
	}
	defer func() {
		for i := range epFDs {
			unix.Close(epFDs[i])
			unix.Close(peers[i])
		}
	}()

	var closedMu sync.Mutex
	var closed []string
	opts := &fdbased.Options{
		FDs:                   epFDs,
		MTU:                   mtu,
		EthernetHeader:        eth,
		Address:               addr,
		GSOMaxSize:            []uint32{0, 65536, 32768}[gso],
		GVisorGSOEnabled:      gso == 2,
		PacketDispatchMode:    mode,
		TXChecksumOffload:     rxcsum,
		RXChecksumOffload:     rxcsum,
		MaxSyscallHeaderBytes: maxhdr,
		GRO:                   gro,
		ProcessorsPerChannel:  1,
		ClosedFunc: func(err tcpip.Error) {
			closedMu.Lock()
			closed = append(closed, lnkErr(err))
			closedMu.Unlock()
		},
	}
	ep, err := fdbased.New(opts)
	if err != nil {
		panic(err)
	}
	defer ep.Close()
	fmt.Fprintf(w, "ep %d %t %d %t %t %d %t %d %d %s => %s\n", mode, eth, gso, gro, rxcsum, nfds, withPipe, maxhdr, mtu, tcpHex([]byte(addr)), lnkProps(ep))

	// Write phase.
	for k := 0; k < 3; k++ {
		var specs []string
		var pkts []*stack.PacketBuffer
		n := 1 + r.IntN(6)
		if r.IntN(15) == 0 {
			n = 50 + r.IntN(10)
		}
		for i := 0; i < n; i++ {
			proto := []tcpip.NetworkProtocolNumber{header.IPv4ProtocolNumber, header.IPv6ProtocolNumber, header.ARPProtocolNumber}[r.IntN(3)]
			nethdr := rbytes(r, []int{0, 20, 40}[r.IntN(3)])
			payload := rbytes(r, 1+r.IntN(200))
			if r.IntN(30) == 0 {
				payload = rbytes(r, 1500+r.IntN(500))
			}
			hash := r.Uint32()
			var g stack.GSO
			if r.IntN(3) == 0 {
				g = stack.GSO{Type: stack.GSOType(1 + r.IntN(2)), NeedsCsum: r.IntN(2) == 0, CsumOffset: uint16(r.IntN(20)), MSS: uint16(r.IntN(300)), L3HdrLen: uint16(r.IntN(40))}
			}
			p := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: 64, Payload: buffer.MakeWithData(payload)})
			p.NetworkProtocolNumber = proto
			p.EgressRoute.LocalLinkAddress = lnkMACs[0]
			p.EgressRoute.RemoteLinkAddress = lnkMACs[r.IntN(3)]
			if len(nethdr) > 0 {
				copy(p.NetworkHeader().Push(len(nethdr)), nethdr)
			}
			p.Hash = hash
			p.GSOOptions = g
			ep.AddHeader(p)
			pkts = append(pkts, p)
			specs = append(specs, fmt.Sprintf("%d.%d.%d.%t.%d.%d.%d.%s.%s.%s", hash, proto, g.Type, g.NeedsCsum, g.CsumOffset, g.MSS, g.L3HdrLen, tcpHex(nethdr), tcpHex(payload), tcpHex([]byte(p.EgressRoute.RemoteLinkAddress))))
		}
		res := lnkWrite(ep, pkts)
		var outs []string
		for i, p := range peers {
			outs = append(outs, fdlReadPeer(p, stream[i]))
		}
		fmt.Fprintf(w, "w %s => %s | %s\n", strings.Join(specs, ";"), res, strings.Join(outs, " | "))
	}

	// Read phase: one socket, frames queued before the dispatcher starts.
	var frames []string
	vnet := gso == 1
	var seg *groSeg
	if r.IntN(2) == 0 {
		seg = &groSeg{src: tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), dst: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), sport: 1000, dport: 80, seq: r.Uint32(), ack: 5, flags: header.TCPFlagAck, payload: 100, ttl: 64}
		if r.IntN(2) == 0 {
			seg.v6 = true
			seg.src, seg.dst = iptV6Addr(0xfd00, 2), iptV6Addr(0xfd00, 1)
		}
	}
	n := 1 + r.IntN(14)
	for i := 0; i < n; i++ {
		f := fdlInboundFrame(r, eth, addr, seg)
		if seg != nil {
			seg.seq += uint32(seg.payload)
			if r.IntN(5) == 0 {
				seg.payload = 1 + r.IntN(200)
			}
		}
		if vnet {
			h := make([]byte, 10)
			if r.IntN(3) == 0 {
				h[1] = []byte{1, 4, 0x81, 3}[r.IntN(4)]
				h[4], h[5] = byte(r.IntN(256)), byte(r.IntN(6))
			}
			if r.IntN(10) == 0 {
				h = h[:r.IntN(10)]
				f = nil
			}
			f = append(h, f...)
		}
		frames = append(frames, tcpHex(f))
		if len(f) == 0 {
			// A zero-length record ends a readv dispatcher; keep frames non-empty.
			f = []byte{0}
			frames[len(frames)-1] = "00"
		}
		if _, err := unix.Write(peers[0], f); err != nil {
			panic(err)
		}
	}
	sentinel := fdlSentinel(eth, vnet)
	if _, err := unix.Write(peers[0], sentinel); err != nil {
		panic(err)
	}
	rec := &fdlRec{done: make(chan struct{})}
	ep.Attach(rec)
	select {
	case <-rec.done:
	case <-time.After(20 * time.Second):
		panic("fdbased golden: sentinel never arrived")
	}
	attached := ep.IsAttached()
	ep.Attach(nil)
	sort.Strings(closed)
	fmt.Fprintf(w, "r %s %s => %t %s | %s | %t\n", strings.Join(frames, ","), tcpHex(sentinel), attached, strings.Join(rec.out, ","), strings.Join(closed, ","), ep.IsAttached())
}
