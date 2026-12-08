package main

// Golden data for pkg/tcpip/transport/tcp: full connections between two real
// Go stacks. Stack A (10.0.0.1) and stack B (10.0.0.2) each have one link
// whose outgoing packets land in a wire queue. The driver draws operations:
// deliver a queued packet (in order, reordered, dropped, duplicated,
// corrupted, or rewritten into a RST or a shifted segment), advance the
// shared clock, and socket calls on up to eight endpoints (bind, listen,
// connect, accept, write, read, shutdown, close, abort, options, info).
//
// Every operation line carries all of its inputs, so the C# test replays the
// lines without the random source. After each operation the driver waits
// until the TCP processors are idle and records every packet written, every
// waiter event, every probe snapshot (the full sender and receiver state
// after each handled segment), and the state of each endpoint. Scenarios end
// with the stack and endpoint counters.
//
// Determinism: the stacks run with GOMAXPROCS=1, so each has one TCP
// processor, and stack.Pause/Resume is a barrier. tcpClock fires timers in
// time order, then in the order they were armed. Operations that may abort
// a listener's pending connections, which Go visits in map order, sort the
// packets they emit. tests/Gvx.Tests/TcpTests.cs replays the file.
//
// Scenarios 60 and later run the same driver over IPv6 (fd00::1 and fd00::2).
// Their scenario line adds v6=1; the earlier scenarios are unchanged.
//
// dangling.txt holds scripted IPv4 and IPv6 scenarios that close endpoints
// in every state. After every operation it lists the slots whose endpoints
// sit in the dangling endpoint registry (tcpip.GetDanglingEndpoints).

import (
	"bufio"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"math/rand/v2"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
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
	"z.gfire.dev/gvx/pkg/waiter"
)

func init() { registerGolden("tcp", goldenTcp) }

// ---- deterministic clock ----

type tcpTimer struct {
	c      *tcpClock
	f      func()
	at     int64
	seq    uint64
	active bool
}

func (t *tcpTimer) Stop() bool {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	was := t.active
	t.active = false
	return was
}

func (t *tcpTimer) Reset(d time.Duration) {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	t.c.armLocked(t, d)
}

// tcpClock is a manual clock that fires timers in time order and, at equal
// times, in the order they were armed. Timers armed with a non-positive
// duration fire at the next Advance or barrier.
type tcpClock struct {
	mu     sync.Mutex
	now    int64
	seq    uint64
	timers []*tcpTimer
}

func (c *tcpClock) armLocked(t *tcpTimer, d time.Duration) {
	c.seq++
	t.seq = c.seq
	t.at = c.now + int64(d)
	if t.at < c.now {
		t.at = c.now
	}
	if !t.active {
		t.active = true
		c.timers = append(c.timers, t)
	}
}

func (c *tcpClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return time.Unix(0, c.now) }

func (c *tcpClock) NowMonotonic() tcpip.MonotonicTime {
	c.mu.Lock()
	defer c.mu.Unlock()
	var mt tcpip.MonotonicTime
	return mt.Add(time.Duration(c.now))
}

func (c *tcpClock) AfterFunc(d time.Duration, f func()) tcpip.Timer {
	t := &tcpTimer{c: c, f: f}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.armLocked(t, d)
	return t
}

// next removes and returns the first active timer due by until.
func (c *tcpClock) next(until int64) *tcpTimer {
	c.mu.Lock()
	defer c.mu.Unlock()
	var best *tcpTimer
	kept := c.timers[:0]
	for _, t := range c.timers {
		if !t.active {
			continue
		}
		kept = append(kept, t)
		if t.at <= until && (best == nil || t.at < best.at || (t.at == best.at && t.seq < best.seq)) {
			best = t
		}
	}
	c.timers = kept
	if best != nil {
		best.active = false
		if best.at > c.now {
			c.now = best.at
		}
	}
	return best
}

// advance fires due timers up to now+d, calling settle after each.
func (c *tcpClock) advance(d int64, settle func()) {
	c.mu.Lock()
	until := c.now + d
	c.mu.Unlock()
	for {
		t := c.next(until)
		if t == nil {
			break
		}
		t.f()
		settle()
	}
	c.mu.Lock()
	c.now = until
	c.mu.Unlock()
}

// ---- link ----

type tcpLink struct {
	disp stack.NetworkDispatcher
	mtu  uint32
	out  func([]byte)
}

func (l *tcpLink) MTU() uint32                                { return l.mtu }
func (l *tcpLink) SetMTU(m uint32)                            { l.mtu = m }
func (*tcpLink) MaxHeaderLength() uint16                      { return 0 }
func (*tcpLink) LinkAddress() tcpip.LinkAddress               { return "" }
func (*tcpLink) SetLinkAddress(tcpip.LinkAddress)             {}
func (*tcpLink) Capabilities() stack.LinkEndpointCapabilities { return 0 }
func (l *tcpLink) Attach(d stack.NetworkDispatcher)           { l.disp = d }
func (l *tcpLink) IsAttached() bool                           { return l.disp != nil }
func (*tcpLink) Wait()                                        {}
func (*tcpLink) ARPHardwareType() header.ARPHardwareType      { return header.ARPHardwareNone }
func (*tcpLink) AddHeader(*stack.PacketBuffer)                {}
func (*tcpLink) ParseHeader(*stack.PacketBuffer) bool         { return true }
func (*tcpLink) Close()                                       {}
func (*tcpLink) SetOnCloseAction(func())                      {}
func (l *tcpLink) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	for _, p := range pkts.AsSlice() {
		v := p.ToView()
		l.out(append([]byte(nil), v.AsSlice()...))
		v.Release()
	}
	return pkts.Len(), nil
}

// ---- formatting ----

func tcpFnv(b []byte) uint32 {
	h := fnv.New32a()
	h.Write(b)
	return h.Sum32()
}

// tcpIHL returns the length of the IP header of a wire packet.
func tcpIHL(b []byte) int {
	if b[0]>>4 == 6 {
		return header.IPv6MinimumSize
	}
	return int(b[0]&0xf) * 4
}

// tcpPkt formats a wire packet: the IP and TCP headers in hex, then the
// payload length and its FNV-1a hash.
func tcpPkt(b []byte) string {
	ihl := tcpIHL(b)
	if len(b) < ihl+header.TCPMinimumSize {
		return fmt.Sprintf("short:%x", b)
	}
	thl := int(b[ihl+12]>>4) * 4
	end := ihl + thl
	if end > len(b) {
		end = len(b)
	}
	return fmt.Sprintf("%x/%d/%08x", b[:end], len(b)-end, tcpFnv(b[end:]))
}

func tcpF64(f float64) string { return fmt.Sprintf("%x", math.Float64bits(f)) }

func tcpMono(t tcpip.MonotonicTime) int64 { return t.Sub(tcpip.MonotonicTime{}).Nanoseconds() }

func tcpBlocks(b []header.SACKBlock) string {
	if b == nil {
		return "nil"
	}
	var s []string
	for _, x := range b {
		s = append(s, fmt.Sprintf("%d-%d", x.Start, x.End))
	}
	return "[" + strings.Join(s, ",") + "]"
}

func tcpProbeLine(side string, s *tcp.TCPEndpointState) string {
	sn := &s.Sender
	fr := &sn.FastRecovery
	rk := &sn.RACKState
	cu := &sn.Cubic
	rc := &s.Receiver
	rb := &s.RcvBufState
	ap := &rb.RcvAutoParams
	sb := &s.SndBufState
	return fmt.Sprintf(" probe %s %d>%d seg=%d ts=%t/%t/%d snd=%d/%d/%d/%d/%d/%d/%d/%d/%d/%d/%d/%d/%t/%d/%d/%d/%t/%d/%d fr=%t/%d/%d/%d/%d/%d rack=%d/%d/%d/%d/%t/%t/%d/%d/%d/%d cubic=%s/%s/%d/%d/%s/%s/%s/%s/%s/%s/%d/%d/%d/%d/%d/%d rts=%d/%t rcv=%d/%d/%d/%d rb=%d/%t/%d/%d/%d/%d/%d/%d/%d/%d/%t sb=%d/%d/%t/%d/%d/%d sack=%s/%s/%d",
		side, s.ID.LocalPort, s.ID.RemotePort, tcpMono(s.SegTime), s.SendTSOk, s.SACKPermitted, s.RecentTS,
		tcpMono(sn.LastSendTime), sn.DupAckCount, sn.SndCwnd, sn.Ssthresh, sn.SndCAAckCount, sn.Outstanding, sn.SackedOut, sn.SndWnd, sn.SndUna, sn.SndNxt,
		sn.RTTMeasureSeqNum, tcpMono(sn.RTTMeasureTime), sn.Closed, sn.RTO, sn.RTTState.SRTT, sn.RTTState.RTTVar, sn.RTTState.SRTTInited, sn.MaxPayloadSize, sn.SndWndScale,
		fr.Active, fr.First, fr.Last, fr.MaxCwnd, fr.HighRxt, fr.RescueRxt,
		tcpMono(rk.XmitTime), rk.EndSequence, rk.FACK, rk.RTT, rk.Reord, rk.DSACKSeen, rk.ReoWnd, rk.ReoWndIncr, rk.ReoWndPersist, rk.RTTSeq,
		tcpF64(cu.WLastMax), tcpF64(cu.WMax), tcpMono(cu.T), cu.TimeSinceLastCongestion, tcpF64(cu.C), tcpF64(cu.K), tcpF64(cu.Beta), tcpF64(cu.WC), tcpF64(cu.WEst),
		fmt.Sprint(cu.EndSeq), cu.CurrRTT, cu.LastRTT, cu.SampleCount, tcpMono(cu.LastAck), tcpMono(cu.RoundStart), sn.MaxSentAck,
		sn.RetransmitTS, sn.SpuriousRecovery,
		rc.RcvNxt, rc.RcvAcc, rc.RcvWndScale, rc.PendingBufUsed,
		rb.RcvBufUsed, rb.RcvClosed, tcpMono(ap.MeasureTime), ap.CopiedBytes, ap.PrevCopiedBytes, ap.RcvBufSize, ap.RTT, ap.RTTVar, ap.RTTMeasureSeqNumber, tcpMono(ap.RTTMeasureTime), ap.Disabled,
		sb.SndBufSize, sb.SndBufUsed, sb.SndClosed, sb.PacketTooBigCount, sb.SndMTU, sb.AutoTuneSndBufDisabled.Load(),
		tcpBlocks(s.SACK.Blocks), tcpBlocks(s.SACK.ReceivedBlocks), s.SACK.MaxSACKED)
}

// tcpStatValues lists every StatCounter of a stats struct in field order.
func tcpStatValues(v reflect.Value) string {
	var out []string
	var walk func(v reflect.Value)
	walk = func(v reflect.Value) {
		for i := 0; i < v.NumField(); i++ {
			f := v.Field(i)
			switch {
			case f.Type() == reflect.TypeOf((*tcpip.StatCounter)(nil)):
				out = append(out, fmt.Sprint(f.Interface().(*tcpip.StatCounter).Value()))
			case f.Type() == reflect.TypeOf(tcpip.StatCounter{}):
				out = append(out, fmt.Sprint(f.Addr().Interface().(*tcpip.StatCounter).Value()))
			case f.Kind() == reflect.Struct:
				walk(f)
			}
		}
	}
	walk(v)
	return strings.Join(out, "/")
}

// ---- payloads ----

type tcpPayload struct {
	n, off int
	seed   byte
}

func (p *tcpPayload) Len() int { return p.n - p.off }
func (p *tcpPayload) Read(b []byte) (int, error) {
	if p.off >= p.n {
		return 0, io.EOF
	}
	k := 0
	for k < len(b) && p.off < p.n {
		b[k] = byte(p.off*7) + p.seed
		k++
		p.off++
	}
	return k, nil
}

// ---- driver ----

var (
	tcpAddrA = tcpip.AddrFrom4([4]byte{10, 0, 0, 1})
	tcpAddrB = tcpip.AddrFrom4([4]byte{10, 0, 0, 2})

	tcpAddr6A = tcpip.AddrFrom16([16]byte{0: 0xfd, 15: 1})
	tcpAddr6B = tcpip.AddrFrom16([16]byte{0: 0xfd, 15: 2})
)

// tcpAddrs returns the addresses of stacks A and B.
func (t *tcpWorld) tcpAddrs() [2]tcpip.Address {
	if t.v6 {
		return [2]tcpip.Address{tcpAddr6A, tcpAddr6B}
	}
	return [2]tcpip.Address{tcpAddrA, tcpAddrB}
}

// tcpNetProto returns the network protocol of the scenario.
func (t *tcpWorld) tcpNetProto() tcpip.NetworkProtocolNumber {
	if t.v6 {
		return ipv6.ProtocolNumber
	}
	return ipv4.ProtocolNumber
}

type tcpSlot struct {
	ep   tcpip.Endpoint
	wq   *waiter.Queue
	side int
	e    *waiter.Entry
}

type tcpWorld struct {
	w                       *bufio.Writer
	r                       *rand.Rand
	clock                   *tcpClock
	stacks                  [2]*stack.Stack
	links                   [2]*tcpLink
	wire                    [2][][]byte
	slots                   [8]*tcpSlot
	log                     []string
	logMu                   sync.Mutex
	sort                    bool
	loss, reorder, readRate int
	bulk                    bool
	v6                      bool
	dangle                  bool

	// Forwarder state: the requests handed to the handler, a mirror of the
	// forwarder's in-flight set, and endpoints still in CreateEndpoint.
	fwd        *tcp.Forwarder
	fwdCh      chan *tcp.ForwarderRequest
	fwdMax     int
	fwdPending []*tcp.ForwarderRequest
	fwdMirror  map[stack.TransportEndpointID]bool
	creates    []*tcpCreate
	corrupt    bool
}

func (t *tcpWorld) add(s string) {
	t.logMu.Lock()
	t.log = append(t.log, s)
	t.logMu.Unlock()
}

// settle waits until both stacks' TCP processors are idle.
func (t *tcpWorld) settle() {
	for _, s := range t.stacks {
		s.Pause()
		s.Resume()
	}
}

// barrier settles the stacks and fires timers armed to fire now.
func (t *tcpWorld) barrier() {
	t.settle()
	t.clock.advance(0, t.settle)
}

var tcpSides = []string{"A", "B"}

func (t *tcpWorld) newStack(side int, cfg map[string]int) {
	probe := func(s *tcp.TCPEndpointState) { t.add(tcpProbeLine(tcpSides[side], s)) }
	cc := []string{"reno", "cubic"}[cfg["cc"+tcpSides[side]]]
	netProto := stack.NetworkProtocolFactory(ipv4.NewProtocol)
	prefix := 24
	if t.v6 {
		netProto = ipv6.NewProtocol
		prefix = 64
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{netProto},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocolProbe(probe)},
		Clock:              t.clock,
		RandSource:         &splitMixSource{s: uint64(cfg["seed"]*2 + side)},
		SecureRNG:          &ip4Reader{s: splitMixSource{s: uint64(cfg["seed"]*2+side) + 1000}},
	})
	link := &tcpLink{mtu: uint32(cfg["mtu"]), out: func(b []byte) {
		t.logMu.Lock()
		t.wire[side] = append(t.wire[side], b)
		t.log = append(t.log, fmt.Sprintf(" pkt %s %s", tcpSides[side], tcpPkt(b)))
		t.logMu.Unlock()
	}}
	if err := s.CreateNIC(1, link); err != nil {
		panic(err)
	}
	addr := t.tcpAddrs()[side]
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: t.tcpNetProto(), AddressWithPrefix: tcpip.AddressWithPrefix{Address: addr, PrefixLen: prefix}}, stack.AddressProperties{}); err != nil {
		panic(err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: tcpip.AddressWithPrefix{Address: addr, PrefixLen: prefix}.Subnet(), NIC: 1}})
	opts := []tcpip.SettableTransportProtocolOption{
		tcpOpt(tcpip.TCPSACKEnabled(cfg["sack"+tcpSides[side]] != 0)),
		tcpOpt(tcpip.TCPRecovery(cfg["rack"+tcpSides[side]])),
		tcpOpt(tcpip.TCPDelayedACKEnabled(cfg["dack"+tcpSides[side]] != 0)),
		tcpOpt(tcpip.TCPModerateReceiveBufferOption(cfg["mod"+tcpSides[side]] != 0)),
		tcpOpt(tcpip.TCPAlwaysUseSynCookies(cfg["cookie"+tcpSides[side]] != 0)),
		tcpOpt(tcpip.TCPTimeWaitTimeoutOption(time.Duration(cfg["tw"]) * time.Millisecond)),
		tcpOpt(tcpip.CongestionControlOption(cc)),
		tcpOpt(tcpip.TCPDelayEnabled(cfg["nagle"+tcpSides[side]] != 0)),
	}
	if cfg["buf"] != 0 {
		opts = append(opts, &tcpip.TCPReceiveBufferSizeRangeOption{Min: 4096, Default: cfg["buf"], Max: 4 << 20},
			&tcpip.TCPSendBufferSizeRangeOption{Min: 4096, Default: cfg["buf"], Max: 4 << 20})
	}
	for _, o := range opts {
		if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, o); err != nil {
			panic(fmt.Sprintf("%T: %v", o, err))
		}
	}
	t.stacks[side] = s
	t.links[side] = link
}

func tcpOpt[T any](v T) tcpip.SettableTransportProtocolOption {
	return any(&v).(tcpip.SettableTransportProtocolOption)
}

func (t *tcpWorld) states() string {
	var b []string
	for i, sl := range t.slots {
		if sl != nil && sl.ep != nil {
			b = append(b, fmt.Sprintf("%d:%s", i, tcp.EndpointState(sl.ep.State())))
		}
	}
	return " st " + strings.Join(b, " ")
}

func (t *tcpWorld) newSlot(i, side int, ep tcpip.Endpoint, wq *waiter.Queue) {
	sl := &tcpSlot{ep: ep, wq: wq, side: side}
	e := waiter.NewFunctionEntry(waiter.EventMask(0xffff), func(m waiter.EventMask) {
		t.add(fmt.Sprintf(" ev %d %x", i, uint64(m)))
	})
	sl.e = &e
	wq.EventRegister(&e)
	t.slots[i] = sl
}

// tcpCreate is a ForwarderRequest.CreateEndpoint call in progress.
type tcpCreate struct {
	slot     int
	req      *tcp.ForwarderRequest
	wq       *waiter.Queue
	done     chan struct{}
	ep       tcpip.Endpoint
	err      tcpip.Error
	notified bool
}

// fwdHandle wraps Forwarder.HandlePacket. It predicts whether the forwarder
// starts the handler, as the forwarder decides, and then waits for it.
func (t *tcpWorld) fwdHandle(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
	h := header.TCP(pkt.TransportHeader().Slice())
	f := h.Flags()
	spawn := !t.corrupt && f.Contains(header.TCPFlagSyn) && !f.Contains(header.TCPFlagAck) && !t.fwdMirror[id] && len(t.fwdMirror) < t.fwdMax
	ok := t.fwd.HandlePacket(id, pkt)
	if spawn {
		t.fwdMirror[id] = true
		req := <-t.fwdCh
		t.fwdPending = append(t.fwdPending, req)
		t.add(fmt.Sprintf(" fwdreq %d>%d", req.ID().RemotePort, req.ID().LocalPort))
	}
	return ok
}

// finishCreates collects CreateEndpoint calls whose queue was notified.
func (t *tcpWorld) finishCreates(all bool) {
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
		t.add(fmt.Sprintf(" fwdep %d %s", c.slot, coreErr(c.err)))
		if c.err == nil {
			t.slots[c.slot] = &tcpSlot{ep: c.ep, wq: c.wq, side: 1}
		} else {
			t.slots[c.slot] = nil
		}
		id := c.req.ID()
		c.req.Complete(false)
		delete(t.fwdMirror, id)
	}
	t.creates = kept
}

// fwdOp acts on the oldest pending forwarder request.
func (t *tcpWorld) fwdOp(action string, slot int) string {
	if len(t.fwdPending) == 0 {
		return "none"
	}
	req := t.fwdPending[0]
	t.fwdPending = t.fwdPending[1:]
	switch action {
	case "reset", "drop":
		id := req.ID()
		req.Complete(action == "reset")
		delete(t.fwdMirror, id)
		return "ok"
	}
	c := &tcpCreate{slot: slot, req: req, wq: &waiter.Queue{}, done: make(chan struct{})}
	e := waiter.NewFunctionEntry(waiter.EventMask(0xffff), func(m waiter.EventMask) {
		t.logMu.Lock()
		c.notified = true
		t.log = append(t.log, fmt.Sprintf(" ev %d %x", slot, uint64(m)))
		t.logMu.Unlock()
	})
	c.wq.EventRegister(&e)
	// Reserve the slot with a placeholder until the call returns.
	t.slots[slot] = &tcpSlot{side: -1}
	t.logMu.Lock()
	before := len(t.wire[1])
	t.logMu.Unlock()
	go func() {
		c.ep, c.err = req.CreateEndpoint(c.wq)
		close(c.done)
	}()
	// Wait until the call fails or the SYN-ACK is out and it waits.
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
		n := len(t.wire[1])
		t.logMu.Unlock()
		if n > before {
			t.creates = append(t.creates, c)
			return "started"
		}
		time.Sleep(time.Millisecond)
	}
}

// run executes one operation line and records its result and effects.
func (t *tcpWorld) run(op string) {
	fmt.Fprintf(t.w, "op %s\n", op)
	t.log = t.log[:0]
	t.sort = false
	res := t.exec(strings.Fields(op))
	t.barrier()
	t.finishCreates(false)
	t.logMu.Lock()
	lines := append([]string(nil), t.log...)
	t.logMu.Unlock()
	if t.sort {
		sort.Strings(lines)
	}
	fmt.Fprintf(t.w, " = %s\n", res)
	for _, l := range lines {
		fmt.Fprintln(t.w, l)
	}
	fmt.Fprintln(t.w, t.states())
	if t.dangle {
		fmt.Fprintln(t.w, t.tcpDangling())
	}
}

// tcpDangling lists the slots whose endpoints are in the dangling registry.
// Other golden steps may leave endpoints there, so only slots are listed.
func (t *tcpWorld) tcpDangling() string {
	set := make(map[tcpip.Endpoint]bool)
	for _, e := range tcpip.GetDanglingEndpoints() {
		set[e] = true
	}
	var b []string
	for i, sl := range t.slots {
		if sl != nil && sl.ep != nil && set[sl.ep] {
			b = append(b, fmt.Sprint(i))
		}
	}
	return " dangling " + strings.Join(b, ",")
}

func tcpAtoi(s string) int {
	var v int
	fmt.Sscan(s, &v)
	return v
}

func (t *tcpWorld) exec(f []string) string {
	slot := func(i int) *tcpSlot { return t.slots[tcpAtoi(f[i])] }
	switch f[0] {
	case "adv":
		t.clock.advance(int64(tcpAtoi(f[1])), t.settle)
		return "ok"
	case "deliver":
		return t.deliver(tcpAtoi(f[1]), tcpAtoi(f[2]), f[3])
	case "new":
		side := tcpAtoi(f[2])
		var wq waiter.Queue
		ep, err := t.stacks[side].NewEndpoint(tcp.ProtocolNumber, t.tcpNetProto(), &wq)
		if err != nil {
			return coreErr(err)
		}
		t.newSlot(tcpAtoi(f[1]), side, ep, &wq)
		return "ok"
	case "bind":
		sl := slot(1)
		addr := t.tcpAddrs()[sl.side]
		if f[3] == "0" {
			addr = tcpip.Address{}
		}
		return coreErr(sl.ep.Bind(tcpip.FullAddress{Addr: addr, Port: uint16(tcpAtoi(f[2]))}))
	case "listen":
		return coreErr(slot(1).ep.Listen(tcpAtoi(f[2])))
	case "connect":
		sl := slot(1)
		peer := t.tcpAddrs()[1-sl.side]
		return coreErr(sl.ep.Connect(tcpip.FullAddress{Addr: peer, Port: uint16(tcpAtoi(f[2]))}))
	case "accept":
		sl := slot(1)
		var addr tcpip.FullAddress
		ep, wq, err := sl.ep.Accept(&addr)
		if err != nil {
			return coreErr(err)
		}
		t.newSlot(tcpAtoi(f[2]), sl.side, ep, wq)
		return fmt.Sprintf("ok %s:%d", addr.Addr, addr.Port)
	case "write":
		sl := slot(1)
		p := &tcpPayload{n: tcpAtoi(f[2]), seed: byte(tcpAtoi(f[3]))}
		n, err := sl.ep.Write(p, tcpip.WriteOptions{Atomic: f[4] == "1"})
		return fmt.Sprintf("%d %s", n, coreErr(err))
	case "read":
		sl := slot(1)
		var buf strings.Builder
		res, err := sl.ep.Read(&tcpip.LimitedWriter{W: &buf, N: int64(tcpAtoi(f[2]))}, tcpip.ReadOptions{Peek: f[3] == "1"})
		return fmt.Sprintf("%d/%d %08x %s", res.Count, res.Total, tcpFnv([]byte(buf.String())), coreErr(err))
	case "shut":
		sl := slot(1)
		t.sort = sl.ep.State() == uint32(tcp.StateListen)
		return coreErr(sl.ep.Shutdown(tcpip.ShutdownFlags(tcpAtoi(f[2]))))
	case "close":
		sl := slot(1)
		t.sort = sl.ep.State() == uint32(tcp.StateListen)
		sl.ep.Close()
		return "ok"
	case "abort":
		sl := slot(1)
		t.sort = sl.ep.State() == uint32(tcp.StateListen)
		sl.ep.Abort()
		return "ok"
	case "rdy":
		return fmt.Sprintf("%x", uint64(slot(1).ep.Readiness(waiter.EventMask(0xffff))))
	case "opt":
		return t.opt(slot(1).ep, f[2], tcpAtoi(f[3]))
	case "info":
		return t.info(slot(1).ep)
	case "fwdinit":
		t.fwdMax = tcpAtoi(f[2])
		t.fwdCh = make(chan *tcp.ForwarderRequest, 1)
		t.fwdMirror = make(map[stack.TransportEndpointID]bool)
		t.fwd = tcp.NewForwarder(t.stacks[1], tcpAtoi(f[1]), t.fwdMax, func(r *tcp.ForwarderRequest) { t.fwdCh <- r })
		t.stacks[1].SetTransportProtocolHandler(tcp.ProtocolNumber, t.fwdHandle)
		return "ok"
	case "fwd":
		return t.fwdOp(f[1], tcpAtoi(f[2]))
	case "err":
		return coreErr(slot(1).ep.LastError())
	}
	panic("unknown op " + f[0])
}

func (t *tcpWorld) opt(ep tcpip.Endpoint, name string, v int) string {
	ops := ep.SocketOptions()
	b := v != 0
	switch name {
	case "delay":
		ops.SetDelayOption(b)
	case "cork":
		ops.SetCorkOption(b)
	case "quickack":
		ops.SetQuickAck(b)
	case "keepalive":
		ops.SetKeepAlive(b)
	case "rcvbuf":
		ops.SetReceiveBufferSize(int64(v), true)
	case "sndbuf":
		ops.SetSendBufferSize(int64(v), true)
	case "linger":
		ops.SetLinger(tcpip.LingerOption{Enabled: v >= 0, Timeout: time.Duration(max(v, 0)) * time.Second})
	case "keepidle":
		o := tcpip.KeepaliveIdleOption(time.Duration(v) * time.Millisecond)
		return coreErr(ep.SetSockOpt(&o))
	case "keepintvl":
		o := tcpip.KeepaliveIntervalOption(time.Duration(v) * time.Millisecond)
		return coreErr(ep.SetSockOpt(&o))
	case "usertimeout":
		o := tcpip.TCPUserTimeoutOption(time.Duration(v) * time.Millisecond)
		return coreErr(ep.SetSockOpt(&o))
	case "lingertimeout":
		o := tcpip.TCPLingerTimeoutOption(time.Duration(v) * time.Millisecond)
		err := ep.SetSockOpt(&o)
		return fmt.Sprintf("%s %d", coreErr(err), time.Duration(o))
	case "deferaccept":
		o := tcpip.TCPDeferAcceptOption(time.Duration(v) * time.Millisecond)
		return coreErr(ep.SetSockOpt(&o))
	case "cc":
		o := tcpip.CongestionControlOption([]string{"reno", "cubic", "vegas"}[v])
		return coreErr(ep.SetSockOpt(&o))
	case "keepcnt":
		return coreErr(ep.SetSockOptInt(tcpip.KeepaliveCountOption, v))
	case "maxseg":
		return coreErr(ep.SetSockOptInt(tcpip.MaxSegOption, v))
	case "clamp":
		return coreErr(ep.SetSockOptInt(tcpip.TCPWindowClampOption, v))
	case "ttl":
		if t.v6 {
			return coreErr(ep.SetSockOptInt(tcpip.IPv6HopLimitOption, v))
		}
		return coreErr(ep.SetSockOptInt(tcpip.IPv4TTLOption, v))
	case "tos":
		if t.v6 {
			return coreErr(ep.SetSockOptInt(tcpip.IPv6TrafficClassOption, v))
		}
		return coreErr(ep.SetSockOptInt(tcpip.IPv4TOSOption, v))
	case "syncnt":
		return coreErr(ep.SetSockOptInt(tcpip.TCPSynCountOption, v))
	case "get":
		var out []string
		opts := []tcpip.SockOptInt{tcpip.KeepaliveCountOption, tcpip.IPv4TOSOption, tcpip.MaxSegOption, tcpip.ReceiveQueueSizeOption,
			tcpip.IPv4TTLOption, tcpip.TCPSynCountOption, tcpip.TCPWindowClampOption}
		if t.v6 {
			opts = append(opts, tcpip.IPv6TrafficClassOption, tcpip.IPv6HopLimitOption)
		}
		for _, o := range opts {
			x, err := ep.GetSockOptInt(o)
			out = append(out, fmt.Sprintf("%d:%s", x, coreErr(err)))
		}
		var ki tcpip.KeepaliveIdleOption
		var kv tcpip.KeepaliveIntervalOption
		var ut tcpip.TCPUserTimeoutOption
		var cc tcpip.CongestionControlOption
		var lt tcpip.TCPLingerTimeoutOption
		var da tcpip.TCPDeferAcceptOption
		ep.GetSockOpt(&ki)
		ep.GetSockOpt(&kv)
		ep.GetSockOpt(&ut)
		ep.GetSockOpt(&cc)
		ep.GetSockOpt(&lt)
		ep.GetSockOpt(&da)
		out = append(out, fmt.Sprintf("%d/%d/%d/%s/%d/%d", ki, kv, ut, cc, lt, da))
		out = append(out, fmt.Sprintf("%d/%d", ops.GetReceiveBufferSize(), ops.GetSendBufferSize()))
		return strings.Join(out, " ")
	default:
		panic("unknown option " + name)
	}
	return "ok"
}

func (t *tcpWorld) info(ep tcpip.Endpoint) string {
	var i tcpip.TCPInfoOption
	err := ep.GetSockOpt(&i)
	la, lerr := ep.GetLocalAddress()
	ra, rerr := ep.GetRemoteAddress()
	return fmt.Sprintf("%s %d/%d/%d/%d/%d/%d/%d/%d/%d/%t/%t/%t %s:%d/%s %s:%d/%s", coreErr(err), i.RTT, i.RTTVar, i.RTO, i.State, i.CcState, i.SndCwnd, i.SndMss,
		i.TotalRetrans, i.SndSsthresh, i.ReorderSeen, i.Timestamps, i.SACKPermitted, la.Addr, la.Port, coreErr(lerr), ra.Addr, ra.Port, coreErr(rerr))
}

// deliver takes packet idx from the queue of side's outgoing packets and
// hands it to the other stack according to mode.
func (t *tcpWorld) deliver(side, idx int, mode string) string {
	q := t.wire[side]
	if idx >= len(q) {
		return "empty"
	}
	b := append([]byte(nil), q[idx]...)
	t.corrupt = mode == "c"
	if mode != "u" {
		t.wire[side] = append(q[:idx:idx], q[idx+1:]...)
	}
	switch {
	case mode == "x":
		return "dropped"
	case mode == "c":
		// Flip a bit of the TCP checksum.
		b[tcpIHL(b)+16] ^= 0x40
	case strings.HasPrefix(mode, "m"):
		// m<flags>/<dseq>/<dack>: rewrite the TCP header.
		var flags, dseq, dack int
		fmt.Sscanf(mode, "m%d/%d/%d", &flags, &dseq, &dack)
		ihl := tcpIHL(b)
		tcpHdr := header.TCP(b[ihl:])
		if flags >= 0 {
			tcpHdr.SetFlags(uint8(flags))
		}
		tcpHdr.SetSequenceNumber(tcpHdr.SequenceNumber() + uint32(dseq))
		tcpHdr.SetAckNumber(tcpHdr.AckNumber() + uint32(dack))
		if header.TCPFlags(tcpHdr.Flags()).Contains(header.TCPFlagRst) {
			// RSTs carry no data.
			b = b[:ihl+int(tcpHdr.DataOffset())]
			if t.v6 {
				header.IPv6(b).SetPayloadLength(uint16(len(b) - ihl))
			} else {
				ip := header.IPv4(b)
				ip.SetTotalLength(uint16(len(b)))
				ip.SetChecksum(0)
				ip.SetChecksum(^ip.CalculateChecksum())
			}
		}
		tcpHdr = header.TCP(b[ihl:])
		tcpHdr.SetChecksum(0)
		var src, dst tcpip.Address
		if t.v6 {
			src, dst = header.IPv6(b).SourceAddress(), header.IPv6(b).DestinationAddress()
		} else {
			src, dst = header.IPv4(b).SourceAddress(), header.IPv4(b).DestinationAddress()
		}
		xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, src, dst, uint16(len(b)-ihl))
		tcpHdr.SetChecksum(^checksum.Checksum(b[ihl:], xsum))
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	t.links[1-side].disp.DeliverNetworkPacket(t.tcpNetProto(), pkt)
	pkt.DecRef()
	return tcpPkt(b)
}

func goldenTcp(dir string) error {
	old := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(old)
	r := rand.New(rand.NewPCG(793, 9293))
	err := createText(filepath.Join(dir, "tcp.txt"), func(w *bufio.Writer) {
		fmt.Fprintf(w, "segoverhead %d\n", tcp.SegOverheadSize)
		for sc := 0; sc < tcpScenarios; sc++ {
			tcpScenario(w, r, sc, false)
		}
	})
	if err != nil {
		return err
	}
	return createText(filepath.Join(dir, "dangling.txt"), func(w *bufio.Writer) {
		tcpDangleScenario(w, false)
		tcpDangleScenario(w, true)
	})
}

// tcpDangleScenario runs a scripted scenario that closes, aborts, and resets
// endpoints in each state and lets TIME-WAIT expire.
func tcpDangleScenario(w *bufio.Writer, v6 bool) {
	cfg := map[string]int{"seed": 1, "mtu": 1500, "tw": 1000}
	for _, s := range tcpSides {
		cfg["sack"+s] = 1
		cfg["dack"+s] = 1
	}
	var kv []string
	for _, k := range tcpCfgKeys {
		kv = append(kv, fmt.Sprintf("%s=%d", k, cfg[k]))
	}
	if v6 {
		kv = append(kv, "v6=1")
	}
	fmt.Fprintf(w, "scenario %s\n", strings.Join(kv, " "))
	t := &tcpWorld{w: w, clock: &tcpClock{}, v6: v6, dangle: true}
	t.newStack(0, cfg)
	t.newStack(1, cfg)
	drain := func() {
		for k := 0; k < 100 && len(t.wire[0])+len(t.wire[1]) > 0; k++ {
			side := 0
			if len(t.wire[0]) == 0 {
				side = 1
			}
			t.run(fmt.Sprintf("deliver %d 0 d", side))
		}
	}
	for _, op := range []string{"new 0 1", "bind 0 80 1", "listen 0 4", "new 1 0", "connect 1 80"} {
		t.run(op)
	}
	drain()
	t.run("accept 0 2")
	t.run("new 3 0")
	t.run("connect 3 80")
	drain()
	t.run("accept 0 4")
	t.run("write 1 3000 7 0")
	drain()
	t.run("read 2 5000 0")
	// An active close, then the passive close of its peer.
	t.run("close 1")
	drain()
	t.run("close 2")
	drain()
	// A close with a zero linger resets, then the peer aborts.
	t.run("opt 3 linger 0")
	t.run("close 3")
	drain()
	t.run("abort 4")
	// Closes of an unconnected endpoint and of the listener.
	t.run("new 5 0")
	t.run("close 5")
	t.run("new 6 1")
	t.run("bind 6 81 1")
	t.run("abort 6")
	t.run("close 0")
	drain()
	// A half-open connection: the peer never answers the FIN.
	t.run("new 0 1")
	t.run("bind 0 82 1")
	t.run("listen 0 1")
	t.run("new 5 0")
	t.run("connect 5 82")
	drain()
	t.run("accept 0 6")
	t.run("close 5")
	t.run("deliver 0 0 x")
	t.run("close 0")
	for k := 0; k < 40 && t.hasTimers(); k++ {
		t.run(t.advNext())
		drain()
	}
	t.tcpFinish(cfg)
}

// tcpScenarios counts every scenario; tcpV6First is the first IPv6 one, and
// IPv6 scenarios from tcpV6Bulk on move bulk data.
const (
	tcpScenarios = 76
	tcpV6First   = 60
	tcpV6Bulk    = 72
)

var tcpCfgKeys = []string{"seed", "clock", "mtu", "tw", "buf", "ccA", "ccB", "sackA", "sackB", "rackA", "rackB", "dackA", "dackB", "modA", "modB", "cookieA", "cookieB", "nagleA", "nagleB"}

func tcpScenario(w *bufio.Writer, r *rand.Rand, sc int, dangle bool) {
	v6 := sc >= tcpV6First
	cfg := map[string]int{"seed": sc}
	cfg["clock"] = r.IntN(1000) * int(time.Millisecond)
	if v6 {
		cfg["mtu"] = []int{1500, 1500, 1280, 1400, 9000}[r.IntN(5)]
	} else {
		cfg["mtu"] = []int{1500, 1500, 576, 1280, 9000}[r.IntN(5)]
	}
	cfg["tw"] = []int{60000, 1000, 5000}[r.IntN(3)]
	cfg["buf"] = []int{0, 0, 8192, 65536}[r.IntN(4)]
	for _, s := range tcpSides {
		cfg["cc"+s] = r.IntN(2)
		cfg["sack"+s] = r.IntN(4)/3 ^ 1
		cfg["rack"+s] = r.IntN(2)
		cfg["dack"+s] = r.IntN(3)/2 ^ 1
		cfg["mod"+s] = r.IntN(2)
		cfg["cookie"+s] = r.IntN(5) / 4
		cfg["nagle"+s] = r.IntN(3) / 2
	}
	var kv []string
	for _, k := range tcpCfgKeys {
		kv = append(kv, fmt.Sprintf("%s=%d", k, cfg[k]))
	}
	if v6 {
		kv = append(kv, "v6=1")
	}
	fmt.Fprintf(w, "scenario %s\n", strings.Join(kv, " "))

	t := &tcpWorld{w: w, r: r, clock: &tcpClock{now: int64(cfg["clock"])}, v6: v6, dangle: dangle}
	// Driver parameters, in percent; the C# test does not need them.
	t.loss = []int{0, 0, 2, 8, 20}[r.IntN(5)]
	t.reorder = []int{0, 5, 20}[r.IntN(3)]
	t.readRate = []int{2, 10, 25}[r.IntN(3)]
	// The last scenarios move bulk data through a lossy wire.
	t.bulk = sc >= 40 && sc < tcpV6First || sc >= tcpV6Bulk
	if t.bulk {
		t.loss = []int{2, 5, 10, 20}[r.IntN(4)]
	}
	t.newStack(0, cfg)
	t.newStack(1, cfg)
	if !t.bulk && sc%4 == 1 {
		// B forwards SYNs to a handler instead of listening.
		t.run(fmt.Sprintf("fwdinit %d %d", []int{0, 30000}[r.IntN(2)], 1+r.IntN(3)))
	} else {
		t.run("new 0 1")
		t.run("bind 0 80 1")
		t.run(fmt.Sprintf("listen 0 %d", 1+r.IntN(4)))
	}
	t.run("new 1 0")
	if r.IntN(5) == 0 {
		t.run(fmt.Sprintf("opt 1 %s", []string{"maxseg 1000", "keepalive 1", "delay 1", "cork 1", "rcvbuf 4096", "sndbuf 4096", "quickack 0", "usertimeout 3000"}[r.IntN(8)]))
	}
	t.run("connect 1 80")

	// The data phase.
	nOps := 150 + r.IntN(150)
	for k := 0; k < nOps; k++ {
		if op := t.pick(); op != "" {
			t.run(op)
		}
	}

	// The close phase: close the endpoints in random order, delivering
	// packets in between, then let the timers run out.
	order := r.Perm(len(t.slots))
	for _, i := range order {
		if t.slots[i] == nil || t.slots[i].ep == nil {
			continue
		}
		switch r.IntN(6) {
		case 0:
			t.run(fmt.Sprintf("shut %d 2", i))
		case 1:
			t.run(fmt.Sprintf("abort %d", i))
		default:
			t.run(fmt.Sprintf("close %d", i))
		}
		for k := r.IntN(4); k > 0; k-- {
			if op := t.deliverOp(); op != "" {
				t.run(op)
			}
		}
	}
	for k := 0; k < 80; k++ {
		if len(t.wire[0])+len(t.wire[1]) == 0 {
			if !t.hasTimers() {
				break
			}
			t.run(t.advNext())
			continue
		}
		if op := t.deliverOp(); op != "" {
			t.run(op)
		}
	}

	t.tcpFinish(cfg)
}

// tcpFinish records the counters, aborts every endpoint, and closes the
// stacks.
func (t *tcpWorld) tcpFinish(cfg map[string]int) {
	w := t.w
	t.finishCreates(true)
	for i, s := range t.stacks {
		fmt.Fprintf(w, "stats %s %s %d\n", tcpSides[i], tcpStatValues(reflect.ValueOf(s.Stats().TCP)), s.Stats().DroppedPackets.Value())
	}
	for i, sl := range t.slots {
		if sl != nil && sl.ep != nil {
			fmt.Fprintf(w, "epstats %d %s\n", i, tcpStatValues(reflect.ValueOf(sl.ep.Stats()).Elem()))
		}
	}
	for _, sl := range t.slots {
		if sl != nil && sl.ep != nil {
			sl.ep.Abort()
		}
	}
	t.barrier()
	if t.dangle {
		fmt.Fprintln(w, "dangling"+strings.TrimPrefix(t.tcpDangling(), " dangling"))
	}
	for _, s := range t.stacks {
		s.Close()
		s.Wait()
	}
	fmt.Fprintln(w, "end")
}

func (t *tcpWorld) freeSlot() int {
	for i, sl := range t.slots {
		if sl == nil {
			return i
		}
	}
	return -1
}

// slotWhere returns a random slot whose state passes ok, or any slot when
// none does and any is true.
func (t *tcpWorld) slotWhere(ok func(tcp.EndpointState) bool, any bool) int {
	var c, all []int
	for i, sl := range t.slots {
		if sl == nil || sl.ep == nil {
			continue
		}
		all = append(all, i)
		if ok(tcp.EndpointState(sl.ep.State())) {
			c = append(c, i)
		}
	}
	if len(c) == 0 {
		if !any || len(all) == 0 {
			return -1
		}
		c = all
	}
	return c[t.r.IntN(len(c))]
}

func tcpConnected(s tcp.EndpointState) bool {
	switch s {
	case tcp.StateEstablished, tcp.StateFinWait1, tcp.StateFinWait2, tcp.StateCloseWait, tcp.StateClosing, tcp.StateLastAck:
		return true
	}
	return false
}

func (t *tcpWorld) hasTimers() bool {
	t.clock.mu.Lock()
	defer t.clock.mu.Unlock()
	for _, tm := range t.clock.timers {
		if tm.active {
			return true
		}
	}
	return false
}

// deliverOp delivers a queued packet with the scenario's loss and reorder.
func (t *tcpWorld) deliverOp() string {
	r := t.r
	side := r.IntN(2)
	if len(t.wire[side]) == 0 {
		side = 1 - side
	}
	if len(t.wire[side]) == 0 {
		return ""
	}
	idx := 0
	if r.IntN(100) < t.reorder {
		idx = r.IntN(len(t.wire[side]))
	}
	mode := "d"
	switch m := r.IntN(100); {
	case m < t.loss:
		mode = "x"
	case m < t.loss+2:
		mode = "u"
	}
	return fmt.Sprintf("deliver %d %d %s", side, idx, mode)
}

// pickBulk draws the next operation of a bulk scenario: deliver while
// packets are in flight, else write, read, accept, or wait for a timer.
func (t *tcpWorld) pickBulk() string {
	r := t.r
	if len(t.wire[0])+len(t.wire[1]) > 0 && r.IntN(10) != 0 {
		return t.deliverOp()
	}
	switch k := r.IntN(10); {
	case k < 4:
		if i := t.slotWhere(func(s tcp.EndpointState) bool { return s == tcp.StateEstablished || s == tcp.StateCloseWait }, false); i >= 0 {
			return fmt.Sprintf("write %d %d %d 0", i, []int{20000, 100000, 100000}[r.IntN(3)], r.IntN(256))
		}
	case k < 7:
		if i := t.slotWhere(tcpConnected, false); i >= 0 {
			return fmt.Sprintf("read %d %d 0", i, 1<<20)
		}
	case k < 8:
		if i := t.slotWhere(func(s tcp.EndpointState) bool { return s == tcp.StateListen }, false); i >= 0 {
			if j := t.freeSlot(); j >= 0 {
				return fmt.Sprintf("accept %d %d", i, j)
			}
		}
	}
	return t.advNext()
}

// pick draws the next operation of the data phase.
func (t *tcpWorld) pick() string {
	r := t.r
	if t.bulk {
		return t.pickBulk()
	}
	if len(t.fwdPending) > 0 && r.IntN(3) == 0 {
		if j := t.freeSlot(); j >= 0 {
			return fmt.Sprintf("fwd %s %d", []string{"create", "create", "create", "reset", "drop"}[r.IntN(5)], j)
		}
	}
	switch k := r.IntN(100); {
	case k < 60:
		if op := t.deliverOp(); op != "" {
			return op
		}
		return t.advOp()
	case k < 64:
		return t.advOp()
	case k < 72:
		if i := t.slotWhere(tcpConnected, true); i >= 0 {
			n := []int{1, 100, 1000, 3000, 20000, 100000, 100000}[r.IntN(7)]
			return fmt.Sprintf("write %d %d %d %d", i, n, r.IntN(256), r.IntN(4)/3)
		}
	case k < 72+t.readRate/3:
		if i := t.slotWhere(tcpConnected, true); i >= 0 {
			return fmt.Sprintf("read %d %d %d", i, []int{10, 1000, 5000, 1 << 20}[r.IntN(4)], r.IntN(5)/4)
		}
	case k < 81:
		if i := t.slotWhere(func(s tcp.EndpointState) bool { return s == tcp.StateListen }, false); i >= 0 {
			if j := t.freeSlot(); j >= 0 {
				return fmt.Sprintf("accept %d %d", i, j)
			}
		}
	case k < 84:
		if i := t.slotWhere(tcpConnected, true); i >= 0 {
			opts := []struct {
				name string
				vals []int
			}{
				{"delay", []int{0, 1}}, {"cork", []int{0, 1}}, {"quickack", []int{0, 1}}, {"keepalive", []int{0, 1}},
				{"rcvbuf", []int{1, 4096, 20000, 1 << 20}}, {"sndbuf", []int{1, 4096, 20000, 1 << 20}}, {"linger", []int{-1, 0, 1}},
				{"keepidle", []int{1000, 5000}}, {"keepintvl", []int{1000, 3000}}, {"usertimeout", []int{0, 2000, 30000}},
				{"lingertimeout", []int{-5, 0, 3000, 200000}}, {"deferaccept", []int{0, 1000, 500000}}, {"cc", []int{0, 1, 2}},
				{"keepcnt", []int{1, 3}}, {"maxseg", []int{0, 100, 536, 1000, 70000}}, {"clamp", []int{0, 100, 5000}},
				{"ttl", []int{0, 1, 64}}, {"tos", []int{0, 0x13}}, {"syncnt", []int{0, 1, 3}}, {"get", []int{0}},
			}
			o := opts[r.IntN(len(opts))]
			return fmt.Sprintf("opt %d %s %d", i, o.name, o.vals[r.IntN(len(o.vals))])
		}
	case k < 86:
		if i := t.slotWhere(func(tcp.EndpointState) bool { return true }, false); i >= 0 {
			return fmt.Sprintf("%s %d", []string{"info", "rdy", "err"}[r.IntN(3)], i)
		}
	case k < 88:
		// A rewritten or corrupted packet.
		side := r.IntN(2)
		if len(t.wire[side]) == 0 {
			return ""
		}
		idx := r.IntN(len(t.wire[side]))
		switch m := r.IntN(4); m {
		case 0:
			return fmt.Sprintf("deliver %d %d c", side, idx)
		case 1:
			return fmt.Sprintf("deliver %d %d m%d/0/0", side, idx, []int{4, 20, 2, 18, 1, 17}[r.IntN(6)])
		default:
			return fmt.Sprintf("deliver %d %d m-1/%d/%d", side, idx, []int{0, 1, -1, 100000, 1 << 30}[r.IntN(5)], []int{0, 1, -1, 5000, 1 << 31}[r.IntN(5)])
		}
	case k < 90:
		// Another connection, sometimes to a closed port or from B.
		if i := t.freeSlot(); i >= 0 {
			if t.slots[i] == nil {
				return fmt.Sprintf("new %d %d", i, r.IntN(3)/2)
			}
		}
	case k < 92:
		if i := t.slotWhere(func(s tcp.EndpointState) bool { return s == tcp.StateInitial || s == tcp.StateBound }, false); i >= 0 {
			switch r.IntN(4) {
			case 0:
				return fmt.Sprintf("bind %d %d %d", i, []int{0, 80, 81, 2000}[r.IntN(4)], r.IntN(2))
			case 1:
				return fmt.Sprintf("listen %d %d", i, r.IntN(5))
			default:
				return fmt.Sprintf("connect %d %d", i, []int{80, 80, 81, 9}[r.IntN(4)])
			}
		}
	case k < 94:
		if i := t.slotWhere(tcpConnected, false); i >= 0 {
			return fmt.Sprintf("shut %d %d", i, 1+r.IntN(3))
		}
	case k < 95:
		if i := t.slotWhere(func(tcp.EndpointState) bool { return true }, false); i >= 0 {
			if r.IntN(3) == 0 {
				return fmt.Sprintf("abort %d", i)
			}
			return fmt.Sprintf("close %d", i)
		}
	default:
		return t.advNext()
	}
	return ""
}

func (t *tcpWorld) advNext() string {
	t.clock.mu.Lock()
	best := int64(-1)
	for _, tm := range t.clock.timers {
		if tm.active && (best < 0 || tm.at < best) {
			best = tm.at
		}
	}
	now := t.clock.now
	t.clock.mu.Unlock()
	if best >= now {
		return fmt.Sprintf("adv %d", best-now)
	}
	return "adv 1000000000"
}

func (t *tcpWorld) advOp() string {
	if t.r.IntN(3) == 0 {
		return t.advNext()
	}
	d := []int64{1, 1e6, 5e6, 10e6, 40e6, 100e6, 200e6, 1e9, 3e9}[t.r.IntN(9)]
	return fmt.Sprintf("adv %d", d)
}
