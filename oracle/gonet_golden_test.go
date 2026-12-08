package main

// TestGoldenGonet writes tests/golden/gonet/scenarios.txt for golden_gonet.go.
// Each scenario runs in its own testing/synctest bubble: two stacks joined by
// a pipe link, with gonet listeners, TCP connections, and UDP connections.
// Every operation line carries its inputs. Operations that can block run on
// their own goroutine; after synctest.Wait the line ends either with the
// result or with "pending <id>", and later lines " done <id> <result>" report
// completions in id order. tests/Gvx.Tests/GonetGoldenTests.cs replays the
// file.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/link/pipe"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
	"z.gfire.dev/gvx/pkg/tcpip/transport/udp"
	"z.gfire.dev/gvx/pkg/waiter"
)

func TestGoldenGonet(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_GONET")
	if dir == "" {
		t.Skip("GVX_GOLDEN_GONET is not set")
	}
	err := createText(filepath.Join(dir, "scenarios.txt"), func(w *bufio.Writer) {
		r := rand.New(rand.NewPCG(1501, 1502))
		for sc := 0; sc < 40; sc++ {
			seed := r.Uint64() % 1000
			synctest.Test(t, func(t *testing.T) { gnScenario(t, w, rand.New(rand.NewPCG(seed, 7)), sc, seed) })
		}
	})
	if err != nil {
		t.Fatal(err)
	}
}

var gnAddrs = [2]tcpip.Address{tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), tcpip.AddrFrom4([4]byte{10, 0, 0, 2})}

// gnOp is an operation running on its own goroutine.
type gnOp struct {
	id   int
	mu   sync.Mutex
	done bool
	res  string
	// finish runs on the driver once the operation is reported done.
	finish func()
}

type gnWorld struct {
	t      *testing.T
	w      *bufio.Writer
	r      *rand.Rand
	stacks [2]*stack.Stack
	conns  [6]*gonet.TCPConn
	lns    [3]*gonet.TCPListener
	lside  [3]int
	lport  [3]int
	udps   [4]*gonet.UDPConn
	uside  [4]int
	// busy marks slots reserved by a running operation, by key.
	busy    map[string]bool
	pending []*gnOp
	nextID  int
}

func gnFnv(b []byte) uint32 {
	h := fnv.New32a()
	h.Write(b)
	return h.Sum32()
}

// gnErr formats an error, marking timeouts.
func gnErr(err error) string {
	if err == nil {
		return "nil"
	}
	s := err.Error()
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		s += " [timeout]"
	}
	return s
}

func gnAddr(a net.Addr) string {
	if a == nil {
		return "<nil>"
	}
	return a.String()
}

func gnPayload(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7) + seed
	}
	return b
}

func (g *gnWorld) newStack(side int, seed uint64) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
		RandSource:         &splitMixSource{s: seed*2 + uint64(side)},
		SecureRNG:          &ip4Reader{s: splitMixSource{s: seed*2 + uint64(side) + 1000}},
	})
	g.stacks[side] = s
}

func (g *gnWorld) setupStack(side int, link stack.LinkEndpoint) {
	s := g.stacks[side]
	if err := s.CreateNIC(1, link); err != nil {
		panic(err)
	}
	addr := gnAddrs[side]
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: addr, PrefixLen: 24}}, stack.AddressProperties{}); err != nil {
		panic(err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: tcpip.AddressWithPrefix{Address: addr, PrefixLen: 24}.Subnet(), NIC: 1}})
	// Results must not depend on how writes are cut into segments, which
	// depends on goroutine interleaving: the receive window counts segment
	// memory, and auto-tuning follows the congestion window. So the
	// receive buffer is too large to fill, ACKs are immediate, and the
	// small send buffer (which makes writes block) does not auto-tune. A
	// blocked write then always completes once the stacks are idle.
	modOff := tcpip.TCPModerateReceiveBufferOption(false)
	dackOff := tcpip.TCPDelayedACKEnabled(false)
	opts := []tcpip.SettableTransportProtocolOption{
		&tcpip.TCPReceiveBufferSizeRangeOption{Min: 4096, Default: 4 << 20, Max: 4 << 20},
		&tcpip.TCPSendBufferSizeRangeOption{Min: 4096, Default: 16384, Max: 16384},
		&modOff,
		&dackOff,
	}
	for _, o := range opts {
		if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, o); err != nil {
			panic(err)
		}
	}
}

// flush reports pending operations that have finished, in id order.
func (g *gnWorld) flush() {
	synctest.Wait()
	kept := g.pending[:0]
	for _, op := range g.pending {
		op.mu.Lock()
		done, res := op.done, op.res
		op.mu.Unlock()
		if !done {
			kept = append(kept, op)
			continue
		}
		fmt.Fprintf(g.w, " done %d %s\n", op.id, res)
		if op.finish != nil {
			op.finish()
		}
	}
	g.pending = kept
}

// start runs f on a goroutine. finish runs on the driver when f is done.
func (g *gnWorld) start(line string, f func() string, finish func()) {
	op := &gnOp{id: g.nextID, finish: finish}
	g.nextID++
	go func() {
		res := f()
		op.mu.Lock()
		op.done, op.res = true, res
		op.mu.Unlock()
	}()
	synctest.Wait()
	op.mu.Lock()
	done, res := op.done, op.res
	op.mu.Unlock()
	if done {
		fmt.Fprintf(g.w, "%s => %s\n", line, res)
		if finish != nil {
			finish()
		}
	} else {
		fmt.Fprintf(g.w, "%s => pending %d\n", line, op.id)
		g.pending = append(g.pending, op)
	}
	g.flush()
}

func (g *gnWorld) now(line, res string) {
	fmt.Fprintf(g.w, "%s => %s\n", line, res)
	g.flush()
}

// deadline draws a deadline offset in ns: 0 for none, negative for past.
func (g *gnWorld) deadline() int64 {
	switch g.r.IntN(6) {
	case 0:
		return 0
	case 1:
		return -int64(time.Millisecond)
	}
	ms := []int64{1, 100, 500, 2000}[g.r.IntN(4)]
	return ms*int64(time.Millisecond) + 123400
}

func gnDeadlineTime(d int64) time.Time {
	if d == 0 {
		return time.Time{}
	}
	return time.Now().Add(time.Duration(d))
}

func (g *gnWorld) pick(n int, ok func(int) bool) int {
	var c []int
	for i := 0; i < n; i++ {
		if ok(i) {
			c = append(c, i)
		}
	}
	if len(c) == 0 {
		return -1
	}
	return c[g.r.IntN(len(c))]
}

func (g *gnWorld) step() {
	r := g.r
	freeConn := func(i int) bool { return g.conns[i] == nil && !g.busy[fmt.Sprint("c", i)] }
	liveConn := func(i int) bool { return g.conns[i] != nil }
	switch op := r.IntN(22); {
	case op < 2:
		l := g.pick(len(g.lns), func(i int) bool { return g.lns[i] == nil })
		if l < 0 {
			break
		}
		side, port := r.IntN(2), 80+r.IntN(3)
		line := fmt.Sprintf("listen %d %d %d", l, side, port)
		ln, err := gonet.ListenTCP(g.stacks[side], tcpip.FullAddress{NIC: 1, Addr: gnAddrs[side], Port: uint16(port)}, ipv4.ProtocolNumber)
		if err != nil {
			g.now(line, "err "+gnErr(err))
			return
		}
		g.lns[l] = ln
		g.lside[l], g.lport[l] = side, port
		g.now(line, "ok "+gnAddr(ln.Addr()))
		return
	case op < 5:
		c := g.pick(len(g.conns), freeConn)
		if c < 0 {
			break
		}
		side, port := r.IntN(2), []int{80, 81, 82, 99}[r.IntN(4)]
		// Mostly dial a live listener from the other stack.
		if l := g.pick(len(g.lns), func(i int) bool { return g.lns[i] != nil }); l >= 0 && r.IntN(4) != 0 {
			side, port = 1-g.lside[l], g.lport[l]
		}
		bind := 0
		if r.IntN(4) == 0 {
			bind = 5000 + r.IntN(2)
		}
		line := fmt.Sprintf("dial %d %d %d %d", c, side, port, bind)
		key := fmt.Sprint("c", c)
		g.busy[key] = true
		var conn *gonet.TCPConn
		g.start(line, func() string {
			remote := tcpip.FullAddress{Addr: gnAddrs[1-side], Port: uint16(port)}
			var err error
			if bind != 0 {
				conn, err = gonet.DialTCPWithBind(context.Background(), g.stacks[side], tcpip.FullAddress{Addr: gnAddrs[side], Port: uint16(bind)}, remote, ipv4.ProtocolNumber)
			} else {
				conn, err = gonet.DialTCP(g.stacks[side], remote, ipv4.ProtocolNumber)
			}
			if err != nil {
				return "err " + gnErr(err)
			}
			return "ok " + gnAddr(conn.LocalAddr()) + " " + gnAddr(conn.RemoteAddr())
		}, func() { g.conns[c] = conn; delete(g.busy, key) })
		return
	case op < 7:
		l := g.pick(len(g.lns), func(i int) bool { return g.lns[i] != nil && !g.busy[fmt.Sprint("a", i)] })
		c := g.pick(len(g.conns), freeConn)
		if l < 0 || c < 0 {
			break
		}
		line := fmt.Sprintf("accept %d %d", c, l)
		ln := g.lns[l]
		akey, ckey := fmt.Sprint("a", l), fmt.Sprint("c", c)
		g.busy[akey], g.busy[ckey] = true, true
		var conn net.Conn
		g.start(line, func() string {
			var err error
			conn, err = ln.Accept()
			if err != nil {
				return "err " + gnErr(err)
			}
			return "ok " + gnAddr(conn.LocalAddr()) + " " + gnAddr(conn.RemoteAddr())
		}, func() {
			if conn != nil {
				g.conns[c] = conn.(*gonet.TCPConn)
			}
			delete(g.busy, akey)
			delete(g.busy, ckey)
		})
		return
	case op < 10:
		c := g.pick(len(g.conns), func(i int) bool { return liveConn(i) && !g.busy[fmt.Sprint("w", i)] })
		if c < 0 {
			break
		}
		n := []int{1, 100, 3000, 20000, 70000}[r.IntN(5)]
		seed := byte(r.IntN(256))
		line := fmt.Sprintf("write %d %d %d", c, n, seed)
		key := fmt.Sprint("w", c)
		g.busy[key] = true
		conn := g.conns[c]
		g.start(line, func() string {
			k, err := conn.Write(gnPayload(n, seed))
			return fmt.Sprintf("%d %s", k, gnErr(err))
		}, func() { delete(g.busy, key) })
		return
	case op < 13:
		c := g.pick(len(g.conns), func(i int) bool { return liveConn(i) && !g.busy[fmt.Sprint("r", i)] })
		if c < 0 {
			break
		}
		n := []int{1, 10, 1000, 65536}[r.IntN(4)]
		// A read that blocks returns what arrived when it wakes, which
		// depends on goroutine interleaving. Such reads ask for one byte.
		if !gnReadable(g.conns[c]) {
			n = 1
		}
		line := fmt.Sprintf("read %d %d", c, n)
		key := fmt.Sprint("r", c)
		g.busy[key] = true
		conn := g.conns[c]
		g.start(line, func() string {
			b := make([]byte, n)
			k, err := conn.Read(b)
			if err == io.EOF {
				return fmt.Sprintf("%d %08x EOF", k, gnFnv(b[:k]))
			}
			return fmt.Sprintf("%d %08x %s", k, gnFnv(b[:k]), gnErr(err))
		}, func() { delete(g.busy, key) })
		return
	case op < 15:
		c := g.pick(len(g.conns), liveConn)
		if c < 0 {
			break
		}
		which, d := r.IntN(3), g.deadline()
		line := fmt.Sprintf("dl %d %d %d", c, which, d)
		t := gnDeadlineTime(d)
		switch which {
		case 0:
			g.conns[c].SetReadDeadline(t)
		case 1:
			g.conns[c].SetWriteDeadline(t)
		default:
			g.conns[c].SetDeadline(t)
		}
		g.now(line, "ok")
		return
	case op < 16:
		c := g.pick(len(g.conns), liveConn)
		if c < 0 {
			break
		}
		how := r.IntN(4)
		line := fmt.Sprintf("close %d %d", c, how)
		conn := g.conns[c]
		var err error
		switch how {
		case 0:
			err = conn.CloseRead()
		case 1:
			err = conn.CloseWrite()
		case 2:
			g.now(fmt.Sprintf("addr %d", c), gnAddr(conn.LocalAddr())+" "+gnAddr(conn.RemoteAddr()))
			return
		default:
			// Close frees the slot; running operations keep the connection.
			err = conn.Close()
			g.conns[c] = nil
		}
		g.now(line, gnErr(err))
		return
	case op < 17:
		l := g.pick(len(g.lns), func(i int) bool { return g.lns[i] != nil })
		if l < 0 {
			break
		}
		how := r.IntN(2)
		line := fmt.Sprintf("lclose %d %d", l, how)
		ln := g.lns[l]
		if how == 0 {
			ln.Shutdown()
		} else {
			// Close frees the slot.
			ln.Close()
			g.lns[l] = nil
		}
		g.now(line, gnAddr(ln.Addr()))
		return
	case op < 18:
		u := g.pick(len(g.udps), func(i int) bool { return g.udps[i] == nil })
		if u < 0 {
			break
		}
		side, lport, rport := r.IntN(2), []int{0, 7000, 7001}[r.IntN(3)], []int{0, 7000, 7001, 7002}[r.IntN(4)]
		line := fmt.Sprintf("udp %d %d %d %d", u, side, lport, rport)
		var laddr, raddr *tcpip.FullAddress
		if lport != 0 {
			laddr = &tcpip.FullAddress{Addr: gnAddrs[side], Port: uint16(lport)}
		}
		if rport != 0 {
			raddr = &tcpip.FullAddress{Addr: gnAddrs[1-side], Port: uint16(rport)}
		}
		uc, err := gonet.DialUDP(g.stacks[side], laddr, raddr, ipv4.ProtocolNumber)
		if err != nil {
			g.now(line, "err "+gnErr(err))
			return
		}
		g.udps[u] = uc
		g.uside[u] = side
		g.now(line, "ok "+gnAddr(uc.LocalAddr())+" "+gnAddr(uc.RemoteAddr()))
		return
	case op < 19:
		u := g.pick(len(g.udps), func(i int) bool { return g.udps[i] != nil && !g.busy[fmt.Sprint("uw", i)] })
		if u < 0 {
			break
		}
		n := []int{1, 100, 1400, 9000, 70000}[r.IntN(5)]
		seed := byte(r.IntN(256))
		to := []int{0, 7000, 7001}[r.IntN(3)]
		line := fmt.Sprintf("uwrite %d %d %d %d", u, n, seed, to)
		key := fmt.Sprint("uw", u)
		g.busy[key] = true
		uc := g.udps[u]
		// The destination is the peer address of the other stack.
		var dst net.Addr
		if to != 0 {
			dst = &net.UDPAddr{IP: net.IP(gnAddrs[1-g.uside[u]].AsSlice()), Port: to}
		}
		g.start(line, func() string {
			var k int
			var err error
			if dst == nil {
				k, err = uc.Write(gnPayload(n, seed))
			} else {
				k, err = uc.WriteTo(gnPayload(n, seed), dst)
			}
			return fmt.Sprintf("%d %s", k, gnErr(err))
		}, func() { delete(g.busy, key) })
		return
	case op < 20:
		u := g.pick(len(g.udps), func(i int) bool { return g.udps[i] != nil && !g.busy[fmt.Sprint("ur", i)] })
		if u < 0 {
			break
		}
		n := []int{1, 100, 2000, 65536}[r.IntN(4)]
		line := fmt.Sprintf("uread %d %d", u, n)
		key := fmt.Sprint("ur", u)
		g.busy[key] = true
		uc := g.udps[u]
		g.start(line, func() string {
			b := make([]byte, n)
			k, from, err := uc.ReadFrom(b)
			if err == io.EOF {
				return fmt.Sprintf("%d %08x %s EOF", k, gnFnv(b[:k]), gnAddr(from))
			}
			return fmt.Sprintf("%d %08x %s %s", k, gnFnv(b[:k]), gnAddr(from), gnErr(err))
		}, func() { delete(g.busy, key) })
		return
	case op < 21:
		u := g.pick(len(g.udps), func(i int) bool { return g.udps[i] != nil })
		if u < 0 {
			break
		}
		which, d := r.IntN(4), g.deadline()
		line := fmt.Sprintf("udl %d %d %d", u, which, d)
		t := gnDeadlineTime(d)
		switch which {
		case 0:
			g.udps[u].SetReadDeadline(t)
		case 1:
			g.udps[u].SetWriteDeadline(t)
		case 2:
			g.udps[u].SetDeadline(t)
		default:
			// Close frees the slot.
			err := g.udps[u].Close()
			g.udps[u] = nil
			g.now(fmt.Sprintf("uclose %d", u), gnErr(err))
			return
		}
		g.now(line, "ok")
		return
	}
	// Advance the clock.
	d := []int64{1, 50, 200, 1000, 3000}[r.IntN(5)] * int64(time.Millisecond)
	time.Sleep(time.Duration(d))
	g.now(fmt.Sprintf("adv %d", d), "ok")
}

func gnScenario(t *testing.T, w *bufio.Writer, r *rand.Rand, sc int, seed uint64) {
	g := &gnWorld{t: t, w: w, r: r, busy: map[string]bool{}}
	fmt.Fprintf(w, "scenario %d %d\n", sc, seed)
	g.newStack(0, seed)
	g.newStack(1, seed)
	l0, l1 := pipe.New("", "", 1500)
	g.setupStack(0, l0)
	g.setupStack(1, l1)
	for i := 0; i < 70; i++ {
		g.step()
	}
	// Close everything so every operation finishes. Each close settles on
	// its own, so no close overlaps the processing another one started.
	for i, c := range g.conns {
		if c != nil {
			err := c.Close()
			g.conns[i] = nil
			g.now(fmt.Sprintf("close %d 3", i), gnErr(err))
		}
	}
	for i, u := range g.udps {
		if u != nil {
			err := u.Close()
			g.udps[i] = nil
			g.now(fmt.Sprintf("uclose %d", i), gnErr(err))
		}
	}
	for i, l := range g.lns {
		if l != nil {
			l.Shutdown()
			g.now(fmt.Sprintf("lclose %d 0", i), gnAddr(l.Addr()))
			l.Close()
			g.lns[i] = nil
			g.now(fmt.Sprintf("lclose %d 1", i), gnAddr(l.Addr()))
		}
	}
	// Operations that still wait can only end with a deadline.
	for i := 0; i < 3 && len(g.pending) > 0; i++ {
		time.Sleep(time.Minute)
		g.now("adv 60000000000", "ok")
	}
	fmt.Fprintf(w, "end %d\n", len(g.pending))
	for _, s := range g.stacks {
		s.Close()
		s.Wait()
	}
}

// gnReadable reports whether a read on c would not block, from the
// readiness of its unexported endpoint.
func gnReadable(c *gonet.TCPConn) bool {
	ep := *(*tcpip.Endpoint)(unsafe.Pointer(reflect.ValueOf(c).Elem().FieldByName("ep").UnsafeAddr()))
	return ep.Readiness(waiter.ReadableEvents) != 0
}
