package main

// Golden data for pkg/tcpip/ports, pkg/tcpip/faketime, pkg/tcpip/transport,
// pkg/tcpip/internal/tcp, and the SliceWriter and LimitedWriter of
// pkg/tcpip. Lines follow the "<op> <inputs> => <outputs>" format of
// golden_tcpip.go.

import (
	"bufio"
	"bytes"
	"fmt"
	"math"
	"math/rand/v2"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "unsafe" // go:linkname
	gvxrand "z.gfire.dev/gvx/pkg/rand"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/ports"
	"z.gfire.dev/gvx/pkg/tcpip/transport"
	_ "z.gfire.dev/gvx/pkg/tcpip/transport/tcp" // links pkg/tcpip/internal/tcp
)

// pkg/tcpip/internal/tcp cannot be imported from outside pkg/tcpip. The
// oracle reaches the real methods by symbol name instead. TSOffset is a
// struct holding one uint32, so it is passed as a uint32.

//go:linkname tsOffsetTSVal z.gfire.dev/gvx/pkg/tcpip/internal/tcp.TSOffset.TSVal
func tsOffsetTSVal(o uint32, now tcpip.MonotonicTime) uint32

//go:linkname tsOffsetElapsed z.gfire.dev/gvx/pkg/tcpip/internal/tcp.TSOffset.Elapsed
func tsOffsetElapsed(o uint32, now tcpip.MonotonicTime, tsEcr uint32) time.Duration

func init() { registerGolden("tcpipext", goldenTcpipExt) }

func goldenTcpipExt(dir string) error {
	steps := []struct {
		file string
		fn   func(w *bufio.Writer, r *rand.Rand)
	}{
		{"ports.txt", goldenPorts},
		{"faketime.txt", goldenFaketime},
		{"misc.txt", goldenTcpipExtMisc},
	}
	for i, s := range steps {
		r := rand.New(rand.NewPCG(uint64(200+i), 11))
		if err := createText(filepath.Join(dir, s.file), func(w *bufio.Writer) { s.fn(w, r) }); err != nil {
			return err
		}
	}
	return nil
}

func tcpErrName(e tcpip.Error) string {
	if e == nil {
		return "nil"
	}
	return errTypeName(e)
}

// portTesters are the PortTester variants a golden line selects by index.
var portTesters = []ports.PortTester{
	nil,
	func(p uint16) (bool, tcpip.Error) { return p%2 == 0, nil },
	func(p uint16) (bool, tcpip.Error) {
		if p%5 == 0 {
			return false, &tcpip.ErrBadLocalAddress{}
		}
		return true, nil
	},
	func(uint16) (bool, tcpip.Error) { return false, nil },
}

var (
	portAddrs = []tcpip.Address{
		{},
		tcpip.AddrFrom4([4]byte{10, 0, 0, 1}),
		tcpip.AddrFrom4([4]byte{10, 0, 0, 2}),
		tcpip.AddrFrom16([16]byte{15: 1}),
	}
	portNets = [][]tcpip.NetworkProtocolNumber{{0x800}, {0x86dd}, {0x800, 0x86dd}}
)

// goldenPorts drives a PortManager through random reservations. Each
// "pm" line starts a new manager. Reservation fields are indexes into the
// tables above, so the C# side rebuilds the same values.
func goldenPorts(w *bufio.Writer, r *rand.Rand) {
	for f := ports.BitFlags(0); f < 8; f++ {
		fl := f.ToFlags()
		e := fl.Effective()
		fmt.Fprintf(w, "flags %d => %t %t %t %d %d\n", f, fl.MostRecent, fl.LoadBalanced, fl.TupleOnly, fl.Bits(), e.Bits())
	}
	for i := 0; i < 200; i++ {
		var c ports.FlagCounter
		var ops []string
		for k := r.IntN(10); k > 0; k-- {
			f := ports.BitFlags(r.IntN(8))
			if r.IntN(4) == 0 {
				c.DropRef(f)
				ops = append(ops, fmt.Sprintf("-%d", f))
			} else {
				c.AddRef(f)
				ops = append(ops, fmt.Sprintf("+%d", f))
			}
		}
		q := ports.BitFlags(r.IntN(8))
		if len(ops) == 0 {
			ops = []string{"-"}
		}
		fmt.Fprintf(w, "fc %s %d => %d %d %t %d\n", strings.Join(ops, ","), q, c.TotalRefs(), c.FlagRefs(q), c.AllRefsHave(q), c.SharedFlags())
	}
	for m := 0; m < 40; m++ {
		pm := ports.NewPortManager()
		start := uint16(100 + r.IntN(50))
		end := start + uint16(r.IntN(12))
		err := pm.SetPortRange(start, end)
		first, last := pm.PortRange()
		fmt.Fprintf(w, "pm %d %d => %s %d %d\n", start, end, tcpErrName(err), first, last)
		if r.IntN(10) == 0 {
			err := pm.SetPortRange(end+1, start)
			first, last := pm.PortRange()
			fmt.Fprintf(w, "range %d %d => %s %d %d\n", end+1, start, tcpErrName(err), first, last)
		}
		type held struct {
			spec string
			res  ports.Reservation
		}
		var reserved []held
		for k := 0; k < 60; k++ {
			ni, ai, di, fb := r.IntN(len(portNets)), r.IntN(len(portAddrs)), r.IntN(len(portAddrs)), ports.BitFlags(r.IntN(8))
			dev := tcpip.NICID(r.IntN(3))
			trans := tcpip.TransportProtocolNumber([]int{6, 17}[r.IntN(2)])
			dport := uint16(r.IntN(3))
			port := uint16(0)
			if r.IntN(2) == 0 {
				port = uint16([]int{80, 81, int(start), int(start) + 1}[r.IntN(4)])
			}
			res := ports.Reservation{
				Networks: portNets[ni], Transport: trans, Addr: portAddrs[ai], Port: port, Flags: fb.ToFlags(),
				BindToDevice: dev, Dest: tcpip.FullAddress{Addr: portAddrs[di], Port: dport},
			}
			spec := fmt.Sprintf("%d %d %d %d %d %d %d %d", ni, trans, ai, port, fb, dev, di, dport)
			switch op := r.IntN(10); {
			case op < 6:
				rb := rbytes(r, 4)
				ti := r.IntN(len(portTesters))
				got, err := pm.ReservePort(gvxrand.RNGFrom(bytes.NewReader(rb)), res, portTesters[ti])
				fmt.Fprintf(w, "reserve %s %s %d => %d %s\n", spec, tcpHex(rb), ti, got, tcpErrName(err))
				if err == nil {
					res.Port = got
					spec = fmt.Sprintf("%d %d %d %d %d %d %d %d", ni, trans, ai, got, fb, dev, di, dport)
					reserved = append(reserved, held{spec, res})
				}
			case op < 8:
				ok := pm.ReserveTuple(res)
				fmt.Fprintf(w, "tuple %s => %t\n", spec, ok)
				if ok {
					reserved = append(reserved, held{spec, res})
				}
			default:
				if len(reserved) == 0 || r.IntN(5) == 0 {
					pm.ReleasePort(res)
					fmt.Fprintf(w, "release %s => ok\n", spec)
					continue
				}
				j := r.IntN(len(reserved))
				h := reserved[j]
				reserved = append(reserved[:j], reserved[j+1:]...)
				pm.ReleasePort(h.res)
				fmt.Fprintf(w, "release %s => ok\n", h.spec)
			}
		}
	}
}

// goldenFaketime runs a ManualClock script. Timer callbacks log their id and
// the clock reading; each advance prints the log sorted by time and id,
// because Go fires timers that share an instant in map order.
func goldenFaketime(w *bufio.Writer, r *rand.Rand) {
	for s := 0; s < 40; s++ {
		c := faketime.NewManualClock()
		var mu sync.Mutex
		var log []string
		timers := map[int]tcpip.Timer{}
		var schedule func(id int, d time.Duration) tcpip.Timer
		schedule = func(id int, d time.Duration) tcpip.Timer {
			return c.AfterFunc(d, func() {
				now := c.Now().UnixNano()
				mu.Lock()
				log = append(log, fmt.Sprintf("%020d:%d", now, id))
				mu.Unlock()
				if id%7 == 0 && id < 1000 {
					mu.Lock()
					timers[id+1000] = nil
					mu.Unlock()
					t := schedule(id+1000, 3*time.Millisecond)
					mu.Lock()
					timers[id+1000] = t
					mu.Unlock()
				}
			})
		}
		flush := func() string {
			mu.Lock()
			defer mu.Unlock()
			sort.Strings(log)
			var out []string
			for _, l := range log {
				p := strings.SplitN(l, ":", 2)
				ns, _ := strconv.ParseInt(p[0], 10, 64)
				out = append(out, fmt.Sprintf("%s@%d", p[1], ns))
			}
			log = nil
			if len(out) == 0 {
				return "-"
			}
			return strings.Join(out, ",")
		}
		fmt.Fprintf(w, "clock => %d %d\n", c.Now().UnixNano(), c.NowMonotonic().Sub(tcpip.MonotonicTime{}))
		next := 1
		for k := 0; k < 30; k++ {
			switch op := r.IntN(10); {
			case op < 4:
				d := time.Duration(r.IntN(40)-3) * time.Millisecond
				if r.IntN(3) == 0 {
					d += time.Duration(r.IntN(1000))
				}
				id := next
				next++
				t := schedule(id, d)
				mu.Lock()
				timers[id] = t
				mu.Unlock()
				fmt.Fprintf(w, "after %d %d => ok\n", id, d)
			case op < 5:
				if next == 1 {
					continue
				}
				id := 1 + r.IntN(next-1)
				mu.Lock()
				t := timers[id]
				mu.Unlock()
				fmt.Fprintf(w, "stop %d => %t\n", id, t.Stop())
			case op < 6:
				if next == 1 {
					continue
				}
				id := 1 + r.IntN(next-1)
				d := time.Duration(r.IntN(30)+1) * time.Millisecond
				mu.Lock()
				t := timers[id]
				mu.Unlock()
				t.Reset(d)
				fmt.Fprintf(w, "reset %d %d => ok\n", id, d)
			default:
				d := time.Duration(r.IntN(25)) * time.Millisecond
				if r.IntN(4) == 0 {
					d = 0
				}
				c.Advance(d)
				fmt.Fprintf(w, "advance %d => %s %d %d\n", d, flush(), c.Now().UnixNano(), c.NowMonotonic().Sub(tcpip.MonotonicTime{}))
			}
		}
	}
}

func goldenTcpipExtMisc(w *bufio.Writer, r *rand.Rand) {
	for s := 0; s < 7; s++ {
		func() {
			defer func() {
				if p := recover(); p != nil {
					fmt.Fprintf(w, "dstate %d => panic %v\n", s, p)
				}
			}()
			fmt.Fprintf(w, "dstate %d => %s\n", s, transport.DatagramEndpointState(s).String())
		}()
	}
	for i := 0; i < 300; i++ {
		off := r.Uint32()
		var ns int64
		switch r.IntN(4) {
		case 0:
			ns = int64(r.Uint64())
		case 1:
			ns = int64(r.Uint64() >> 20)
		case 2:
			ns = math.MaxInt64 - int64(r.IntN(1000))
		default:
			ns = int64(r.IntN(1 << 30))
		}
		now := tcpip.MonotonicTime{}.Add(time.Duration(ns))
		ecr := r.Uint32()
		if r.IntN(2) == 0 {
			ecr = tsOffsetTSVal(off, now) - uint32(r.IntN(5000))
		}
		fmt.Fprintf(w, "ts %d %d %d => %d %d\n", off, ns, ecr, tsOffsetTSVal(off, now), tsOffsetElapsed(off, now, ecr))
	}
	// SliceWriter, optionally behind a LimitedWriter (limit -1 means none).
	for i := 0; i < 200; i++ {
		size := r.IntN(20)
		limit := int64(-1)
		if r.IntN(2) == 0 {
			limit = int64(r.IntN(25))
		}
		var writes [][]byte
		var specs []string
		for k := 1 + r.IntN(5); k > 0; k-- {
			p := rbytes(r, r.IntN(9))
			writes = append(writes, p)
			specs = append(specs, tcpHex(p))
		}
		buf := make([]byte, size)
		sw := tcpip.SliceWriter(buf)
		lw := &tcpip.LimitedWriter{W: &sw, N: limit}
		var outs []string
		for _, p := range writes {
			var n int
			var err error
			if limit >= 0 {
				n, err = lw.Write(p)
			} else {
				n, err = sw.Write(p)
			}
			e := "nil"
			if err != nil {
				e = q(err.Error())
			}
			outs = append(outs, fmt.Sprintf("%d:%s:%d:%d", n, e, len(sw), lw.N))
		}
		fmt.Fprintf(w, "sw %d %d %s => %s %s\n", size, limit, strings.Join(specs, ","), strings.Join(outs, ","), tcpHex(buf))
	}
}
