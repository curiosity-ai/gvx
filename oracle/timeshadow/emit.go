//go:build ignore

// This file is not part of the oracle build. oracle/golden_time.go copies it
// next to the sources of .references/pkg/sentry/time into a temporary main
// package, so it reaches the unexported calibration code.
//
// The host clocks are a scripted fake. Every value the fake hands to the
// package is printed as an input line before the package sees it, so the C#
// replay (tests/Gvx.Tests/SentryTimeGoldenTests.cs) feeds the same values
// without the random source. Input lines:
//
//	S <clock> <before> <after> <ref> | S <clock> err   referenceClocks.Sample
//	C <cycles>                                         referenceClocks.Cycles
//	H <cycles>                                         host counter (Rdtsc or hostCycles)
//	V <clock> <ns>                                     vdsoClockGettime
//	D <offset> <gen> <ok>                              GuestCounterState
//	G <cycles> <ok>                                    GuestCycles
//	K                                                  CheckCounterDrift
//
// Every other line is an operation (lowercase) or its result (uppercase).

package main

import (
	"bufio"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"math/rand/v2"
	"os"
	"path/filepath"
	_ "unsafe" // go:linkname

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/log"
	_ "z.gfire.dev/gvx/pkg/sentry/time" // links the muldiv64 assembly
)

// parameters.go declares muldiv64 without a body; link it to the real
// assembly. sampler.go declares Rdtsc without a body; link it to stRdtsc.
//
//go:linkname muldiv64 z.gfire.dev/gvx/pkg/sentry/time.muldiv64
//go:linkname Rdtsc main.stRdtsc

// stEnv is the fake host: a true clock t in nanoseconds, a counter running
// at freq Hz, and clock offsets.
type stEnv struct {
	w       *bufio.Writer
	r       *rand.Rand
	t       int64
	freq    uint64
	realOff int64
	rawOff  int64
	slow    bool
}

var env *stEnv

func (e *stEnv) cyc() int64 {
	hi, lo := bits.Mul64(uint64(e.t), e.freq)
	q, _ := bits.Div64(hi, lo, 1_000_000_000)
	return int64(q) + 4096
}

func (e *stEnv) tick() { e.t += 50 + e.r.Int64N(1500) }

func (e *stEnv) clockNs(c ClockID) int64 {
	switch c {
	case Realtime:
		return e.t + e.realOff
	case MonotonicRaw:
		return e.t + e.rawOff
	default:
		return e.t
	}
}

func (e *stEnv) host() TSCValue {
	v := e.cyc()
	e.tick()
	fmt.Fprintf(e.w, "H %d\n", v)
	return TSCValue(v)
}

// stRdtsc replaces the assembly counter read.
func stRdtsc() TSCValue { return env.host() }

// vdsoClockGettime replaces the vDSO call.
func vdsoClockGettime(c ClockID, ts *unix.Timespec) int {
	ns := env.clockNs(c)
	env.tick()
	fmt.Fprintf(env.w, "V %d %d\n", c, ns)
	ts.Sec = ns / 1_000_000_000
	ts.Nsec = ns % 1_000_000_000
	return 0
}

type stRef struct{ e *stEnv }

func (f stRef) Cycles() TSCValue {
	v := f.e.cyc()
	f.e.tick()
	fmt.Fprintf(f.e.w, "C %d\n", v)
	return TSCValue(v)
}

func (f stRef) Sample(c ClockID) (sample, error) {
	e := f.e
	k := e.r.IntN(100)
	if k < 2 {
		fmt.Fprintf(e.w, "S %d err\n", c)
		return sample{}, errors.New("fake sample error")
	}
	before := e.cyc()
	e.tick()
	ref := e.clockNs(c)
	e.tick()
	after := e.cyc()
	switch {
	case e.slow:
		after += 200_000
	case k < 5:
		before, after = after, before
	case k < 10:
		after += 150_000
	case k < 20:
		after += 1500 + e.r.Int64N(3000)
	}
	fmt.Fprintf(e.w, "S %d %d %d %d\n", c, before, after, ref)
	return sample{before: TSCValue(before), after: TSCValue(after), ref: ReferenceNS(ref)}, nil
}

type stDomain struct {
	e   *stEnv
	off int64
	gen uint64
	ok  bool
}

func (d *stDomain) GuestCounterState() (int64, uint64, bool) {
	fmt.Fprintf(d.e.w, "D %d %d %v\n", d.off, d.gen, d.ok)
	return d.off, d.gen, d.ok
}

func (d *stDomain) CheckCounterDrift() { fmt.Fprintf(d.e.w, "K\n") }

type stReaderDomain struct{ *stDomain }

func (d stReaderDomain) GuestCycles() (int64, bool) {
	ok := d.ok && d.e.r.IntN(8) != 0
	v := d.e.cyc() + d.off
	d.e.tick()
	fmt.Fprintf(d.e.w, "G %d %v\n", v, ok)
	return v, ok
}

func stErr(err error) string {
	if err == nil {
		return "ok"
	}
	if err == linuxerr.EINVAL {
		return "EINVAL"
	}
	return "fake"
}

func stParams(p Parameters) string {
	return fmt.Sprintf("%d %d %d", p.BaseCycles, p.BaseRef, p.Frequency)
}

func stClockState(w *bufio.Writer, name string, c *CalibratedClock) {
	if c == nil {
		fmt.Fprintf(w, "Q %s nil\n", name)
		return
	}
	fmt.Fprintf(w, "Q %s %v %s %d %d %d\n", name, c.ready, stParams(c.params), c.errorNS, c.ref.overhead, len(c.ref.samples))
}

func main() {
	log.SetLevel(log.Warning)
	dir := os.Args[1]
	if err := stVectors(filepath.Join(dir, "vectors.txt")); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := stTrace(filepath.Join(dir, "trace.txt")); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func stCreate(p string, fn func(w *bufio.Writer)) error {
	f, err := os.Create(p)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	fn(w)
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// stVectors writes the pure functions:
//
//	M <value> <multiplier> <divisor> <result> <ok>          muldiv64
//	P <baseCycles> <baseRef> <freq> <now> <result> <ok>    Parameters.ComputeTime
//	E <prev3> <new3> <now> <adjusted3> <errorNS> <msg|->   errorAdjust
//	F <got> <ref> <div> <bool>                             freqDeviatesBeyond
//	I <id> <string>                                        ClockID.String
func stVectors(p string) error {
	r := rand.New(rand.NewPCG(71, 72))
	big := func() uint64 {
		switch r.IntN(6) {
		case 0:
			return uint64(r.Int64N(1000))
		case 1:
			return uint64(r.Int64N(1 << 32))
		case 2:
			return uint64(r.Int64())
		case 3:
			return []uint64{0, 1, 1_000_000_000, math.MaxInt64, 1 << 62}[r.IntN(5)]
		default:
			return uint64(r.Int64N(1 << 50))
		}
	}
	return stCreate(p, func(w *bufio.Writer) {
		for i := 0; i < 600; i++ {
			v, m := big(), big()
			d := big()
			switch r.IntN(8) {
			case 0:
				d = 0
			case 1:
				d = 1<<63 + uint64(r.Int64N(1<<40))
			case 2:
				d = math.MaxUint64
			}
			q, ok := muldiv64(v, m, d)
			fmt.Fprintf(w, "M %d %d %d %d %v\n", v, m, d, q, ok)
		}
		for i := 0; i < 400; i++ {
			p := Parameters{BaseCycles: TSCValue(r.Int64N(1 << 50)), BaseRef: ReferenceNS(r.Int64N(1 << 61)), Frequency: uint64(r.Int64N(4_000_000_000))}
			if i%17 == 0 {
				p.Frequency = 0
			}
			if i%13 == 0 {
				p.Frequency = uint64(r.Int64N(100))
			}
			now := p.BaseCycles + TSCValue(r.Int64N(1<<40)) - 1<<30
			if i%11 == 0 {
				now = TSCValue(r.Int64())
			}
			v, ok := p.ComputeTime(now)
			fmt.Fprintf(w, "P %s %d %d %v\n", stParams(p), now, v, ok)
		}
		for i := 0; i < 600; i++ {
			freq := uint64(1_000_000_000 + r.Int64N(3_000_000_000))
			prev := Parameters{BaseCycles: TSCValue(r.Int64N(1 << 40)), BaseRef: ReferenceNS(r.Int64N(1 << 50)), Frequency: freq}
			dt := int64(ApproxUpdateInterval) + r.Int64N(int64(ApproxUpdateInterval)/2) - int64(ApproxUpdateInterval)/4
			if i%9 == 0 {
				dt = r.Int64N(4 * int64(ApproxUpdateInterval))
			}
			dc, _ := muldiv64(uint64(dt), freq, 1_000_000_000)
			nw := Parameters{
				BaseCycles: prev.BaseCycles + TSCValue(dc),
				BaseRef:    prev.BaseRef + ReferenceNS(dt) + ReferenceNS(r.Int64N(4_000_000)-2_000_000),
				Frequency:  freq + uint64(r.Int64N(2_000_000)) - 1_000_000,
			}
			now := nw.BaseCycles
			switch i % 10 {
			case 1:
				now += TSCValue(r.Int64N(1 << 20))
			case 2:
				now -= TSCValue(r.Int64N(1<<20) + 1)
			case 3:
				nw.BaseCycles = prev.BaseCycles - TSCValue(r.Int64N(1000)+1)
			case 4:
				nw.BaseRef += ReferenceNS(r.Int64N(3 * int64(ApproxUpdateInterval)))
			case 5:
				nw.Frequency = uint64(r.Int64N(10))
			case 6:
				prev.Frequency = 0
			case 7:
				nw.Frequency = math.MaxUint64 - uint64(r.Int64N(1000))
			}
			adj, errNS, err := errorAdjust(prev, nw, now)
			msg := "-"
			if err != nil {
				msg = err.Error()
			}
			fmt.Fprintf(w, "E %s %s %d %s %d %s\n", stParams(prev), stParams(nw), now, stParams(adj), errNS, msg)
		}
		for i := 0; i < 200; i++ {
			ref := uint64(r.Int64N(4_000_000_000))
			if i%10 == 0 {
				ref = 0
			}
			got := ref + uint64(r.Int64N(100_000_000)) - 50_000_000
			if i%7 == 0 {
				got = uint64(r.Int64())
			}
			div := []uint64{100, 200, 1}[r.IntN(3)]
			fmt.Fprintf(w, "F %d %d %d %v\n", got, ref, div, freqDeviatesBeyond(got, ref, div))
		}
		for _, id := range []ClockID{Realtime, Monotonic, MonotonicRaw, Boottime, 2, 3, -1, 99} {
			fmt.Fprintf(w, "I %d %s\n", id, id)
		}
	})
}

// stTrace drives calibrated clocks over the fake host. Operations:
//
//	new plain <raw> | new primed <raw> <knownFreq> | new domain <raw> <knownFreq> <reader> <hostfn>
//	advance <ns> | jump <ns> | freq <hz> | slow <bool> | shift <off> | unavail | restore
//	update <parked> -> R <mono ok params> <real ok params> <raw ok params>
//	gettime <clock> -> T <ns> <err>
//	snapshot -> N <ok> <cycle> <realtime> <freq>
//	rawenabled -> B <bool>
//	state -> Q lines for monotonic, realtime, monotonicRaw
func stTrace(p string) error {
	r := rand.New(rand.NewPCG(73, 74))
	return stCreate(p, func(w *bufio.Writer) {
		e := &stEnv{w: w, r: r}
		env = e
		for sc := 0; sc < 60; sc++ {
			e.t = 1_000_000_000 + r.Int64N(1_000_000_000_000)
			e.freq = uint64(1_000_000_000 + r.Int64N(3_000_000_000))
			e.realOff = 1_700_000_000_000_000_000 + r.Int64N(1<<40)
			e.rawOff = r.Int64N(1 << 30)
			e.slow = false
			raw := r.IntN(2) == 0
			var clocks Clocks
			var inner *CalibratedClocks
			var dom *stDomain
			switch kind := sc % 3; kind {
			case 0:
				fmt.Fprintf(w, "new plain %v\n", raw)
				inner = newCalibratedClocksWithRef(raw, stRef{e})
				clocks = inner
			case 1:
				known := uint64(0)
				if r.IntN(2) == 0 {
					known = e.freq + uint64(r.Int64N(1000))
				}
				fmt.Fprintf(w, "new primed %v %d\n", raw, known)
				inner = newCalibratedClocksWithRef(raw, stRef{e})
				clocks = newPrimedCalibratedClocks(inner, known)
			default:
				known := uint64(0)
				if r.IntN(2) == 0 {
					known = e.freq + uint64(r.Int64N(1000))
				}
				dom = &stDomain{e: e, off: r.Int64N(1 << 40), gen: uint64(r.IntN(3)), ok: true}
				reader := r.IntN(2) == 0
				hostfn := r.IntN(2) == 0
				fmt.Fprintf(w, "new domain %v %d %v %v\n", raw, known, reader, hostfn)
				var d GuestCounterDomain = dom
				if reader {
					d = stReaderDomain{dom}
				}
				var hc func() TSCValue
				if hostfn {
					hc = e.host
				}
				pc := newPrimedCalibratedClocksForDomain(raw, d, hc, known)
				inner = pc.inner
				clocks = pc
			}
			for op := 0; op < 40; op++ {
				switch k := r.IntN(100); {
				case k < 30:
					ns := int64(ApproxUpdateInterval) + r.Int64N(200_000_000) - 100_000_000
					switch r.IntN(8) {
					case 0:
						ns = r.Int64N(600_000_000)
					case 1:
						ns = r.Int64N(5_000_000_000)
					}
					e.t += ns
					fmt.Fprintf(w, "advance %d\n", ns)
				case k < 33:
					ns := r.Int64N(2_000_000_000) - 1_000_000_000
					if r.IntN(2) == 0 {
						ns = r.Int64N(20_000_000) - 10_000_000
					}
					e.realOff += ns
					fmt.Fprintf(w, "jump %d\n", ns)
				case k < 35:
					e.freq = uint64(int64(e.freq) + r.Int64N(4_000_000) - 2_000_000)
					fmt.Fprintf(w, "freq %d\n", e.freq)
				case k < 37:
					e.slow = !e.slow
					fmt.Fprintf(w, "slow %v\n", e.slow)
				case k < 40 && dom != nil:
					switch r.IntN(3) {
					case 0:
						dom.gen++
						dom.off += r.Int64N(1<<20) - 1<<19
						fmt.Fprintf(w, "shift %d\n", dom.off)
					case 1:
						dom.ok = false
						fmt.Fprintf(w, "unavail\n")
					default:
						dom.ok = true
						fmt.Fprintf(w, "restore\n")
					}
				case k < 70:
					parked := r.IntN(5) == 0
					fmt.Fprintf(w, "update %v\n", parked)
					res := clocks.Update(parked)
					fmt.Fprintf(w, "R %v %s %v %s %v %s\n", res.MonotonicOk, stParams(res.Monotonic), res.RealtimeOk, stParams(res.Realtime), res.MonotonicRawOk, stParams(res.MonotonicRaw))
					fmt.Fprintf(w, "state\n")
					stClockState(w, "mono", inner.monotonic)
					stClockState(w, "real", inner.realtime)
					stClockState(w, "raw", inner.monotonicRaw)
				case k < 88:
					c := []ClockID{Realtime, Monotonic, MonotonicRaw, Boottime}[r.IntN(4)]
					fmt.Fprintf(w, "gettime %d\n", c)
					v, err := clocks.GetTime(c)
					fmt.Fprintf(w, "T %d %s\n", v, stErr(err))
				case k < 96:
					fmt.Fprintf(w, "snapshot\n")
					s, ok := clocks.TSCSnapshot()
					fmt.Fprintf(w, "N %v %d %d %d\n", ok, s.Cycle, s.RealtimeNsec, s.Frequency)
				default:
					fmt.Fprintf(w, "rawenabled\n")
					fmt.Fprintf(w, "B %v\n", clocks.MonotonicRawEnabled())
				}
			}
		}
	})
}
