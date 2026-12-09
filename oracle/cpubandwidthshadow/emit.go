//go:build ignore

// This file is not part of the oracle build. oracle/golden_cpubandwidth.go
// runs it with .references/pkg/sentry/kernel/cpu_bandwidth_xplat.go (see
// runOSShadow). Random scenarios drive a tree of CPU budgets on a fake clock
// and print every input they draw and the full budget state after each
// operation, so the C# replay (tests/Gvx.Tests/CpuBandwidthGoldenTests.cs)
// needs no random source.

package main

import (
	"bufio"
	"fmt"
	"hash/fnv"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"time"
)

// Kernel stands in for the kernel of the counter map.
type Kernel struct{ id int }

type fakeTimer struct {
	at      int64
	f       func()
	stopped bool
}

// fakeClock fires due timers in deadline order, the earliest armed first on
// a tie, as KernelFakeScheduler does.
type fakeClock struct {
	now    int64
	timers []*fakeTimer
}

func (c *fakeClock) clock() bandwidthClock {
	return bandwidthClock{
		now: func() int64 { return c.now },
		after: func(d time.Duration, f func()) func() {
			t := &fakeTimer{at: c.now + d.Nanoseconds(), f: f}
			c.timers = append(c.timers, t)
			return func() { t.stopped = true }
		},
	}
}

func (c *fakeClock) advance(d int64) {
	target := c.now + d
	for {
		var next *fakeTimer
		for _, t := range c.timers {
			if !t.stopped && t.at <= target && (next == nil || t.at < next.at) {
				next = t
			}
		}
		if next == nil {
			break
		}
		c.now = max(c.now, next.at)
		next.stopped = true
		next.f()
	}
	c.now = target
	c.timers = slices.DeleteFunc(c.timers, func(t *fakeTimer) bool { return t.stopped })
}

func (c *fakeClock) pending() []int64 {
	var out []int64
	for _, t := range c.timers {
		if !t.stopped {
			out = append(out, t.at-c.now)
		}
	}
	return out
}

type profile struct {
	periods []int64
	ops     int
	nodes   int
	maxRuns int
}

var scenarios = []struct {
	name string
	p    profile
}{
	{"single", profile{periods: []int64{100e6}, ops: 300, nodes: 1, maxRuns: 3}},
	{"tree", profile{periods: []int64{100e6, 50e6}, ops: 400, nodes: 4, maxRuns: 6}},
	{"shortperiods", profile{periods: []int64{1e6, 3e6, 10e6}, ops: 400, nodes: 4, maxRuns: 6}},
	{"longgaps", profile{periods: []int64{100e6, 1e9}, ops: 300, nodes: 3, maxRuns: 4}},
	{"manyruns", profile{periods: []int64{20e6}, ops: 300, nodes: 4, maxRuns: 24}},
}

// parents gives the parent index of each node: a root, two children, and a
// grandchild.
var parents = []int{-1, 0, 0, 1}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	for _, s := range scenarios {
		fmt.Fprintf(w, "# %s\n", s.name)
		run(w, s.name, s.p)
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}

func run(w *bufio.Writer, name string, p profile) {
	h := fnv.New64a()
	h.Write([]byte(name))
	rng := rand.New(rand.NewPCG(h.Sum64(), 7))
	clk := &fakeClock{now: 1000}
	k := &Kernel{id: 1}
	nodes := make([]*CPUBandwidth, p.nodes)
	for i := range nodes {
		var parent *CPUBandwidth
		if parents[i] >= 0 {
			parent = nodes[parents[i]]
		}
		nodes[i] = newCPUBandwidth(parent, clk.clock())
	}
	pick := func(xs []int64) int64 { return xs[rng.IntN(len(xs))] }
	for op := 0; op < p.ops; op++ {
		switch r := rng.IntN(20); {
		case r < 3:
			i := rng.IntN(len(nodes))
			period := pick(p.periods)
			quota := int64(-1)
			if rng.IntN(4) != 0 {
				quota = 1 + rng.Int64N(2*period)
			}
			fmt.Fprintf(w, "limit %d %d %d\n", i, quota, period)
			nodes[i].SetLimits(k, time.Duration(quota), time.Duration(period))
		case r < 11:
			n := 1 + rng.IntN(p.maxRuns)
			var runs []bandwidthRun
			var desc []string
			for j := 0; j < n; j++ {
				i := rng.IntN(len(nodes))
				period := pick(p.periods)
				var from, ns int64
				switch rng.IntN(5) {
				case 0:
					// A run without a measured interval.
					from = clk.now
					ns = rng.Int64N(period)
				case 1:
					// A stalled ticker: a run from long ago.
					from = clk.now - rng.Int64N(3000*period)
					ns = rng.Int64N((clk.now-from)/8 + 1)
				default:
					from = clk.now - rng.Int64N(3*period+1)
					ns = rng.Int64N((clk.now-from)*int64(1+rng.IntN(4))/4 + 1)
				}
				if rng.IntN(10) == 0 {
					ns = 0
				}
				desc = append(desc, fmt.Sprintf("%d:%d:%d", i, from-clk.now, ns))
				runs = appendBandwidthRuns(runs, nodes[i], from, ns)
			}
			fmt.Fprintf(w, "charge %s\n", strings.Join(desc, " "))
			chargeBandwidthRuns(clk.now, runs)
		case r < 18:
			var d int64
			switch rng.IntN(6) {
			case 0:
				d = rng.Int64N(20 * pick(p.periods))
			case 1:
				d = 0
			default:
				d = rng.Int64N(2 * pick(p.periods))
			}
			fmt.Fprintf(w, "advance %d\n", d)
			clk.advance(d)
		default:
			i := rng.IntN(len(nodes))
			q, per, lim := nodes[i].Limit()
			fmt.Fprintf(w, "query %d = %d %d %v\n", i, q, per, lim)
		}
		dump(w, clk, k, nodes)
	}
	// Remove every limit so the counters of the Kernel return to zero.
	for i := range nodes {
		nodes[i].SetLimits(k, -1, 100*time.Millisecond)
	}
	fmt.Fprintf(w, "unlimit\n")
	dump(w, clk, k, nodes)
}

func dump(w *bufio.Writer, clk *fakeClock, k *Kernel, nodes []*CPUBandwidth) {
	for i, b := range nodes {
		s := b.Stats()
		fmt.Fprintf(w, " n%d q=%d p=%d thr=%v rem=%d end=%d ch=%v np=%d nt=%d tns=%d chain=%v st=%d/%d/%d\n",
			i, b.quotaNS.Load(), b.periodNS, b.throttled.Load(), b.remainingNS, b.periodEnd-clk.now, b.charged,
			b.nrPeriods, b.nrThrottled, b.throttledNS, b.Throttled(), s.Periods, s.Throttled, s.ThrottledTime.Nanoseconds())
	}
	c := bandwidthCountersOf(k)
	fmt.Fprintf(w, " k limited=%d throttled=%d gen=%d timers=%v\n", c.limited.Load(), c.throttled.Load(), c.generation.Load(), clk.pending())
}
