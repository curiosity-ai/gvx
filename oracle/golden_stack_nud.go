package main

// Golden data for math/rand.Rand over an injected source and for
// pkg/tcpip/stack NUD configuration and NUDState (stage b).

import (
	"bufio"
	"fmt"
	mrand "math/rand"
	"math/rand/v2"
	"strings"
	"time"
	_ "unsafe" // go:linkname

	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// splitMixSource is a deterministic math/rand.Source that the C# tests
// reimplement, so both sides draw the same values.
type splitMixSource struct{ s uint64 }

func (m *splitMixSource) Seed(seed int64) { m.s = uint64(seed) }

func (m *splitMixSource) Int63() int64 {
	m.s += 0x9e3779b97f4a7c15
	z := m.s
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return int64((z ^ (z >> 31)) >> 1)
}

//go:linkname nudResetInvalidFields z.gfire.dev/gvx/pkg/tcpip/stack.(*NUDConfigurations).resetInvalidFields
func nudResetInvalidFields(c *stack.NUDConfigurations)

func nudConfigString(c stack.NUDConfigurations) string {
	return fmt.Sprintf("%d/%t/%g/%g/%d/%t/%d/%d/%d/%d/%d", c.BaseReachableTime, c.LearnBaseReachableTime, c.MinRandomFactor, c.MaxRandomFactor,
		c.RetransmitTimer, c.LearnRetransmitTimer, c.DelayFirstProbeTime, c.MaxMulticastProbes, c.MaxUnicastProbes, c.MaxAnycastDelayTime,
		c.MaxReachabilityConfirmations)
}

func goldenStackNUD(w *bufio.Writer, r *rand.Rand) {
	// math/rand.Rand methods.
	for i := 0; i < 50; i++ {
		seed := int64(r.Uint64())
		g := mrand.New(&splitMixSource{s: uint64(seed)})
		var outs []string
		for k := 0; k < 20; k++ {
			switch r.IntN(8) {
			case 0:
				outs = append(outs, fmt.Sprintf("f32:%g", g.Float32()))
			case 1:
				outs = append(outs, fmt.Sprintf("f64:%g", g.Float64()))
			case 2:
				n := int64(1 + r.IntN(1000))
				if r.IntN(2) == 0 {
					n = int64(r.Uint64()>>1) + 1
				}
				outs = append(outs, fmt.Sprintf("i63n:%d:%d", n, g.Int63n(n)))
			case 3:
				n := 1 + r.IntN(1<<20)
				outs = append(outs, fmt.Sprintf("intn:%d:%d", n, g.Intn(n)))
			case 4:
				outs = append(outs, fmt.Sprintf("u32:%d", g.Uint32()))
			case 5:
				outs = append(outs, fmt.Sprintf("u64:%d", g.Uint64()))
			case 6:
				n := r.IntN(8)
				outs = append(outs, fmt.Sprintf("perm:%d:%v", n, strings.Trim(strings.Join(strings.Fields(fmt.Sprint(g.Perm(n))), "."), "[]")))
			case 7:
				n := r.IntN(8)
				a := make([]int, n)
				for j := range a {
					a[j] = j
				}
				g.Shuffle(n, func(i, j int) { a[i], a[j] = a[j], a[i] })
				outs = append(outs, fmt.Sprintf("shuf:%d:%v", n, strings.Trim(strings.Join(strings.Fields(fmt.Sprint(a)), "."), "[]")))
			}
		}
		fmt.Fprintf(w, "rand %d => %s\n", seed, strings.Join(outs, ","))
	}

	d := stack.DefaultNUDConfigurations()
	fmt.Fprintf(w, "nuddefault => %s\n", nudConfigString(d))
	durs := []time.Duration{0, -1, time.Microsecond, time.Millisecond, time.Second, 30 * time.Second, 1 << 62}
	floats := []float32{0, -1, 0.25, 0.5, 1, 1.5, 2, 3e18}
	for i := 0; i < 200; i++ {
		c := stack.NUDConfigurations{
			BaseReachableTime: durs[r.IntN(len(durs))], MinRandomFactor: floats[r.IntN(len(floats))], MaxRandomFactor: floats[r.IntN(len(floats))],
			RetransmitTimer: durs[r.IntN(len(durs))], DelayFirstProbeTime: durs[r.IntN(len(durs))],
			MaxMulticastProbes: uint32(r.IntN(3)), MaxUnicastProbes: uint32(r.IntN(3)), MaxAnycastDelayTime: durs[r.IntN(len(durs))],
			MaxReachabilityConfirmations: uint32(r.IntN(3)), LearnBaseReachableTime: r.IntN(2) == 0, LearnRetransmitTimer: r.IntN(2) == 0,
		}
		in := nudConfigString(c)
		nudResetInvalidFields(&c)
		fmt.Fprintf(w, "nudreset %s => %s\n", in, nudConfigString(c))
	}

	// NUDState.ReachableTime across clock moves and config changes.
	for i := 0; i < 60; i++ {
		seed := int64(r.Uint64())
		clock := faketime.NewManualClock()
		c := stack.DefaultNUDConfigurations()
		s := stack.NewNUDState(c, clock, mrand.New(&splitMixSource{s: uint64(seed)}))
		var ops, outs []string
		for k := 0; k < 10; k++ {
			switch r.IntN(4) {
			case 0:
				adv := time.Duration(r.IntN(3)) * time.Hour
				clock.Advance(adv)
				ops = append(ops, fmt.Sprintf("adv:%d", adv))
			case 1:
				c.BaseReachableTime = durs[r.IntN(len(durs))]
				c.MinRandomFactor = floats[r.IntN(len(floats))]
				c.MaxRandomFactor = floats[r.IntN(len(floats))]
				s.SetConfig(c)
				ops = append(ops, fmt.Sprintf("cfg:%d:%g:%g", c.BaseReachableTime, c.MinRandomFactor, c.MaxRandomFactor))
			default:
				ops = append(ops, "rt")
			}
			outs = append(outs, fmt.Sprintf("%d", s.ReachableTime()))
		}
		fmt.Fprintf(w, "nudstate %d %s => %s\n", seed, strings.Join(ops, ","), strings.Join(outs, ","))
	}
}
