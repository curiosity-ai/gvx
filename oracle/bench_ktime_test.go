package main

// Go side of the ktime comparison. The C# twins live in
// bench/Gvx.Benchmarks/KtimeBench.cs under the same names. Each op runs 1024
// times per iteration.

import (
	"math/rand/v2"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/sentry/ktime"
)

const ktimeBenchOps = 1024

// ktimeBenchValues returns deterministic times and durations, some of which
// saturate.
func ktimeBenchValues() ([]ktime.Time, []time.Duration) {
	r := rand.New(rand.NewPCG(41, 42))
	ts := make([]ktime.Time, ktimeBenchOps)
	ds := make([]time.Duration, ktimeBenchOps)
	for i := range ts {
		ts[i] = ktime.FromNanoseconds(ktimeValue(r))
		ds[i] = time.Duration(ktimeValue(r))
	}
	return ts, ds
}

type ktimeBenchListener struct{ n uint64 }

func (l *ktimeBenchListener) NotifyTimer(exp uint64) { l.n += exp }

func BenchmarkKtime(b *testing.B) {
	b.Run("TimeAddSub", func(b *testing.B) {
		ts, ds := ktimeBenchValues()
		var acc int64
		for b.Loop() {
			for i := 0; i < ktimeBenchOps; i++ {
				t := ts[i].Add(ds[i])
				acc += int64(t.Sub(ts[(i+1)&(ktimeBenchOps-1)]))
			}
		}
		sink += uint64(acc)
	})
	b.Run("SettingAt", func(b *testing.B) {
		ts, ds := ktimeBenchValues()
		ss := make([]ktime.Setting, ktimeBenchOps)
		for i := range ss {
			p := int64(ds[i]) & (1<<32 - 1)
			ss[i] = ktime.Setting{Enabled: i%8 != 0, Next: ts[i], Period: time.Duration(p)}
		}
		var acc uint64
		for b.Loop() {
			for i := 0; i < ktimeBenchOps; i++ {
				s, exp := ss[i].At(ts[(i+7)&(ktimeBenchOps-1)])
				acc += exp + uint64(s.Next.Nanoseconds())
			}
		}
		sink += acc
	})
	b.Run("SyntheticTimerSet", func(b *testing.B) {
		c := &ktime.SyntheticClock{}
		l := &ktimeBenchListener{}
		var timers [16]*ktime.SyntheticTimer
		for i := range timers {
			timers[i] = ktime.NewSyntheticTimer(c, l)
			timers[i].Set(ktime.Setting{Enabled: true, Next: ktime.FromNanoseconds(int64(1000 + i)), Period: 10}, nil)
		}
		for b.Loop() {
			for i := 0; i < ktimeBenchOps; i++ {
				timers[i&15].Set(ktime.Setting{Enabled: true, Next: ktime.FromNanoseconds(int64(1000 + i&255)), Period: 10}, nil)
			}
		}
		sink += l.n
	})
	b.Run("SyntheticClockAdd", func(b *testing.B) {
		c := &ktime.SyntheticClock{}
		l := &ktimeBenchListener{}
		for i := 0; i < 64; i++ {
			t := ktime.NewSyntheticTimer(c, l)
			t.Set(ktime.Setting{Enabled: true, Next: ktime.FromNanoseconds(int64(1 + i)), Period: time.Duration(16 + i)}, nil)
		}
		for b.Loop() {
			for i := 0; i < ktimeBenchOps; i++ {
				c.Add(3)
			}
		}
		sink += l.n
	})
	b.Run("SampledTimerSet", func(b *testing.B) {
		c := &ktimeBenchClock{}
		l := &ktimeBenchListener{}
		t := ktime.NewSampledTimer(c, l)
		defer t.Destroy()
		for b.Loop() {
			for i := 0; i < ktimeBenchOps; i++ {
				t.Set(ktime.Setting{Enabled: true, Next: ktime.FromNanoseconds(int64(1e15 + i)), Period: time.Hour}, nil)
			}
		}
		sink += l.n
	})
}

// ktimeBenchClock is a SampledClock frozen at time 0 that never sends events.
type ktimeBenchClock struct {
	ktime.WallRateClock
	ktime.NoClockEvents
}

func (*ktimeBenchClock) Now() ktime.Time { return ktime.ZeroTime }

func (c *ktimeBenchClock) NewTimer(l ktime.Listener) ktime.Timer { return ktime.NewSampledTimer(c, l) }
