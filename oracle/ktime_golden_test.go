package main

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"z.gfire.dev/gvx/pkg/sentry/ktime"
)

// ktimeFakeClock is a SampledClock that reads the synctest bubble's clock.
// It reads offset + rate*elapsed, so it runs rate times faster than wall
// time. WallTimeUntil rounds up, so the timer never wakes early and spins.
type ktimeFakeClock struct {
	ktime.ClockEventsQueue
	start  time.Time
	offset int64
	rate   int64
}

func (c *ktimeFakeClock) Now() ktime.Time {
	return ktime.FromNanoseconds(c.offset + c.rate*int64(time.Since(c.start)))
}

func (c *ktimeFakeClock) WallTimeUntil(t, now ktime.Time) time.Duration {
	d := int64(t.Sub(now))
	if d <= 0 {
		return time.Duration(d)
	}
	return time.Duration((d-1)/c.rate + 1)
}

func (c *ktimeFakeClock) NewTimer(l ktime.Listener) ktime.Timer {
	return ktime.NewSampledTimer(c, l)
}

// ktimeSampledLog collects notifications from timer goroutines.
type ktimeSampledLog struct {
	mu     sync.Mutex
	start  time.Time
	events []ktimeSampledEvent
}

type ktimeSampledEvent struct {
	id      int
	exp     uint64
	elapsed time.Duration
}

type ktimeSampledListener struct {
	id  int
	log *ktimeSampledLog
}

func (l *ktimeSampledListener) NotifyTimer(exp uint64) {
	l.log.mu.Lock()
	defer l.log.mu.Unlock()
	l.log.events = append(l.log.events, ktimeSampledEvent{l.id, exp, time.Since(l.log.start)})
}

// TestGoldenKtimeSampled writes sampled.txt when GVX_GOLDEN_KTIME names a
// directory (see goldenKtime). Every operation runs inside one synctest
// bubble and is followed by synctest.Wait, so timer goroutines have handled
// every wakeup due at the current fake time. Each operation line is followed
// by the notifications it caused, "ev <timer> <exp> <elapsed ns>", sorted by
// timer (each timer's own order is kept; timers at the same instant run in
// any order).
//
//	clock <c> <offset> <rate>
//	new <i> <c>
//	set <i> <setting> = <now> <old setting>
//	get <i> = <now> <setting>
//	swc <i> <c> <setting> = <now> <old setting>     SetWithClock
//	sc <i> <c> <setting>                            SetClock
//	sleep <ns>
//	jump <c> <delta>                                offset += delta; ClockEventSet
//	rate <c> <rate>                                 keeps Now; ClockEventRateIncrease
//	pause <i> | resume <i> | destroy <i>
func TestGoldenKtimeSampled(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_KTIME")
	if dir == "" {
		t.Skip("GVX_GOLDEN_KTIME is not set")
	}
	err := createText(filepath.Join(dir, "sampled.txt"), func(w *bufio.Writer) {
		synctest.Test(t, func(t *testing.T) { ktimeSampledRun(w) })
	})
	if err != nil {
		t.Fatal(err)
	}
}

func ktimeSampledRun(w *bufio.Writer) {
	r := rand.New(rand.NewPCG(37, 38))
	log := &ktimeSampledLog{start: time.Now()}
	clocks := []*ktimeFakeClock{
		{start: log.start, offset: 1000, rate: 1},
		{start: log.start, offset: 5e9, rate: 3},
	}
	for i, c := range clocks {
		fmt.Fprintf(w, "clock %d %d %d\n", i, c.offset, c.rate)
	}
	type timerState struct {
		t         *ktime.SampledTimer
		clock     int
		paused    bool
		destroyed bool
	}
	var timers []*timerState
	flush := func() {
		synctest.Wait()
		log.mu.Lock()
		evs := log.events
		log.events = nil
		log.mu.Unlock()
		sort.SliceStable(evs, func(i, j int) bool { return evs[i].id < evs[j].id })
		for _, e := range evs {
			fmt.Fprintf(w, "ev %d %d %d\n", e.id, e.exp, int64(e.elapsed))
		}
	}
	randSetting := func(c int) ktime.Setting {
		now := clocks[c].Now().Nanoseconds()
		var next int64
		switch r.IntN(4) {
		case 0:
			next = now - r.Int64N(50e6)
		default:
			next = now + r.Int64N(500e6)
		}
		var period int64
		switch r.IntN(3) {
		case 0:
		case 1:
			period = 20e6 + r.Int64N(80e6)
		default:
			period = 50e6 + r.Int64N(500e6)
		}
		return ktime.Setting{Enabled: r.IntN(6) != 0, Next: ktime.FromNanoseconds(next), Period: time.Duration(period)}
	}
	// live picks a timer that is neither destroyed nor paused, or -1.
	live := func() int {
		var ids []int
		for i, ts := range timers {
			if !ts.destroyed && !ts.paused {
				ids = append(ids, i)
			}
		}
		if len(ids) == 0 {
			return -1
		}
		return ids[r.IntN(len(ids))]
	}
	for op := 0; op < 1200; op++ {
		k := r.IntN(24)
		i := live()
		if i < 0 && k >= 2 && k < 12 {
			k = 0
		}
		switch {
		case k < 2:
			c := r.IntN(len(clocks))
			i := len(timers)
			timers = append(timers, &timerState{t: ktime.NewSampledTimer(clocks[c], &ktimeSampledListener{i, log}), clock: c})
			fmt.Fprintf(w, "new %d %d\n", i, c)
		case k < 6:
			s := randSetting(timers[i].clock)
			now, old := timers[i].t.Set(s, nil)
			fmt.Fprintf(w, "set %d %s = %d %s\n", i, ktimeSetting(s), now.Nanoseconds(), ktimeSetting(old))
		case k < 8:
			now, s := timers[i].t.Get()
			fmt.Fprintf(w, "get %d = %d %s\n", i, now.Nanoseconds(), ktimeSetting(s))
		case k < 10:
			c := r.IntN(len(clocks))
			s := randSetting(c)
			now, old := timers[i].t.SetWithClock(clocks[c], s, nil)
			timers[i].clock = c
			fmt.Fprintf(w, "swc %d %d %s = %d %s\n", i, c, ktimeSetting(s), now.Nanoseconds(), ktimeSetting(old))
		case k < 11:
			c := r.IntN(len(clocks))
			s := randSetting(c)
			timers[i].t.SetClock(clocks[c], s)
			timers[i].clock = c
			fmt.Fprintf(w, "sc %d %d %s\n", i, c, ktimeSetting(s))
		case k < 12:
			if r.IntN(3) == 0 {
				timers[i].t.Destroy()
				timers[i].destroyed = true
				fmt.Fprintf(w, "destroy %d\n", i)
			} else {
				timers[i].t.Pause()
				timers[i].paused = true
				fmt.Fprintf(w, "pause %d\n", i)
			}
		case k < 13:
			for j, ts := range timers {
				if ts.paused && !ts.destroyed {
					ts.t.Resume()
					ts.paused = false
					fmt.Fprintf(w, "resume %d\n", j)
					break
				}
			}
		case k < 14:
			c := r.IntN(len(clocks))
			d := r.Int64N(2e9) - 1e9
			clocks[c].offset += d
			clocks[c].Notify(ktime.ClockEventSet)
			fmt.Fprintf(w, "jump %d %d\n", c, d)
		case k < 15:
			c := clocks[r.IntN(len(clocks))]
			ci := 0
			if c == clocks[1] {
				ci = 1
			}
			now := c.Now().Nanoseconds()
			c.rate = 1 + r.Int64N(4)
			c.offset = now - c.rate*int64(time.Since(c.start))
			c.Notify(ktime.ClockEventRateIncrease)
			fmt.Fprintf(w, "rate %d %d\n", ci, c.rate)
		default:
			d := r.Int64N(300e6)
			if r.IntN(4) == 0 {
				d = r.Int64N(5e6)
			}
			time.Sleep(time.Duration(d))
			fmt.Fprintf(w, "sleep %d\n", d)
		}
		flush()
	}
	for _, ts := range timers {
		if !ts.destroyed {
			ts.t.Destroy()
		}
	}
	synctest.Wait()
}
