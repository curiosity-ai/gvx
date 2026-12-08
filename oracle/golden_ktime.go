package main

// Golden data for pkg/sentry/ktime. time.txt and setting.txt hold arithmetic
// vectors. synthetic.txt replays random operations on a SyntheticClock and
// its timers. sampled.txt comes from TestGoldenKtimeSampled, which drives
// real SampledTimers inside a testing/synctest bubble.

import (
	"bufio"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
)

func init() { registerGolden("ktime", goldenKtime) }

var ktimeEdges = []int64{
	math.MinInt64, math.MinInt64 + 1, math.MinInt64 / 2, -1e18, -9223372037, -9223372036,
	-1e9 - 1, -1e9, -999999999, -1000, -999, -1, 0, 1, 2, 999, 1000, 999999, 1e6,
	999999999, 1e9, 1e9 + 1, 9223372036, 9223372037, 9223372036854775, 1e18,
	math.MaxInt64 / 2, math.MaxInt64 - 1e9, math.MaxInt64 - 1, math.MaxInt64,
}

// ktimeValue returns an int64 biased toward overflow boundaries.
func ktimeValue(r *rand.Rand) int64 {
	switch r.IntN(5) {
	case 0:
		return ktimeEdges[r.IntN(len(ktimeEdges))]
	case 1:
		return ktimeEdges[r.IntN(len(ktimeEdges))] + r.Int64N(2001) - 1000
	case 2:
		return r.Int64N(2e12) - 1e12
	case 3:
		return r.Int64N(4e9) - 2e9
	default:
		v := r.Int64()
		if r.IntN(2) == 0 {
			v = -v
		}
		return v
	}
}

func ktimeBool(b bool) int {
	if b {
		return 1
	}
	return 0
}

func ktimeErr(err error) string {
	switch err {
	case nil:
		return "nil"
	case linuxerr.EINVAL:
		return "EINVAL"
	}
	panic(fmt.Sprintf("unexpected error %v", err))
}

func ktimeSetting(s ktime.Setting) string {
	return fmt.Sprintf("%d %d %d", ktimeBool(s.Enabled), s.Next.Nanoseconds(), int64(s.Period))
}

// ktimeFixedClock is a Clock that always reads now.
type ktimeFixedClock struct{ now ktime.Time }

func (c ktimeFixedClock) Now() ktime.Time                     { return c.now }
func (c ktimeFixedClock) NewTimer(ktime.Listener) ktime.Timer { panic("unused") }

func goldenKtime(dir string) error {
	if err := createText(filepath.Join(dir, "time.txt"), ktimeTimeVectors); err != nil {
		return err
	}
	if err := createText(filepath.Join(dir, "setting.txt"), ktimeSettingVectors); err != nil {
		return err
	}
	if err := createText(filepath.Join(dir, "synthetic.txt"), ktimeSyntheticVectors); err != nil {
		return err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenKtimeSampled$", ".")
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_KTIME="+abs)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}

// ktimeTimeVectors writes time.txt, one operation per line:
//
//	add <t> <d> <t.Add(d)>
//	addtime <t> <u> <t.AddTime(u)>
//	sub <t> <u> <t.Sub(u)> <before> <after> <equal>
//	fs <s> <FromSeconds(s)>
//	fu <s> <ns> <FromUnix(s, ns)>
//	conv <t> <us> <s> <unix s> <unix ns> <timespec> <timeval> <statx> <time_t> <IsMin> <IsZero> <String>
//	fts <sec> <nsec> <FromTimespec>
//	ftv <sec> <usec> <FromTimeval>
func ktimeTimeVectors(w *bufio.Writer) {
	r := rand.New(rand.NewPCG(31, 32))
	for i := 0; i < 4000; i++ {
		t, d := ktime.FromNanoseconds(ktimeValue(r)), ktimeValue(r)
		fmt.Fprintf(w, "add %d %d %d\n", t.Nanoseconds(), d, t.Add(time.Duration(d)).Nanoseconds())
		u := ktime.FromNanoseconds(ktimeValue(r))
		if i%7 == 0 {
			u = t
		}
		fmt.Fprintf(w, "addtime %d %d %d\n", t.Nanoseconds(), u.Nanoseconds(), t.AddTime(u).Nanoseconds())
		fmt.Fprintf(w, "sub %d %d %d %d %d %d\n", t.Nanoseconds(), u.Nanoseconds(), int64(t.Sub(u)), ktimeBool(t.Before(u)), ktimeBool(t.After(u)), ktimeBool(t.Equal(u)))
	}
	for i := 0; i < 1000; i++ {
		s, ns := ktimeValue(r), ktimeValue(r)
		if i%3 == 0 {
			ns = r.Int64N(1e9)
		}
		fmt.Fprintf(w, "fs %d %d\n", s, ktime.FromSeconds(s).Nanoseconds())
		fmt.Fprintf(w, "fu %d %d %d\n", s, ns, ktime.FromUnix(s, ns).Nanoseconds())
	}
	for i := 0; i < 1500; i++ {
		v := ktimeValue(r)
		if i < len(ktimeEdges) {
			v = ktimeEdges[i]
		}
		t := ktime.FromNanoseconds(v)
		us, uns := t.Unix()
		ts, tv, sx := t.Timespec(), t.Timeval(), t.StatxTimestamp()
		fmt.Fprintf(w, "conv %d %d %d %d %d %d.%d %d.%d %d.%d %d %d %d %s\n", v, t.Microseconds(), t.Seconds(), us, uns,
			ts.Sec, ts.Nsec, tv.Sec, tv.Usec, sx.Sec, sx.Nsec, t.TimeT(), ktimeBool(t.IsMin()), ktimeBool(t.IsZero()), t.String())
	}
	for i := 0; i < 1000; i++ {
		sec, nsec := ktimeValue(r), ktimeValue(r)
		if i%2 == 0 {
			nsec = r.Int64N(1e9)
		}
		fmt.Fprintf(w, "fts %d %d %d\n", sec, nsec, ktime.FromTimespec(linux.Timespec{Sec: sec, Nsec: nsec}).Nanoseconds())
		usec := r.Int64N(1e6)
		if i%5 == 0 {
			usec = ktimeValue(r)
		}
		fmt.Fprintf(w, "ftv %d %d %d\n", sec, usec, ktime.FromTimeval(linux.Timeval{Sec: sec, Usec: usec}).Nanoseconds())
	}
}

// ktimePeriod returns a timer period, mostly small and positive.
func ktimePeriod(r *rand.Rand) int64 {
	switch r.IntN(6) {
	case 0:
		return 0
	case 1:
		return ktimeValue(r)
	case 2:
		return 1 + r.Int64N(10)
	default:
		return 1 + r.Int64N(5e9)
	}
}

// ktimeSettingVectors writes setting.txt, one operation per line:
//
//	at <setting> <now> <setting'> <exp>
//	spec <value> <interval> <now> <err> <setting>
//	abs <value> <interval> <err> <setting>
//	its <interval sec> <interval nsec> <value sec> <value nsec> <abs> <now> <err> <setting>
//	sfs <setting> <now> <value> <period> <interval sec.nsec> <value sec.nsec>
//
// A setting is "<enabled> <next> <period>".
func ktimeSettingVectors(w *bufio.Writer) {
	r := rand.New(rand.NewPCG(33, 34))
	for i := 0; i < 6000; i++ {
		s := ktime.Setting{Enabled: r.IntN(5) != 0, Next: ktime.FromNanoseconds(ktimeValue(r)), Period: time.Duration(ktimePeriod(r))}
		now := ktime.FromNanoseconds(ktimeValue(r))
		if r.IntN(2) == 0 {
			// Nearby times exercise exact expiration counts.
			now = s.Next.Add(time.Duration(r.Int64N(1e11) - 1e10))
		}
		s2, exp := s.At(now)
		fmt.Fprintf(w, "at %s %d %s %d\n", ktimeSetting(s), now.Nanoseconds(), ktimeSetting(s2), exp)
	}
	for i := 0; i < 1500; i++ {
		v, iv, now := ktimeValue(r), ktimePeriod(r), ktime.FromNanoseconds(ktimeValue(r))
		if i%4 == 0 {
			v = 0
		}
		s, err := ktime.SettingFromSpecAt(time.Duration(v), time.Duration(iv), now)
		fmt.Fprintf(w, "spec %d %d %d %s %s\n", v, iv, now.Nanoseconds(), ktimeErr(err), ktimeSetting(s))
		s, err = ktime.SettingFromAbsSpec(ktime.FromNanoseconds(v), time.Duration(iv))
		fmt.Fprintf(w, "abs %d %d %s %s\n", v, iv, ktimeErr(err), ktimeSetting(s))
	}
	for i := 0; i < 1500; i++ {
		its := linux.Itimerspec{
			Interval: linux.Timespec{Sec: ktimeValue(r) / 1e9, Nsec: r.Int64N(1e9)},
			Value:    linux.Timespec{Sec: ktimeValue(r), Nsec: r.Int64N(1e9)},
		}
		if i%3 == 0 {
			its.Value.Sec = r.Int64N(100)
		}
		if i%11 == 0 {
			its.Value = linux.Timespec{}
		}
		abs := r.IntN(2) == 0
		now := ktime.FromNanoseconds(ktimeValue(r))
		s, err := ktime.SettingFromItimerspec(its, abs, ktimeFixedClock{now})
		fmt.Fprintf(w, "its %d %d %d %d %d %d %s %s\n", its.Interval.Sec, its.Interval.Nsec, its.Value.Sec, its.Value.Nsec, ktimeBool(abs), now.Nanoseconds(), ktimeErr(err), ktimeSetting(s))
	}
	for i := 0; i < 1500; i++ {
		s := ktime.Setting{Enabled: r.IntN(4) != 0, Next: ktime.FromNanoseconds(ktimeValue(r)), Period: time.Duration(ktimePeriod(r))}
		now := ktime.FromNanoseconds(ktimeValue(r))
		v, p := ktime.SpecFromSetting(now, s)
		its := ktime.ItimerspecFromSetting(now, s)
		fmt.Fprintf(w, "sfs %s %d %d %d %d.%d %d.%d\n", ktimeSetting(s), now.Nanoseconds(), int64(v), int64(p), its.Interval.Sec, its.Interval.Nsec, its.Value.Sec, its.Value.Nsec)
	}
}

// ktimeRecorder is a Listener that appends "ev <id> <exp>" to a shared log.
type ktimeRecorder struct {
	id  int
	log *[]string
}

func (l *ktimeRecorder) NotifyTimer(exp uint64) {
	*l.log = append(*l.log, fmt.Sprintf("ev %d %d", l.id, exp))
}

// ktimeSyntheticVectors writes synthetic.txt: random operations on one
// SyntheticClock. Each operation line is followed by the events it caused
// ("ev <timer> <exp>" from listeners and "f" when Set calls its function).
//
//	new <i>
//	set <i> <setting> <f> = <now> <old setting>
//	get <i> = <now> <setting>
//	destroy <i>
//	store <ns>
//	add <delta>
//	next = <ok> <ns>
//	now = <ns>
//
// Sequences are separated by "reset" lines, which start a fresh clock.
func ktimeSyntheticVectors(w *bufio.Writer) {
	r := rand.New(rand.NewPCG(35, 36))
	for seq := 0; seq < 60; seq++ {
		fmt.Fprintln(w, "reset")
		var log []string
		c := &ktime.SyntheticClock{}
		var timers []*ktime.SyntheticTimer
		flush := func() {
			for _, l := range log {
				fmt.Fprintln(w, l)
			}
			log = log[:0]
		}
		// A small set of expiration times makes ties common.
		base := []int64{0, 5, 10, 10, 100, 1000, 1e6}
		for op := 0; op < 150; op++ {
			now := c.Now().Nanoseconds()
			switch k := r.IntN(20); {
			case k < 2 || len(timers) == 0:
				i := len(timers)
				timers = append(timers, ktime.NewSyntheticTimer(c, &ktimeRecorder{id: i, log: &log}))
				fmt.Fprintf(w, "new %d\n", i)
			case k < 10:
				i := r.IntN(len(timers))
				var next int64
				switch r.IntN(4) {
				case 0:
					next = base[r.IntN(len(base))]
				case 1:
					next = now - r.Int64N(50)
				default:
					next = now + r.Int64N(200)
				}
				var period int64
				switch r.IntN(3) {
				case 0:
				case 1:
					period = 1 + r.Int64N(10)
				default:
					period = 1 + r.Int64N(300)
				}
				s := ktime.Setting{Enabled: r.IntN(6) != 0, Next: ktime.FromNanoseconds(next), Period: time.Duration(period)}
				var f func()
				fs := r.IntN(2) == 0
				if fs {
					f = func() { log = append(log, "f") }
				}
				t, old := timers[i].Set(s, f)
				fmt.Fprintf(w, "set %d %s %d = %d %s\n", i, ktimeSetting(s), ktimeBool(fs), t.Nanoseconds(), ktimeSetting(old))
			case k < 12:
				i := r.IntN(len(timers))
				t, s := timers[i].Get()
				fmt.Fprintf(w, "get %d = %d %s\n", i, t.Nanoseconds(), ktimeSetting(s))
			case k < 13:
				i := r.IntN(len(timers))
				timers[i].Destroy()
				fmt.Fprintf(w, "destroy %d\n", i)
			case k < 15:
				ns := now + r.Int64N(300) - 20
				if ns < 0 {
					ns = 0
				}
				fmt.Fprintf(w, "store %d\n", ns)
				c.Store(ktime.FromNanoseconds(ns))
			case k < 18:
				d := r.Int64N(150)
				fmt.Fprintf(w, "add %d\n", d)
				c.Add(time.Duration(d))
			case k < 19:
				t, ok := c.NextExpiration()
				fmt.Fprintf(w, "next = %d %d\n", ktimeBool(ok), t.Nanoseconds())
			default:
				fmt.Fprintf(w, "now = %d\n", c.Now().Nanoseconds())
			}
			flush()
		}
	}
}
