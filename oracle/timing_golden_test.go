package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/timing"
	"z.gfire.dev/gvx/runsc/starttime"
)

// timingCapture is a log.Emitter that records formatted messages.
type timingCapture struct{ w *bufio.Writer }

func (c timingCapture) Emit(_ int, level log.Level, _ time.Time, format string, v ...any) {
	msg := fmt.Sprintf(format, v...)
	lines := strings.Split(msg, "\n")
	fmt.Fprintf(c.w, "log %s %d\n", level.String()[:1], len(lines))
	for _, l := range lines {
		fmt.Fprintf(c.w, "> %s\n", l)
	}
}

func timingJSON(w *bufio.Writer, e *timing.ExportedTimeline) {
	b, err := json.Marshal(e)
	if err != nil {
		fmt.Fprintf(w, "jsonerr %v\n", err)
		return
	}
	fmt.Fprintf(w, "json %s\n", b)
}

// TestGoldenTiming writes timing.txt and starttime.txt when GVX_GOLDEN_TIMING
// names a directory (see goldenTiming). Scenarios run in synctest bubbles,
// whose clocks start at 2000-01-01 00:00:00 UTC; the golden step sets TZ=UTC.
// The C# twins of the scenarios live in tests/Gvx.Tests/TimingGoldenTests.cs.
//
//	scenario <name>
//	log <W|I|D> <n>      followed by n lines "> <text>" of one log message
//	json <json>          json.Marshal of Timer.Export
//	panic <message>
//	reached <time> | reached-err <message>
func TestGoldenTiming(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_TIMING")
	if dir == "" {
		t.Skip("GVX_GOLDEN_TIMING is not set")
	}
	oldTarget, oldLevel := log.Log().Emitter, log.Log().Level
	defer func() {
		log.SetTarget(oldTarget)
		log.SetLevel(oldLevel)
	}()
	err := createText(filepath.Join(dir, "timing.txt"), func(w *bufio.Writer) {
		log.SetTarget(timingCapture{w})
		log.SetLevel(log.Debug)
		for _, s := range timingScenarios {
			fmt.Fprintf(w, "scenario %s\n", s.name)
			synctest.Test(t, func(t *testing.T) { s.fn(w, dir) })
		}
		log.SetLevel(log.Info)
		fmt.Fprintln(w, "scenario info-level")
		synctest.Test(t, func(t *testing.T) { timingBasic(w, dir) })
	})
	if err != nil {
		t.Fatal(err)
	}
	// starttime reads its environment once per process.
	t.Setenv("RUNSC_START_TIME_NANOS", "946684800123456789")
	t.Setenv("RUNSC_REEXEC_TIME_NANOS", "946684801000000500")
	err = createText(filepath.Join(dir, "starttime.txt"), func(w *bufio.Writer) {
		log.SetTarget(timingCapture{w})
		log.SetLevel(log.Debug)
		synctest.Test(t, func(t *testing.T) {
			fmt.Fprintf(w, "get %d\n", starttime.Get().UnixNano())
			fmt.Fprintf(w, "gostart %d\n", starttime.GoStartTime().UnixNano())
			tm := starttime.Timer("boot")
			time.Sleep(time.Millisecond)
			timingJSON(w, tm.Export())
			envs := [][]string{
				nil,
				{"A=1", "RUNSC_START_TIME_NANOS=5", "B", "RUNSC_REEXEC_TIME_NANOS=6=7", "RUNSC_START_TIME_NANOSX=1"},
				{"RUNSC_REEXEC_TIME_NANOS", "=x"},
			}
			for _, env := range envs {
				fmt.Fprintf(w, "spawn %q %q\n", env, starttime.SpawnEnviron(env))
				fmt.Fprintf(w, "reexec %q %q\n", env, starttime.ReexecEnviron(env))
			}
		})
	})
	if err != nil {
		t.Fatal(err)
	}
}

var timingScenarios = []struct {
	name string
	fn   func(w *bufio.Writer, dir string)
}{
	{"basic", timingBasic},
	{"seconds", timingSeconds},
	{"minutes", timingMinutes},
	{"orphan", timingOrphan},
	{"invalid", timingInvalid},
	{"ties", timingTies},
	{"waiting", timingWaiting},
	{"export", timingExport},
}

func timingBasic(w *bufio.Writer, _ string) {
	tm := timing.New("basic", time.Now())
	time.Sleep(1500 * time.Microsecond)
	tm.Reached("a")
	c := tm.Fork("child")
	time.Sleep(700 * time.Microsecond)
	c.Reached("c1")
	time.Sleep(300*time.Microsecond + 7)
	c.End()
	time.Sleep(2 * time.Millisecond)
	tm.Log()
	timingJSON(w, tm.Export())
}

func timingSeconds(w *bufio.Writer, _ string) {
	start := time.Now()
	tm := timing.New("seconds é-ünï", start)
	time.Sleep(250 * time.Millisecond)
	kids := tm.MultiFork([]string{"k0", "k1", "k2"})
	time.Sleep(123456789)
	kids[0].Reached("k0a")
	kids[1].ReachedAt("early", start.Add(-time.Millisecond))
	l := kids[1].Lease()
	l.Reached("leased")
	g := l.Fork("grand")
	time.Sleep(333 * time.Millisecond)
	g.End()
	kids[0].End()
	tr := l.Transfer()
	l.End()
	l.Reached("ignored")
	time.Sleep(1100 * time.Millisecond)
	tr.End()
	kids[2].Reached("k2a")
	time.Sleep(10 * time.Millisecond)
	kids[2].End()
	kids[2].End()
	var nilT *timing.Timeline
	nilT.Reached("x")
	nilT.End()
	var nilL *timing.Lease
	nilL.End()
	var nilTimer *timing.Timer
	fmt.Fprintf(w, "nil %d %v %v\n", len(nilTimer.MultiFork([]string{"a", "b"})), nilTimer.Fork("x") == nil, nilTimer.StartTime().IsZero())
	tm.Log()
	timingJSON(w, tm.Export())
}

func timingMinutes(w *bufio.Writer, _ string) {
	tm := timing.New("minutes", time.Now())
	time.Sleep(2*time.Minute + 3*time.Second + 456*time.Millisecond)
	c := tm.Fork("slow")
	time.Sleep(61*time.Second + 999*time.Millisecond)
	c.Reached("halfway")
	time.Sleep(5 * time.Hour)
	c.End()
	time.Sleep(1)
	tm.Log()
	timingJSON(w, tm.Export())
}

func timingOrphan(w *bufio.Writer, _ string) {
	o := timing.OrphanTimeline("orph", time.Now())
	time.Sleep(time.Millisecond)
	o.Reached("o1")
	o.End()
	fmt.Fprintf(w, "%s\n", catch("ok", func() { o.Fork("x") }))
	fmt.Fprintf(w, "%s\n", catch("ok", func() { o.MultiFork([]string{"x"}) }))
	time.Sleep(time.Millisecond)
	tm := timing.New("adopter", time.Now())
	time.Sleep(time.Millisecond)
	tm.Adopt(o)
	fmt.Fprintf(w, "%s\n", catch("ok", func() { tm.Adopt(o) }))
	time.Sleep(2 * time.Millisecond)
	o.Reached("o2")
	f := o.Fork("of")
	o.End()
	o.End()
	time.Sleep(time.Millisecond)
	f.End()
	tm.Log()
	timingJSON(w, tm.Export())
}

func timingInvalid(w *bufio.Writer, _ string) {
	tm := timing.New("inv", time.Now())
	c := tm.Fork("c")
	time.Sleep(time.Millisecond)
	c.Invalidate("bad <thing>")
	c.Invalidate("again")
	l := c.Lease()
	l.Invalidate("lease")
	c.End()
	g := tm.Fork("g")
	g.Invalidate("second\nline")
	g.End()
	fmt.Fprintf(w, "%s\n", catch("ok", func() { l.End(); l.Transfer() }))
	tm.Log()
	timingJSON(w, tm.Export())
}

// timingTies makes many events share timestamps, so the result depends on
// sort.Slice's unstable order.
func timingTies(w *bufio.Writer, _ string) {
	start := time.Now()
	tm := timing.New("ties", start)
	var names []string
	for i := 0; i < 24; i++ {
		names = append(names, fmt.Sprintf("t%02d", i))
	}
	kids := tm.MultiFork(names)
	for i, k := range kids {
		for j := 0; j < 3; j++ {
			k.ReachedAt(fmt.Sprintf("m%d", j), start.Add(time.Duration((i*7+j*3)%5)*time.Millisecond))
		}
	}
	time.Sleep(4 * time.Millisecond)
	for i, k := range kids {
		if i%3 == 0 {
			k.End()
		}
	}
	tm.Reached("mid")
	time.Sleep(time.Millisecond)
	for i, k := range kids {
		if i%3 != 0 {
			k.End()
		}
	}
	tm.ReachedAt("same", start)
	tm.Log()
	timingJSON(w, tm.Export())
}

func timingWaiting(w *bufio.Writer, _ string) {
	tm := timing.New("waiting", time.Now())
	c := tm.Fork("late")
	time.Sleep(time.Millisecond)
	go func() {
		time.Sleep(5 * time.Millisecond)
		c.End()
	}()
	tm.Log()
	timingJSON(w, tm.Export())
}

func timingExport(w *bufio.Writer, dir string) {
	tm := timing.New("exp <&> \u2028 é \x01 \"q\"", time.Now())
	time.Sleep(1)
	tm.Reached("r1")
	c := tm.Fork("c\t1")
	time.Sleep(999999999)
	c.End()
	e := tm.Export()
	timingJSON(w, e)
	b, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		panic(err)
	}
	p := filepath.Join(dir, "export.json")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		panic(err)
	}
	r, err := timing.ReadExportedTimeline(p)
	if err != nil {
		panic(err)
	}
	timingJSON(w, r)
	for _, name := range []string{"r1", "nope \"x\""} {
		if when, err := r.Reached(name); err != nil {
			fmt.Fprintf(w, "reached-err %v\n", err)
		} else {
			fmt.Fprintf(w, "reached %s\n", when.Format(time.RFC3339Nano))
		}
	}
	// A foreign offset and a fraction keep their meaning.
	var x timing.ExportedTimeline
	if err := json.Unmarshal([]byte(`{"NAME":"n","start":"2001-02-03T04:05:06.5+05:30","end":"2001-02-03T04:05:06Z","midpoints":[{"name":"m","when":"2001-02-03T04:05:06.000000001-01:00"}],"extra":1,"children":null}`), &x); err != nil {
		panic(err)
	}
	timingJSON(w, &x)
}
