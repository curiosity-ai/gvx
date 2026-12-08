package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/timerfd"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
)

// TestGoldenTimerfd writes timerfd/scripts.txt when GVX_GOLDEN_TIMERFD names
// a directory (see the timerfd step in golden_sentryfs.go). The scripts run
// in one synctest bubble; every command is followed by synctest.Wait, so
// timer goroutines have handled every wakeup due at the current fake time.
// Clocks are ktimeFakeClocks (ktime_golden_test.go). Commands added to
// sfState:
//
//	clock <c> <offset> <rate>
//	tfd <fd> <c> [nonblock]
//	tset <fd> <c> <enabled> <next> <period>   next is relative to clock c
//	tget <fd>
//	tclock <fd>
//	tpause <fd> | tresume <fd>
//	sleep <ns>
//	jump <c> <delta>
func TestGoldenTimerfd(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_TIMERFD")
	if dir == "" {
		t.Skip("GVX_GOLDEN_TIMERFD is not set")
	}
	err := createText(filepath.Join(dir, "scripts.txt"), func(w *bufio.Writer) {
		synctest.Test(t, func(t *testing.T) {
			for _, script := range tfScripts {
				tfRun(w, script)
			}
		})
	})
	if err != nil {
		t.Fatal(err)
	}
}

func tfSetting(s ktime.Setting) string {
	return fmt.Sprintf("%t/%d/%d", s.Enabled, s.Next.Nanoseconds(), int64(s.Period))
}

func tfRun(w *bufio.Writer, script string) {
	sf := &sfState{}
	start := time.Now()
	var clocks []*ktimeFakeClock
	for _, line := range strings.Split(strings.TrimSpace(script), "\n") {
		line = strings.TrimSpace(line)
		f := strings.Fields(line)
		var res string
		switch f[0] {
		case "clock":
			clocks = append(clocks, &ktimeFakeClock{start: start, offset: vtInt(f[2]), rate: vtInt(f[3])})
			res = "ok"
		case "tfd":
			var flags uint32 = linux.O_RDWR
			if vtHas(f[3:], "nonblock") {
				flags |= linux.O_NONBLOCK
			}
			st := sf.vt
			nfd, err := timerfd.New(st.ctx, st.vfs, clocks[vtInt(f[2])], flags)
			if err != nil {
				res = sfErr(err)
				break
			}
			st.fds[f[1]] = nfd
			res = fmt.Sprintf("ok flags=%x %s", nfd.StatusFlags(), st.vdString(nfd.VirtualDentry()))
		case "tset":
			c := clocks[vtInt(f[2])]
			s := ktime.Setting{
				Enabled: f[3] == "1",
				Next:    c.Now().Add(time.Duration(vtInt(f[4]))),
				Period:  time.Duration(vtInt(f[5])),
			}
			tfd := sf.vt.fds[f[1]].Impl().(*timerfd.TimerFileDescription)
			now, old := tfd.SetTime(c, s)
			res = fmt.Sprintf("ok set=%s now=%d old=%s", tfSetting(s), now.Nanoseconds(), tfSetting(old))
		case "tget":
			tfd := sf.vt.fds[f[1]].Impl().(*timerfd.TimerFileDescription)
			now, s := tfd.GetTime()
			res = fmt.Sprintf("ok now=%d %s", now.Nanoseconds(), tfSetting(s))
		case "tclock":
			tfd := sf.vt.fds[f[1]].Impl().(*timerfd.TimerFileDescription)
			res = "ok -1"
			for i, c := range clocks {
				if tfd.Clock() == ktime.SampledClock(c) {
					res = fmt.Sprintf("ok %d", i)
				}
			}
		case "tpause":
			sf.vt.fds[f[1]].Impl().(*timerfd.TimerFileDescription).PauseTimer()
			res = "ok"
		case "tresume":
			sf.vt.fds[f[1]].Impl().(*timerfd.TimerFileDescription).ResumeTimer()
			res = "ok"
		case "sleep":
			time.Sleep(time.Duration(vtInt(f[1])))
			res = "ok"
		case "jump":
			c := clocks[vtInt(f[1])]
			c.offset += vtInt(f[2])
			c.Notify(ktime.ClockEventSet)
			res = "ok"
		default:
			res = sf.run(line)
		}
		synctest.Wait()
		fmt.Fprintf(w, "%s => %s\n", line, res)
	}
}

var tfScripts = []string{
	// One-shot and periodic timers, reads, and readiness.
	`newsf
clock 0 1000 1
tfd t 0
fstat t
readiness t 0x5
eread t
watch t w 0x1
tset t 0 1 100000000 0
tget t
sleep 50000000
tget t
readiness t 0x5
eread t
sleep 60000000
log
readiness t 0x5
eread t 4
eread t
eread t
tget t
tset t 0 1 10000000 30000000
sleep 100000000
log
tget t
eread t
sleep 95000000
eread t
tset t 0 0 0 0
sleep 100000000
eread t
log
unwatch t w
close t
numfiles
`,
	// Setting a timer resets its expirations; changing clocks.
	`newsf
clock 0 0 1
clock 1 5000000000 3
tfd t 0 nonblock
tclock t
tset t 0 1 1000000 1000000
sleep 10500000
tset t 0 1 1000000 1000000
eread t
sleep 2500000
tset t 1 1 9000000 0
tclock t
tget t
sleep 2000000
eread t
sleep 1000000
eread t
jump 1 100000000
tset t 1 1 30000000 30000000
jump 1 100000000
eread t
sleep 15000000
eread t
close t
`,
	// Pause and resume, epoll, and expired timers.
	`newsf
clock 0 7 1
epoll p
tfd t 0
ectl p add t 3 0x1 70
tset t 0 1 -5 0
ewait p 4
eread t
ewait p 4
tset t 0 1 5000000 5000000
tpause t
sleep 50000000
tresume t
ewait p 4
eread t
sleep 4000000
eread t
close t
ewait p 4
close p
numfiles
`,
}
