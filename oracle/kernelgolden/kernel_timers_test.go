package kernelgolden

// timers.txt drives interval timers, POSIX timers, and RLIMIT_CPU timers of a
// kernel inside a testing/synctest bubble. The Timekeeper reads the bubble's
// fake clock, and the CPU clock ticker runs on bubble timers, so every timer
// expiration and CPU clock reading is deterministic. Time only advances in
// "sleep" and "pausetime" operations. The scripts keep at most four tasks, so
// the ticker accounts a tick to every running task, and keep timer
// deadlines off the 10 ms grid of CPU clock ticks, so that no two timers
// expire at the same instant.

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"
	_ "unsafe" // for go:linkname

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	sentrytime "z.gfire.dev/gvx/pkg/sentry/time"
)

// The kernel pauses and resumes time around a checkpoint; the oracle calls
// these directly to test timer pausing.
//
//go:linkname kernelPauseTimeLocked z.gfire.dev/gvx/pkg/sentry/kernel.(*Kernel).pauseTimeLocked
func kernelPauseTimeLocked(k *kernel.Kernel, ctx context.Context)

//go:linkname kernelResumeTimeLocked z.gfire.dev/gvx/pkg/sentry/kernel.(*Kernel).resumeTimeLocked
func kernelResumeTimeLocked(k *kernel.Kernel, ctx context.Context)

// kernelBubbleClocks reads the synctest bubble's clock. Realtime is the
// bubble's wall time; the other clocks count from start, plus one second.
type kernelBubbleClocks struct {
	start time.Time
}

func (c *kernelBubbleClocks) Update(bool) sentrytime.UpdateResult { return sentrytime.UpdateResult{} }

func (c *kernelBubbleClocks) GetTime(id sentrytime.ClockID) (int64, error) {
	if id == sentrytime.Realtime {
		return time.Now().UnixNano(), nil
	}
	return int64(time.Since(c.start)) + int64(time.Second), nil
}

func (c *kernelBubbleClocks) MonotonicRawEnabled() bool { return false }

func (c *kernelBubbleClocks) TSCSnapshot() (sentrytime.TSCSnapshot, bool) {
	return sentrytime.TSCSnapshot{}, false
}

// kernelSetExtra records text that dump appends to the next syscall return
// line of t.
func kernelSetExtra(t *kernel.Task, s string) {
	f := kernelCur
	f.waitMu.Lock()
	f.waits[f.k.TaskSet().Root.IDOfTask(t)] = s
	f.waitMu.Unlock()
}

func kernelItimerVal(us int64) linux.Timeval {
	return linux.Timeval{Sec: us / 1e6, Usec: us % 1e6}
}

func kernelFmtItimerVal(v linux.ItimerVal) string {
	return fmt.Sprintf("%d:%d,%d:%d", v.Value.Sec, v.Value.Usec, v.Interval.Sec, v.Interval.Usec)
}

func kernelFmtItimerspec(v linux.Itimerspec) string {
	return fmt.Sprintf("%d,%d", v.Value.ToNsecCapped(), v.Interval.ToNsecCapped())
}

// kernelClock is the timer clock of clockid, as getClock in the syscall
// layer resolves the clocks the scripts use.
func kernelClock(t *kernel.Task, id int32) (ktime.Clock, error) {
	switch id {
	case linux.CLOCK_REALTIME:
		return t.Kernel().RealtimeClock(), nil
	case linux.CLOCK_MONOTONIC:
		return t.Kernel().MonotonicClock(), nil
	case linux.CLOCK_BOOTTIME:
		return t.Kernel().BoottimeClock(), nil
	case linux.CLOCK_PROCESS_CPUTIME_ID:
		return t.ThreadGroup().CPUClock(), nil
	case linux.CLOCK_THREAD_CPUTIME_ID:
		return t.CPUClock(), nil
	}
	return nil, linuxerr.EINVAL
}

// kernelStage2Syscalls adds the handlers of the stage 2 scripts.
func kernelStage2Syscalls(table map[uintptr]kernel.Syscall) {
	sc := func(name string, fn kernel.SyscallFn) kernel.Syscall { return kernel.Syscall{Name: name, Fn: fn} }
	table[36] = sc("getitimer", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		v, err := t.Getitimer(a[0].Int())
		if err != nil {
			return 0, nil, err
		}
		kernelSetExtra(t, "cur="+kernelFmtItimerVal(v))
		return 0, nil, nil
	})
	table[38] = sc("setitimer", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		nv := linux.ItimerVal{Value: kernelItimerVal(a[1].Int64()), Interval: kernelItimerVal(a[2].Int64())}
		old, err := t.Setitimer(a[0].Int(), nv)
		if err != nil {
			return 0, nil, err
		}
		kernelSetExtra(t, "old="+kernelFmtItimerVal(old))
		return 0, nil, nil
	})
	table[222] = sc("timer_create", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		c, err := kernelClock(t, a[0].Int())
		if err != nil {
			return 0, nil, err
		}
		var sev *linux.Sigevent
		if a[1].Int() >= 0 {
			sev = &linux.Sigevent{Notify: a[1].Int(), Signo: a[2].Int(), Tid: a[3].Int(), Value: a[4].Uint64()}
		}
		id, err := t.IntervalTimerCreate(c, sev)
		return uintptr(id), nil, err
	})
	table[223] = sc("timer_settime", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		its := linux.Itimerspec{Value: linux.NsecToTimespec(a[2].Int64()), Interval: linux.NsecToTimespec(a[3].Int64())}
		old, err := t.IntervalTimerSettime(linux.TimerID(a[0].Int()), its, a[1].Int()&linux.TIMER_ABSTIME != 0)
		if err != nil {
			return 0, nil, err
		}
		kernelSetExtra(t, "old="+kernelFmtItimerspec(old))
		return 0, nil, nil
	})
	table[224] = sc("timer_gettime", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		cur, err := t.IntervalTimerGettime(linux.TimerID(a[0].Int()))
		if err != nil {
			return 0, nil, err
		}
		kernelSetExtra(t, "cur="+kernelFmtItimerspec(cur))
		return 0, nil, nil
	})
	table[225] = sc("timer_getoverrun", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		o, err := t.IntervalTimerGetoverrun(linux.TimerID(a[0].Int()))
		return uintptr(o), nil, err
	})
	table[226] = sc("timer_delete", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		return 0, nil, t.IntervalTimerDelete(linux.TimerID(a[0].Int()))
	})
	kernelSeccompSyscalls(table)
	kernelIdentitySyscalls(table)
	kernelPtraceSyscalls(table)
	kernelUsermemSyscalls(table)
	table[302] = sc("prlimit64", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		lim := limits.Limit{Cur: a[0].Uint64(), Max: a[1].Uint64()}
		if _, err := t.ThreadGroup().Limits().Set(limits.CPU, lim, true); err != nil {
			return 0, nil, err
		}
		t.NotifyRlimitCPUUpdated()
		return 0, nil, nil
	})
}

// extraOp runs a stage 2 operation. It returns false for unknown names.
func (f *kernelFixture) extraOp(fs []string, n func(int) uint64) bool {
	tid := func() int { return int(n(1)) }
	switch fs[0] {
	case "sleep":
		time.Sleep(time.Duration(n(1)))
	case "pausetime":
		ctx := f.k.SupervisorContext()
		f.k.Pause()
		kernelPauseTimeLocked(f.k, ctx)
		time.Sleep(time.Duration(n(1)))
		kernelResumeTimeLocked(f.k, ctx)
		f.k.Unpause()
	case "getitimer":
		f.syscall(tid(), 36, n(2))
	case "setitimer":
		f.syscall(tid(), 38, n(2), n(3), n(4))
	case "tcreate":
		f.syscall(tid(), 222, n(2), n(3), n(4), n(5), n(6))
	case "tset":
		f.syscall(tid(), 223, n(2), n(3), n(4), n(5))
	case "tget":
		f.syscall(tid(), 224, n(2))
	case "tover":
		f.syscall(tid(), 225, n(2))
	case "tdel":
		f.syscall(tid(), 226, n(2))
	case "rlimitcpu":
		f.syscall(tid(), 302, n(2), n(3))
	default:
		return f.seccompOp(fs, n)
	}
	return true
}

// dumpHeader prints the clocks when f.cpu is set.
func (f *kernelFixture) dumpHeader() {
	if f.cpu {
		fmt.Fprintf(f.w, "  clock mono=%d cpu=%d\n", f.k.MonotonicClock().Now().Nanoseconds(), f.k.CPUClockNow().Nanoseconds())
	}
}

// dumpExtra appends stage 2 state of t to its dump line.
func (f *kernelFixture) dumpExtra(t *kernel.Task) {
	if f.seccomp && t.ExitState() == kernel.TaskExitNone {
		fmt.Fprintf(f.w, " sc=%d nnp=%v", t.SeccompMode(), t.GetNoNewPrivs())
	}
	if f.identity && t.ExitState() == kernel.TaskExitNone {
		f.dumpIdentity(t)
	}
	if f.ptrace {
		if tracer := t.Tracer(); tracer != nil {
			fmt.Fprintf(f.w, " tr=%d", f.k.TaskSet().Root.IDOfTask(tracer))
		}
	}
	if f.cpu && t.ExitState() == kernel.TaskExitNone {
		s := t.CPUStats()
		fmt.Fprintf(f.w, " cpu=%d,%d", int64(s.UserTime), int64(s.SysTime))
		if t == t.ThreadGroup().Leader() {
			s = t.ThreadGroup().CPUStats()
			fmt.Fprintf(f.w, " tgcpu=%d,%d", int64(s.UserTime), int64(s.SysTime))
		}
	}
}

// kernelBubble runs fn in a synctest bubble. The kernel's CPU clock ticker
// goroutine never exits, so synctest.Test ends with a deadlock panic once fn
// returns; kernelBubble accepts exactly that panic.
func kernelBubble(t *testing.T, fn func(t *testing.T)) {
	done := false
	defer func() {
		if r := recover(); r != nil {
			if !done || !strings.Contains(fmt.Sprint(r), "main bubble goroutine has exited but blocked goroutines remain") {
				panic(r)
			}
		}
	}()
	synctest.Test(t, func(t *testing.T) {
		fn(t)
		done = true
	})
}

// kernelScriptGolden runs script on a fresh kernel and writes path.
func kernelScriptGolden(t *testing.T, path string, bubble, cpu bool, script []string, setups ...func(*kernelFixture)) {
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(file)
	f := newKernelFixtureOpts(t, w, kernelFixtureOpts{bubble: bubble})
	f.cpu = cpu
	for _, setup := range setups {
		setup(f)
	}
	f.dump()
	for _, line := range script {
		f.op(line)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

func kernelTimersGolden(t *testing.T, path string) {
	kernelBubble(t, func(t *testing.T) {
		kernelScriptGolden(t, path, true, true, kernelTimersScript)
	})
}

// kernelTimersScript lists the timer operations. Times are nanoseconds,
// except setitimer values, which are microseconds. The first sleep moves
// time off the CPU clock tick grid.
var kernelTimersScript = []string{
	"sleep 5000000",
	// ITIMER_REAL.
	"sigaction 1 14 h 0x0 0x0",
	"setitimer 1 0 30000 0",
	"getitimer 1 0",
	"sleep 20000000",
	"getitimer 1 0",
	"sleep 20000000",
	"getitimer 1 0",
	"sigreturn 1",
	"setitimer 1 0 10000 20000",
	"sleep 60000000",
	"getitimer 1 0",
	"sigreturn 1",
	"setitimer 1 0 0 0",
	"setitimer 1 3 0 0",
	"getitimer 1 5",
	"setitimer 1 0 -1 0",
	"sigreturn 1",
	// ITIMER_VIRTUAL and ITIMER_PROF count CPU clock ticks.
	"sigaction 1 26 h 0x0 0x0",
	"sigaction 1 27 h 0x0 0x0",
	"setitimer 1 1 25000 0",
	"sleep 20000000",
	"getitimer 1 1",
	"sleep 20000000",
	"sigreturn 1",
	"setitimer 1 2 15000 30000",
	"sleep 100000000",
	"getitimer 1 2",
	"sigreturn 1",
	"setitimer 1 2 0 0",
	"sigreturn 1",
	// A group stop stops the CPU clocks.
	"fork 1",
	"sigaction 2 26 h 0x0 0x0",
	"setitimer 2 1 45000 0",
	"sleep 20000000",
	"kill 1 2 19",
	"sleep 50000000",
	"kill 1 2 18",
	"getitimer 2 1",
	"sleep 30000000",
	"sigreturn 2",
	// RLIMIT_CPU: SIGXCPU at the soft limit and every second after; SIGKILL
	// at the hard limit.
	"sigaction 2 24 h 0x0 0x0",
	"rlimitcpu 2 1 2",
	"sleep 1000000000",
	"sigreturn 2",
	"sleep 1000000000",
	"wait 1 2 0x0",
	// With every task blocked or stopped, the ticker sleeps; a timer wakes
	// init, and the ticker resumes on the tick grid.
	"fork 1",
	"kill 1 3 19",
	"setitimer 1 0 30000 0",
	"wait 1 3 0x0",
	"sleep 50000000",
	"sigreturn 1",
	"kill 1 3 9",
	"wait 1 3 0x0",
	"sleep 30000000",
	// Kernel time pauses stop ITIMER_REAL.
	"setitimer 1 0 30000 0",
	"pausetime 100000000",
	"getitimer 1 0",
	"sleep 30000000",
	"sigreturn 1",
	// POSIX timers: overruns accumulate while the timer's signal is pending.
	"sigaction 1 10 h 0x0 0x0",
	"tcreate 1 1 0 10 0 77",
	"tset 1 0 0 15000000 10000000",
	"tget 1 0",
	"sleep 20000000",
	"sleep 30000000",
	"tover 1 0",
	"sigreturn 1",
	"tover 1 0",
	"tdel 1 0",
	"sigreturn 1",
	"tget 1 0",
	"tdel 1 0",
	"tover 1 0",
	"tset 1 0 0 1000 0",
	// SIGEV_NONE, SIGEV_THREAD_ID, and the default sigevent.
	"tcreate 1 1 1 0 0 0",
	"tset 1 1 0 100000000 0",
	"sleep 30000000",
	"tget 1 1",
	"tset 1 1 0 0 0",
	"tcreate 1 1 4 10 99 0",
	"tcreate 1 1 4 10 1 5",
	"tcreate 1 1 -1 0 0 0",
	"tcreate 1 9 0 10 0 0",
	"tcreate 1 1 0 99 0 0",
	"tcreate 1 1 7 10 0 0",
	"tcreate 1 1 1 99 0 0",
	"tset 1 3 0 40000000 0",
	"sleep 50000000",
	"sigreturn 1",
	"tset 1 4 0 20000000 0",
	"sleep 30000000",
	"sigreturn 1",
	// CLOCK_REALTIME: absolute times run on the realtime clock; relative
	// times on the monotonic clock.
	"sigaction 1 12 h 0x0 0x0",
	"tcreate 1 0 0 12 0 3",
	"tset 1 8 1 946684802735000000 0",
	"tget 1 8",
	"sleep 30000000",
	"sigreturn 1",
	"tset 1 8 0 20000000 0",
	"tget 1 8",
	"tset 1 8 1 946684800000000000 0",
	"sleep 10000000",
	"sigreturn 1",
	"tcreate 1 7 0 12 0 4",
	"tset 1 9 0 20000000 30000000",
	"sleep 30000000",
	"sigreturn 1",
	"tdel 1 9",
	"tset 1 -3 0 1 0",
	// CPU clock timers.
	"tcreate 1 2 0 10 0 8",
	"tset 1 10 0 35000000 0",
	"sleep 30000000",
	"tget 1 10",
	"sleep 30000000",
	"sigreturn 1",
	"tcreate 1 3 0 10 0 9",
	"tset 1 11 0 15000000 20000000",
	"sleep 50000000",
	"tover 1 11",
	"sigreturn 1",
	"tover 1 11",
	"tdel 1 11",
	"sigreturn 1",
	// Pausing time pauses POSIX timers.
	"tset 1 4 0 20000000 0",
	"pausetime 50000000",
	"sigreturn 1",
	// execve destroys POSIX timers; fork does not inherit them.
	"fork 1",
	"tget 4 0",
	"tcreate 4 1 0 10 0 0",
	"execve 4",
	"tget 4 0",
	"tcreate 4 1 0 10 0 0",
	"exitgroup 4 0",
	"wait 1 4 0x0",
	"killall 0",
}
