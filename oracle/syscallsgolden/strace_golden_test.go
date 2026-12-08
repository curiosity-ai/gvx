package syscallsgolden

// strace.txt drives real syscalls through the strace hooks of
// pkg/sentry/strace. Each script boots the sysFixture kernel inside a
// testing/synctest bubble, so syscalls that do not block take no time and
// the kernel clocks read the bubble's fixed clock. The script prints every
// strace log line ("L ...") and every strace event ("E ...") after each
// operation. tests/Gvx.Tests/StraceGoldenTests.cs replays the scripts
// against the C# kernel.

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/proto"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/eventchannel"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/strace"
	pb "z.gfire.dev/gvx/pkg/sentry/strace/strace_go_proto"
	sentrytime "z.gfire.dev/gvx/pkg/sentry/time"
)

// sysBubbleClocks reads the synctest bubble's clock, as kernelgolden's
// kernelBubbleClocks does: realtime is the bubble's wall time; the other
// clocks count from start, plus one second.
type sysBubbleClocks struct {
	start time.Time
}

func (c *sysBubbleClocks) Update(bool) sentrytime.UpdateResult { return sentrytime.UpdateResult{} }

func (c *sysBubbleClocks) GetTime(id sentrytime.ClockID) (int64, error) {
	if id == sentrytime.Realtime {
		return time.Now().UnixNano(), nil
	}
	return int64(time.Since(c.start)) + int64(time.Second), nil
}

func (c *sysBubbleClocks) MonotonicRawEnabled() bool { return false }

func (c *sysBubbleClocks) TSCSnapshot() (sentrytime.TSCSnapshot, bool) {
	return sentrytime.TSCSnapshot{}, false
}

// straceCapture collects strace log lines and events.
type straceCapture struct {
	mu    sync.Mutex
	lines []string
}

func (c *straceCapture) add(s string) {
	c.mu.Lock()
	c.lines = append(c.lines, s)
	c.mu.Unlock()
}

func (c *straceCapture) take() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	l := c.lines
	c.lines = nil
	return l
}

// Emit implements log.Emitter. Only task lines (with a TID prefix) count.
func (c *straceCapture) Emit(_ int, _ log.Level, _ time.Time, format string, v ...any) {
	s := fmt.Sprintf(format, v...)
	if strings.HasPrefix(s, "[") {
		c.add("L " + s)
	}
}

type straceEvents struct {
	c *straceCapture
}

// Emit implements eventchannel.Emitter. Only strace events count.
func (e straceEvents) Emit(msg proto.Message) (bool, error) {
	ev, ok := msg.(*pb.Strace)
	if !ok {
		return false, nil
	}
	e.c.add(straceEventText(ev))
	return false, nil
}

func (straceEvents) Close() error { return nil }

// straceEventText prints an event as deterministic text.
func straceEventText(ev *pb.Strace) string {
	args := make([]string, len(ev.Args))
	for i, a := range ev.Args {
		args[i] = strconv.Quote(a)
	}
	head := fmt.Sprintf("%q %q %d [%s]", ev.Process, ev.Function, ev.Tid, strings.Join(args, " "))
	switch info := ev.Info.(type) {
	case *pb.Strace_Enter:
		return "E enter " + head
	case *pb.Strace_Exit:
		x := info.Exit
		return fmt.Sprintf("E exit %s ret=%q elapsed=%d err=%q errno=%d", head, x.Return, x.ElapsedNs, x.Error, x.ErrNo)
	default:
		return "E unknown " + head
	}
}

var (
	straceCap       = &straceCapture{}
	straceCapOnce   sync.Once
	straceEventsCap bool
)

// straceOp runs one strace-specific script line, or returns false:
//
//	strace <log|event> all|off|<names>   enable all, disable, or enable a list
//	logsize <n>                          set LogMaximumSize
//	eventsize <n>                        set EventMaximumSize
//	appdata <0|1>                        set LogAppDataAllowed
//	name <tid> <name>                    set the task name
func straceOp(f *sysFixture, line string) bool {
	fs := strings.Fields(line)
	switch fs[0] {
	case "strace":
		sink := strace.SinkTypeLog
		if fs[1] == "event" {
			sink = strace.SinkTypeEvent
		}
		switch fs[2] {
		case "all":
			strace.EnableAll(sink)
		case "off":
			strace.Disable(sink)
		default:
			if err := strace.Enable(strings.Split(fs[2], ","), sink); err != nil {
				fmt.Fprintf(f.w, "err %v\n", err)
			}
		}
	case "logsize", "eventsize":
		n, err := strconv.ParseUint(fs[1], 0, 32)
		if err != nil {
			f.t.Fatalf("bad number in %q", line)
		}
		if fs[0] == "logsize" {
			strace.LogMaximumSize = uint(n)
		} else {
			strace.EventMaximumSize = uint(n)
		}
	case "appdata":
		strace.LogAppDataAllowed = fs[1] == "1"
	case "name":
		tid, err := strconv.Atoi(fs[1])
		if err != nil {
			f.t.Fatalf("bad tid in %q", line)
		}
		f.run(tid, func(t *kernel.Task) { t.SetName(fs[2]) })
	default:
		return false
	}
	return true
}

func straceScript(t *testing.T, w *bufio.Writer, s sysScript) {
	done := false
	defer func() {
		if r := recover(); r != nil {
			// The kernel's CPU clock ticker goroutine never exits, so
			// synctest.Test panics once the script returns.
			if !done || !strings.Contains(fmt.Sprint(r), "main bubble goroutine has exited but blocked goroutines remain") {
				panic(r)
			}
		}
	}()
	synctest.Test(t, func(t *testing.T) {
		f := newSysFixtureOpts(t, w, true)
		// Discard what the fixture setup logged.
		straceCap.take()
		for _, line := range s.lines {
			fmt.Fprintf(w, "> %s\n", line)
			if !straceOp(f, line) {
				f.exec(line)
			}
			for _, l := range straceCap.take() {
				fmt.Fprintln(w, l)
			}
		}
		strace.Disable(strace.SinkTypeLog | strace.SinkTypeEvent)
		strace.LogMaximumSize = strace.DefaultLogMaximumSize
		strace.EventMaximumSize = 0
		strace.LogAppDataAllowed = true
		f.close()
		done = true
	})
}

func TestGoldenStrace(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_STRACE")
	if dir == "" {
		t.Skip("GVX_GOLDEN_STRACE is not set")
	}
	cpuid.Initialize()
	// Stat times print in the local zone; pin it.
	time.Local = time.UTC
	straceCapOnce.Do(func() {
		log.SetTarget(straceCap)
		eventchannel.AddEmitter(straceEvents{straceCap})
	})
	strace.Initialize()
	if err := writeFile(filepath.Join(dir, "strace.txt"), func(w *bufio.Writer) error {
		for _, s := range straceScripts {
			fmt.Fprintf(w, "# %s\n", s.name)
			straceScript(t, w, s)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// straceScripts lists the scenarios. Append new scenarios at the end.
// Addresses are in the scratch region at 0x10000000; syscall numbers are
// amd64. Descriptors 0 to 2 are the root directory.
var straceScripts = []sysScript{
	{"log", []string{
		"strace log all",
		"sys 1 39",
		"str 1 0x10000000 /init",
		"sys 1 257 -100 0x10000000 0 0",
		"sys 1 0 3 0x10001000 16",
		"sys 1 5 3 0x10002000",
		"sys 1 4 0x10000000 0x10002000",
		"sys 1 6 0 0x10002000",
		"sys 1 1 1 0x10000000 5",
		"sys 1 3 99",
		// readv and writev with an empty iovec; an invalid count.
		"u64 1 0x10003000 0x10001000 4 0x10001100 0 0x10001200 8",
		"sys 1 8 3 0 0",
		"sys 1 19 3 0x10003000 3",
		"sys 1 20 3 0x10003000 3",
		"sys 1 19 3 0x10003000 2000",
		// A pipe: write and read with contents.
		"sys 1 22 0x10004000",
		"str 1 0x10000100 hello pipe",
		"sys 1 1 5 0x10000100 10",
		"sys 1 0 4 0x10001000 64",
		"sys 1 63 0x10005000",
		// Signals.
		"u64 1 0x10006000 0x1234 0x4000004 0x5678 0x8003",
		"sys 1 13 10 0x10006000 0x10006100 8",
		"sys 1 13 10 0 0x10006100 8",
		"sys 1 13 64 0 0 8",
		"u64 1 0x10006200 0x10001",
		"sys 1 14 0 0x10006200 0x10006300 8",
		"sys 1 14 2 0x10006300 0 8",
		"sys 1 14 7 0 0 8",
		"sys 1 62 1 0",
		// Clocks and timers.
		"sys 1 228 0 0x1000a000",
		"sys 1 228 1 0x1000a000",
		"sys 1 36 0 0x1000a100",
		"u64 1 0x1000a800 0 0 0 0",
		"sys 1 38 1 0x1000a800 0x1000a900",
		// Capabilities: versions 3, 1, and an unknown one.
		"u32 1 0x1000a200 0x20080522 0",
		"sys 1 125 0x1000a200 0x1000a300",
		"sys 1 126 0x1000a200 0x1000a300",
		"u32 1 0x1000a400 0x19980330 0",
		"sys 1 125 0x1000a400 0x1000a300",
		"u32 1 0x1000a500 0x12345678 0",
		"sys 1 125 0x1000a500 0x1000a300",
		"sys 1 125 0x1000a200 0",
		"sys 1 21 0x10000000 4",
		// Sockets.
		"sys 1 41 1 0x80001 0",
		"sys 1 41 2 2 17",
		"sys 1 41 16 3 0",
		"sys 1 41 99 0x805 5",
		"poke 1 0x10007000 01002f736f636b00",
		"sys 1 49 6 0x10007000 8",
		"u32 1 0x10007100 110",
		"sys 1 51 6 0x10007200 0x10007100",
		"sys 1 51 6 0x10007200 0",
		"poke 1 0x10007300 02000050010203040000000000000000",
		"sys 1 42 99 0x10007300 16",
		"poke 1 0x10007400 0a00005000000000000000000000000000000000000000010000000000000000",
		"sys 1 42 99 0x10007400 28",
		"poke 1 0x10007500 100000000700000003000000",
		"sys 1 44 99 0x10000100 4 0 0x10007500 12",
		"poke 1 0x10007600 2a00",
		"sys 1 42 99 0x10007600 2",
		"sys 1 42 99 0x10007600 1",
		"sys 1 42 99 0x10007600 300",
		"u32 1 0x10007700 1",
		"sys 1 54 6 1 16 0x10007700 4",
		"u32 1 0x10007800 4",
		"sys 1 55 6 1 3 0x10007900 0x10007800",
		"sys 1 54 99 0 1 0x10007700 4",
		"sys 1 54 99 6 1 0x10007700 2",
		"sys 1 54 99 255 1 0x10007700 1",
		"sys 1 54 99 1 2 0x10000100 7",
		"sys 1 43 99 0x10007200 0x10007100",
		"sys 1 45 99 0x10001000 8 0 0x10007200 0x10007100",
		// sendmsg and recvmsg with an SCM_RIGHTS control message.
		"u64 1 0x10008000 0 0 0x10003000 2 0x10008100 24 0",
		"u64 1 0x10008100 20 0x100000001 3",
		"sys 1 46 99 0x10008000 0",
		"sys 1 47 99 0x10008000 0",
		"u64 1 0x10008200 18 0x200000001 0x700000006 8",
		"u64 1 0x10008000 0 0 0x10003000 2 0x10008200 32 0",
		"sys 1 46 99 0x10008000 0",
		// poll, select, and epoll.
		"u32 1 0x10009000 3 1 99 4",
		"sys 1 7 0x10009000 2 0",
		"u64 1 0x10009100 0x18",
		"u64 1 0x10009200 0 0",
		"sys 1 23 6 0x10009100 0 0 0x10009200",
		"sys 1 291 0",
		"u32 1 0x10009300 4 0x1234 0xffffffff",
		"sys 1 233 7 1 5 0x10009300",
		"sys 1 232 7 0x10009400 4 0",
		"sys 1 233 7 9 5 0x10009300",
		// futex, mmap, clone, close_range, ptrace.
		"sys 1 202 0x1000a600 129 1",
		"sys 1 202 0x1000a600 266 1 0 0 0xffffffff",
		"sys 1 9 0x20000000 4096 3 0x22 -1 0",
		"sys 1 9 0x20100000 4096 0x17 0x20022 -1 0",
		"sys 1 56 0x811 0 0 0 0",
		"sys 1 436 50 60 4",
		"sys 1 101 2 999 0 0",
		"sys 1 98 -1 0x1000a700",
		// execve of a missing file, openat2, utimes, mkdir, chmod.
		"str 1 0x1000b000 /nonexist",
		"u64 1 0x1000b100 0x1000b000 0x10000100 0",
		"sys 1 59 0x1000b000 0x1000b100 0x1000b100",
		"u64 1 0x1000b200 0x80000 0 4",
		"sys 1 437 -100 0x10000000 0x1000b200 24",
		"sys 1 437 -100 0x10000000 0 24",
		"u64 1 0x1000b300 0 0x3fffffff 5 0x3ffffffe",
		"sys 1 280 -100 0x10000000 0x1000b300 0",
		"u64 1 0x1000b400 10 20",
		"sys 1 132 0x10000000 0x1000b400",
		"str 1 0x1000b500 /d",
		"sys 1 83 0x1000b500 0x1ed",
		"sys 1 90 0x1000b500 0x9ed",
		"sys 1 5 3 0x10002000",
		// A syscall without a strace entry, and a rename.
		"sys 1 452 1 2 3",
		"str 1 0x1000b600 worker",
		"sys 1 157 15 0x1000b600",
		"sys 1 39",
		// Filters.
		"strace log off",
		"sys 1 39",
		"strace log getpid,close",
		"sys 1 39",
		"sys 1 3 98",
		"sys 1 257 -100 0x10000000 0 0",
		"strace log bogus",
		// Blob sizes and application data.
		"strace log all",
		"sys 1 8 3 0 0",
		"logsize 4",
		"sys 1 0 3 0x10001000 16",
		"sys 1 1 5 0x10000100 10",
		"sys 1 19 4 0x10003000 3",
		"logsize 1024",
		"appdata 0",
		"sys 1 1 5 0x10000100 10",
		"sys 1 0 4 0x10001000 64",
		"appdata 1",
		"strace log off",
	}},
	{"event", []string{
		"strace event openat,read,getpid,pipe,fstat,write",
		"sys 1 39",
		"str 1 0x10000000 /init",
		"sys 1 257 -100 0x10000000 0 0",
		"sys 1 0 3 0x10001000 16",
		"sys 1 5 3 0x10002000",
		"sys 1 3 3",
		"sys 1 22 0x10004000",
		"sys 1 1 99 0x10000000 4",
		"eventsize 8",
		"sys 1 257 -100 0x10000000 0 0",
		"sys 1 0 5 0x10001000 16",
		"strace log getpid",
		"sys 1 39",
		"strace event off",
		"sys 1 39",
		"strace log off",
		"sys 1 39",
	}},
}
