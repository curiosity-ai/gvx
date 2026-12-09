//go:build ignore

// This file is not part of the oracle build. oracle/golden_sentrycontrol.go
// copies it, with kernelgolden/kernel_golden_test.go, into a temporary
// package: pkg/sentry/control imports pkg/sentry/strace, which registers
// the real syscall table, so the kernelgolden binary must not import it.

package controlgolden

// control.txt drives the urpc handlers of pkg/sentry/control on the kernel
// fixture of kernel_golden_test.go, with clocks that never advance, so start
// times are fixed. CPU times follow host time, so listings mask them. It prints the process listing of Proc
// (Processes, Ps, ContainerUsage), SignalProcess, the Lifecycle queries on
// a sandbox without started containers, Logging.Change, the file I/O
// statistics, and the pure helpers formatStartTime and percentCPU. Some
// calls go through a real urpc server and client, so the results pass the
// urpc encoding. tests/Gvx.Tests/SentryControlGoldenTests.cs replays it.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
	_ "unsafe" // for go:linkname

	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/control"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroup2fs"
	"z.gfire.dev/gvx/pkg/sentry/control/controlapi"
	"z.gfire.dev/gvx/pkg/sentry/fsmetric"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	sentrytime "z.gfire.dev/gvx/pkg/sentry/time"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/unet"
	"z.gfire.dev/gvx/pkg/urpc"
)

//go:linkname controlFormatStartTime z.gfire.dev/gvx/pkg/sentry/control.formatStartTime
func controlFormatStartTime(now, startTime ktime.Time) string

//go:linkname controlPercentCPU z.gfire.dev/gvx/pkg/sentry/control.percentCPU
func controlPercentCPU(stats usage.CPUStats, startTime, now ktime.Time) int32

//go:linkname controlAllSyscallTables z.gfire.dev/gvx/pkg/sentry/kernel.allSyscallTables
var controlAllSyscallTables []*kernel.SyscallTable

// init drops the real syscall table that pkg/sentry/syscalls/linux
// registers, so the fixture can register its own.
func init() { controlAllSyscallTables = nil }

// controlRealtime is the realtime reading of controlClocks: 2023-11-14
// 22:13:20.000000123 UTC.
const controlRealtime = 1_700_000_000_000_000_123

// controlClocks reads the same time forever.
type controlClocks struct{}

func (controlClocks) Update(bool) sentrytime.UpdateResult {
	p := sentrytime.Parameters{BaseCycles: 1000, BaseRef: 5000, Frequency: 1_000_000_000}
	return sentrytime.UpdateResult{Monotonic: p, MonotonicOk: true, Realtime: p, RealtimeOk: true}
}

func (controlClocks) GetTime(id sentrytime.ClockID) (int64, error) {
	if id == sentrytime.Realtime {
		return controlRealtime, nil
	}
	return 5_000_000_000, nil
}

func (controlClocks) MonotonicRawEnabled() bool { return false }

func (controlClocks) TSCSnapshot() (sentrytime.TSCSnapshot, bool) {
	return sentrytime.TSCSnapshot{}, false
}

var (
	controlTimeJSON = regexp.MustCompile(`("time": ?)"[^"]*"`)
	controlTimeCol  = regexp.MustCompile(`^((?:\S+ +){7})(\S+)`)
)

// controlMaskTime replaces the TIME of each process in a Ps table or JSON
// listing with "*", padded to the same width: the CPU clock ticks on host
// time, so CPU times depend on the run.
func controlMaskTime(s string) string {
	s = controlTimeJSON.ReplaceAllString(s, `${1}"*"`)
	lines := strings.Split(s, "\n")
	if len(lines) > 0 && strings.HasPrefix(lines[0], "UID") {
		for i := 1; i < len(lines); i++ {
			m := controlTimeCol.FindStringSubmatch(lines[i])
			if m != nil {
				lines[i] = m[1] + "*" + strings.Repeat(" ", len(m[2])-1) + lines[i][len(m[0]):]
			}
		}
	}
	return strings.Join(lines, "\n")
}

func controlErr(err error) string {
	if err == nil {
		return "-"
	}
	return err.Error()
}

// controlScript sets up processes for the listing: two forks, a thread, a
// new session, and a zombie.
var controlScript = []string{
	"fork 1",
	"fork 2",
	"clone 1 0x50f00 1",
	"setsid 2",
	"fork 1",
	"exit 5 3",
}

func TestGoldenSentryControl(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_SENTRYCONTROL")
	if dir == "" {
		t.Skip("GVX_GOLDEN_SENTRYCONTROL is not set")
	}
	time.Local = time.UTC
	file, err := os.Create(filepath.Join(dir, "control.txt"))
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(file)
	defer w.Flush()
	f := newKernelFixtureOpts(t, w, kernelFixtureOpts{clocks: controlClocks{}})
	f.dump()
	for _, line := range controlScript {
		f.op(line)
	}
	k := f.k
	proc := &control.Proc{Kernel: k}

	// The process listing.
	var ps []*controlapi.Process
	if err := control.Processes(k, "", &ps); err != nil {
		t.Fatal(err)
	}
	for _, p := range ps {
		p.Time = "*"
	}
	b, err := json.Marshal(ps)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(w, "processes %s\n", b)
	var none []*controlapi.Process
	control.Processes(k, "nope", &none)
	b, _ = json.Marshal(none)
	fmt.Fprintf(w, "processes-nope %s\n", b)
	for _, j := range []bool{false, true} {
		var out string
		err := proc.Ps(&control.PsArgs{JSON: j}, &out)
		fmt.Fprintf(w, "ps %t %q %s\n", j, controlMaskTime(out), controlErr(err))
	}
	usageMap := control.ContainerUsage(k)
	var cids []string
	for cid := range usageMap {
		cids = append(cids, cid)
	}
	sort.Strings(cids)
	// The CPU times come from the host's scheduling of task goroutines, so
	// only the container IDs are fixed.
	for _, cid := range cids {
		fmt.Fprintf(w, "usage %q\n", cid)
	}

	// Calls through urpc.
	server := urpc.NewServer()
	server.Register(proc)
	life := &control.Lifecycle{Kernel: k}
	server.Register(life)
	server.Register(&control.Logging{})
	server.Register(&control.Usage{Kernel: k})
	cs, ss, err := unet.SocketPair(false)
	if err != nil {
		t.Fatal(err)
	}
	server.StartHandling(ss)
	client := urpc.NewClient(cs)
	call := func(method string, arg, result any) {
		err := client.Call(method, arg, result)
		if p, ok := result.(*string); ok && strings.HasPrefix(method, "Proc.Ps") {
			*p = controlMaskTime(*p)
		}
		b, merr := json.Marshal(result)
		if merr != nil {
			t.Fatal(merr)
		}
		fmt.Fprintf(w, "call %s %s %q\n", method, b, controlErr(err))
	}
	{
		var out string
		call("Proc.Ps", &control.PsArgs{JSON: true}, &out)
		out = ""
		call("Proc.Ps", &control.PsArgs{}, &out)
	}
	call("Proc.SignalProcess", &control.SignalProcessArgs{Signo: 10, PID: 99}, &struct{}{})
	{
		var st uint32
		call("Lifecycle.GetExitStatus", &control.ContainerArgs{ContainerID: "c"}, &st)
		var running bool
		call("Lifecycle.IsContainerRunning", &control.ContainerArgs{ContainerID: "c"}, &running)
	}
	call("Lifecycle.SignalContainer", &control.SignalContainerArgs{ContainerID: "c", Signo: 15}, &struct{}{})
	call("Lifecycle.Reap", &control.ContainerArgs{ContainerID: "c"}, &struct{}{})
	call("Lifecycle.Shutdown", &struct{}{}, &struct{}{})
	{
		var st uint32
		call("Lifecycle.StartContainer", &control.StartContainerArgs{ContainerID: "c"}, &st)
		call("Lifecycle.StartContainer", &control.StartContainerArgs{ContainerID: "c", DonatedFDs: []int{3}}, &st)
	}
	{
		var code int
		call("Logging.Change", &controlapi.LoggingArgs{SetLevel: true, Level: log.Info, SetLogPackets: true}, &code)
		call("Logging.Change", &controlapi.LoggingArgs{SetLogPackets: true, LogPackets: true}, &code)
		call("Logging.Change", &controlapi.LoggingArgs{SetLogPackets: true}, &code)
	}
	call("Usage.Reduce", &control.UsageReduceOpts{Wait: true}, &control.UsageReduceOutput{})
	{
		var stats string
		call("Usage.GetFileIoStats", &struct{}{}, &stats)
		fmt.Fprintf(w, "fileio %d %d\n", fsmetric.ReadWait.Value(), fsmetric.GoferReadWait9P.Value())
	}
	{
		var mf controlapi.MemoryUsageFile
		call("Usage.UsageFD", &controlapi.MemoryUsageFileOpts{Version: 2}, &mf)
	}
	call("Proc.Nope", &struct{}{}, &struct{}{})
	client.Close()
	server.Stop(0)

	// Signals from the control server, then the state.
	fmt.Fprintf(w, "> signalprocess 3 19 %s\n", controlErr(proc.SignalProcess(&control.SignalProcessArgs{Signo: 19, PID: 3}, nil)))
	f.dump()
	fmt.Fprintf(w, "> pause %s\n", controlErr(life.Pause(&control.ContainerArgs{}, nil)))
	fmt.Fprintf(w, "> resume %s\n", controlErr(life.Resume(&control.ContainerArgs{}, nil)))
	f.dump()

	// The pure helpers.
	day := int64(24 * time.Hour)
	for _, c := range []struct{ now, start int64 }{
		{controlRealtime, controlRealtime},
		{controlRealtime, controlRealtime - 3*int64(time.Hour)},
		{controlRealtime, controlRealtime - 2*day},
		{controlRealtime, controlRealtime - 400*day},
		{controlRealtime, controlRealtime + 2*day},
		{0, -1},
		{86_399_999_999_999, 0},
		{1_704_067_199_000_000_000, 1_672_531_200_000_000_000},
	} {
		fmt.Fprintf(w, "stime %d %d %s\n", c.now, c.start, controlFormatStartTime(ktime.FromNanoseconds(c.now), ktime.FromNanoseconds(c.start)))
	}
	for _, c := range []struct{ user, sys, start, now int64 }{
		{0, 0, 0, 0},
		{1, 1, 10, 10},
		{1, 1, 10, 9},
		{5, 5, 0, 100},
		{50, 49, 0, 100},
		{100, 100, 0, 100},
		{7, 0, 0, 1000},
		{int64(time.Second), int64(2 * time.Second), 0, int64(10 * time.Second)},
	} {
		stats := usage.CPUStats{UserTime: time.Duration(c.user), SysTime: time.Duration(c.sys)}
		fmt.Fprintf(w, "cpu %d %d %d %d %d\n", c.user, c.sys, c.start, c.now, controlPercentCPU(stats, ktime.FromNanoseconds(c.start), ktime.FromNanoseconds(c.now)))
	}

	// Cgroup control files through urpc: the cgroupfs hierarchies (none is
	// mounted), then cgroup2fs once its internal mount exists.
	{
		cgServer := urpc.NewServer()
		cgServer.Register(&control.Cgroups{Kernel: k})
		cgc, cgs, err := unet.SocketPair(false)
		if err != nil {
			t.Fatal(err)
		}
		cgServer.StartHandling(cgs)
		cgClient := urpc.NewClient(cgc)
		cgCall := func(method string, arg any) {
			var out controlapi.CgroupsResults
			err := cgClient.Call(method, arg, &out)
			b, merr := json.Marshal(&out)
			if merr != nil {
				t.Fatal(merr)
			}
			fmt.Fprintf(w, "call %s %s %q\n", method, b, controlErr(err))
		}
		file := func(ctl, path, name string) controlapi.CgroupControlFile {
			return controlapi.CgroupControlFile{Controller: ctl, Path: path, Name: name}
		}
		read := func(files ...controlapi.CgroupControlFile) {
			var args controlapi.CgroupsReadArgs
			for _, f := range files {
				args.Args = append(args.Args, controlapi.CgroupsReadArg{File: f})
			}
			cgCall("Cgroups.ReadControlFiles", &args)
		}
		read(file("memory", "/", "memory.limit_in_bytes"), file("bogus", "/", "x"), file("cpu", "rel", "cpu.shares"))
		cgCall("Cgroups.WriteControlFiles", &controlapi.CgroupsWriteArgs{Args: []controlapi.CgroupsWriteArg{
			{File: file("cpu", "/", "cpu.shares"), Value: "512"},
		}})
		mnt := cgroup2fs.NewInternalMount(k)
		read(file("cpu", "/", "cgroup.controllers"), file("", "/", "cgroup.subtree_control"), file("", "/", "nope"), file("", "/missing", "cgroup.procs"))
		cgCall("Cgroups.WriteControlFiles", &controlapi.CgroupsWriteArgs{Args: []controlapi.CgroupsWriteArg{
			{File: file("", "/", "cgroup.subtree_control"), Value: "+cpu +memory"},
			{File: file("", "/", "cgroup.subtree_control"), Value: "+bogus"},
			{File: file("", "/", "cpu.max"), Value: "50000 100000"},
		}})
		read(file("", "/", "cgroup.subtree_control"), file("", "/", "cgroup.max.depth"), file("memory", "/", "memory.limit_in_bytes"))
		mnt.DecRef(k.SupervisorContext())
		cgClient.Close()
		cgServer.Stop(0)
	}

	f.op("killall 0")
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}
