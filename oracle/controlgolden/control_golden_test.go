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
	"archive/tar"
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	_ "unsafe" // for go:linkname

	"z.gfire.dev/gvx/pkg/abi"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/metric"
	metricpb "z.gfire.dev/gvx/pkg/metric/metric_go_proto"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/control"
	"z.gfire.dev/gvx/pkg/sentry/control/controlapi"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroup2fs"
	"z.gfire.dev/gvx/pkg/sentry/fsmetric"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	sentrytime "z.gfire.dev/gvx/pkg/sentry/time"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/unet"
	"z.gfire.dev/gvx/pkg/urpc"
	"z.gfire.dev/gvx/pkg/usermem"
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

	controlExtra(t, w, f, dir)

	f.op("killall 0")
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

// controlTarListing lists the entries of a tar archive in name order:
// name, type, mode, owner, link target, contents, and xattr records.
func controlTarListing(b []byte) string {
	tr := tar.NewReader(bytes.NewReader(b))
	var ents []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "error " + err.Error()
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			return "error " + err.Error()
		}
		var xs []string
		for k, v := range h.PAXRecords {
			if strings.HasPrefix(k, "SCHILY.xattr.") {
				xs = append(xs, strconv.Quote(k+"="+v))
			}
		}
		sort.Strings(xs)
		ents = append(ents, fmt.Sprintf("%q %c %o %d %d %q %q [%s]", h.Name, h.Typeflag, h.Mode, h.Uid, h.Gid, h.Linkname, data, strings.Join(xs, ",")))
	}
	sort.Strings(ents)
	return fmt.Sprintf("%d %s", len(b), strings.Join(ents, " "))
}

// controlWriteFile creates path, and its parent directories, in the root
// mount namespace and writes data to it.
func controlWriteFile(t *testing.T, k *kernel.Kernel, mntns *vfs.MountNamespace, p, data string) {
	ctx := k.SupervisorContext()
	creds := auth.NewRootCredentials(k.RootUserNamespace())
	root := mntns.Root(ctx)
	defer root.DecRef(ctx)
	if dir := path.Dir(p); dir != "/" {
		if err := k.VFS().MkdirAllAt(ctx, dir, root, creds, &vfs.MkdirOptions{Mode: 0o755}, true); err != nil {
			t.Fatalf("MkdirAllAt(%s): %v", dir, err)
		}
	}
	fd, err := k.VFS().OpenAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(p)}, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_WRONLY | linux.O_TRUNC, Mode: 0o644})
	if err != nil {
		t.Fatalf("OpenAt(%s): %v", p, err)
	}
	defer fd.DecRef(ctx)
	if _, err := fd.Write(ctx, usermem.BytesIOSequence([]byte(data)), vfs.WriteOptions{}); err != nil {
		t.Fatalf("Write(%s): %v", p, err)
	}
}

// controlFloat formats f as strconv does with 'g' and the shortest precision.
func controlFloat(f float64) string { return strconv.FormatFloat(f, 'g', -1, 64) }

// controlSnapshot prints the data of an exported snapshot, one sorted line
// per data point: Go exports metrics in map order.
func controlSnapshot(w *bufio.Writer, data *controlapi.MetricsExportData) {
	if data.Snapshot == nil {
		fmt.Fprintf(w, "snapshot nil\n")
		return
	}
	var lines []string
	for _, d := range data.Snapshot.Data {
		var keys []string
		for k := range d.Labels {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var labels []string
		for _, k := range keys {
			labels = append(labels, k+"="+d.Labels[k])
		}
		line := fmt.Sprintf("data %s %d %q {%s}", d.Metric.Name, d.Metric.Type, d.Metric.Help, strings.Join(labels, ","))
		if d.Number != nil {
			line += fmt.Sprintf(" n=%d/%s", d.Number.Int, controlFloat(d.Number.Float))
		}
		if h := d.HistogramValue; h != nil {
			line += fmt.Sprintf(" h=%d/%s ssd=%d/%s min=%d max=%d", h.Total.Int, controlFloat(h.Total.Float), h.SumOfSquaredDeviations.Int, controlFloat(h.SumOfSquaredDeviations.Float), h.Min.Int, h.Max.Int)
			for _, b := range h.Buckets {
				line += fmt.Sprintf(" %d@%d/%s", b.Samples, b.UpperBound.Int, controlFloat(b.UpperBound.Float))
			}
		}
		lines = append(lines, line)
	}
	sort.Strings(lines)
	fmt.Fprintf(w, "snapshot %d\n", len(lines))
	for _, l := range lines {
		fmt.Fprintln(w, l)
	}
}

// controlExtra drives the handlers added after the first version of
// control.txt: Lifecycle.StartContainer and the container it starts, Fs,
// Profile, and Metrics.Export through urpc, then the strace toggles of
// Logging.Change into strace.txt.
func controlExtra(t *testing.T, w *bufio.Writer, f *kernelFixture, dir string) {
	k := f.k
	ctx := k.SupervisorContext()
	mntns := k.GlobalInitMountNamespace()
	controlWriteFile(t, k, mntns, "/etc/passwd", "root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1001::/home/alice:/bin/sh\n")
	controlWriteFile(t, k, mntns, "/ctl.txt", "hello control\n")

	server := urpc.NewServer()
	life := &control.Lifecycle{Kernel: k}
	life.ContainerNamespacesMap = map[string]control.ContainerNamespaces{
		"c2": {MountNamespace: mntns, PIDNamespace: k.RootPIDNamespace()},
	}
	server.Register(life)
	server.Register(&control.Fs{Kernel: k})
	server.Register(control.NewProfile(k))
	server.Register(&control.Metrics{})
	cs, ss, err := unet.SocketPair(false)
	if err != nil {
		t.Fatal(err)
	}
	server.StartHandling(ss)
	client := urpc.NewClient(cs)
	call := func(method string, arg, result any) {
		err := client.Call(method, arg, result)
		b, merr := json.Marshal(result)
		if merr != nil {
			t.Fatal(merr)
		}
		fmt.Fprintf(w, "call %s %s %q\n", method, b, controlErr(err))
	}
	// tmp returns a temporary file to receive output, and a function that
	// reads what it holds.
	tmp := func() (*os.File, func() string) {
		file, err := os.CreateTemp("", "ctlgolden-")
		if err != nil {
			t.Fatal(err)
		}
		os.Remove(file.Name())
		return file, func() string {
			defer file.Close()
			b := make([]byte, 4096)
			n, _ := file.ReadAt(b, 0)
			return string(b[:n])
		}
	}

	// StartContainer: the argument checks, then a container that runs.
	{
		var st uint32
		call("Lifecycle.StartContainer", &control.StartContainerArgs{ContainerID: "c3"}, &st)
		call("Lifecycle.StartContainer", &control.StartContainerArgs{ContainerID: "c2", User: "root", KUID: 1}, &st)
		call("Lifecycle.StartContainer", &control.StartContainerArgs{ContainerID: "c2", User: "nobody"}, &st)
		call("Lifecycle.StartContainer", &control.StartContainerArgs{ContainerID: "c2", Limits: map[string]limits.Limit{"RLIMIT_BOGUS": {Cur: 1, Max: 1}}}, &st)
		call("Lifecycle.StartContainer", &control.StartContainerArgs{ContainerID: "c2", ResolveBinaryPath: true, Argv: []string{"nope"}, Envv: []string{"PATH=/bin"}, WorkingDirectory: "/"}, &st)
		call("Lifecycle.StartContainer", &control.StartContainerArgs{ContainerID: "c2", ResolveBinaryPath: true, Envv: []string{"PATH=/bin"}}, &st)
		call("Lifecycle.StartContainer", &control.StartContainerArgs{
			ContainerID:       "c2",
			Argv:              []string{"init", "x"},
			Envv:              []string{"PATH=/", "A=1"},
			SecretEnvv:        []string{"S=2"},
			WorkingDirectory:  "/",
			User:              "alice",
			InitialCgroups:    map[kernel.CgroupControllerType]string{"cpu": "/"},
			Limits:            map[string]limits.Limit{"RLIMIT_NOFILE": {Cur: 32, Max: 64}},
			ResolveHome:       true,
			ResolveBinaryPath: true,
		}, &st)
	}
	f.dump()
	{
		var tg *kernel.ThreadGroup
		for _, g := range k.RootPIDNamespace().ThreadGroups() {
			if g.Leader() != nil && g.Leader().ContainerID() == "c2" {
				tg = g
			}
		}
		if tg == nil {
			t.Fatal("container c2 has no thread group")
		}
		leader := tg.Leader()
		creds := leader.Credentials()
		nofile := tg.Limits().Get(limits.NumberOfFiles)
		fmt.Fprintf(w, "c2 tid=%d uid=%d gid=%d init=%t nofile=%d/%d\n", k.RootPIDNamespace().IDOfTask(leader), creds.RealKUID, creds.RealKGID, tg.IsContainerInit(), nofile.Cur, nofile.Max)
		mm := leader.MemoryManager()
		for _, r := range []struct {
			name       string
			start, end hostarch.Addr
		}{{"argv", mm.ArgvStart(), mm.ArgvEnd()}, {"envv", mm.EnvvStart(), mm.EnvvEnd()}} {
			b := make([]byte, r.end-r.start)
			if _, err := mm.CopyIn(ctx, r.start, b, usermem.IOOpts{IgnorePermissions: true}); err != nil {
				t.Fatalf("CopyIn %s: %v", r.name, err)
			}
			fmt.Fprintf(w, "c2 %s %q\n", r.name, b)
		}
	}
	{
		var running bool
		call("Lifecycle.IsContainerRunning", &control.ContainerArgs{ContainerID: "c2"}, &running)
		var st uint32
		call("Lifecycle.GetExitStatus", &control.ContainerArgs{ContainerID: "c2"}, &st)
	}

	// Fs, with c2 running.
	{
		out, read := tmp()
		call("Fs.Cat", &control.CatOpts{Files: []string{"/ctl.txt", "/nope"}, FilePayload: urpc.FilePayload{Files: []*os.File{out}}}, &struct{}{})
		fmt.Fprintf(w, "out %q\n", read())
		call("Fs.Cat", &control.CatOpts{Files: []string{"/ctl.txt"}}, &struct{}{})
		for _, o := range []control.ReadOpts{
			{Path: "/ctl.txt"},
			{Path: "/ctl.txt", Offset: 6, Size: 4},
			{ContainerID: "c2", Path: "/etc/passwd", Size: 5},
			{ContainerID: "zz", Path: "/ctl.txt"},
			{Path: "/nope"},
		} {
			out, read := tmp()
			o.FilePayload = urpc.FilePayload{Files: []*os.File{out}}
			call("Fs.Read", &o, &struct{}{})
			fmt.Fprintf(w, "out %q\n", read())
		}
		call("Fs.Read", &control.ReadOpts{Path: "/ctl.txt"}, &struct{}{})
		for _, o := range []control.MountOpts{
			{Target: "rel", FSType: "tmpfs"},
			{Target: "/mnt", FSType: "tmpfs", Flags: linux.MS_BIND},
			{Target: "/mnt", FSType: "gofer", Data: "directfs"},
			{Target: "/a/b", FSType: "tmpfs"},
			{Target: "/ctl.txt/x", FSType: "tmpfs"},
			{ContainerID: "zz", Target: "/mnt", FSType: "tmpfs"},
			{Target: "/mnt", FSType: "bogusfs"},
			{Target: "/mnt", FSType: "tmpfs", Flags: linux.MS_RDONLY | linux.MS_NOEXEC},
			{ContainerID: "c2", Target: "/m2/", FSType: "tmpfs"},
		} {
			call("Fs.Mount", &o, &struct{}{})
		}
		controlWriteFile(t, k, mntns, "/m2/f", "mounted data")
		{
			out, read := tmp()
			call("Fs.Read", &control.ReadOpts{Path: "/m2/f", Offset: 2, Size: 4, FilePayload: urpc.FilePayload{Files: []*os.File{out}}}, &struct{}{})
			fmt.Fprintf(w, "out %q\n", read())
		}
		for _, o := range []control.UmountOpts{
			{Target: "m2"},
			{Target: "/m2"},
			{Target: "/m2"},
			{Target: "/mnt", Flags: linux.MNT_DETACH},
			{ContainerID: "zz", Target: "/mnt"},
		} {
			call("Fs.Umount", &o, &struct{}{})
		}
		{
			out, read := tmp()
			call("Fs.Read", &control.ReadOpts{Path: "/m2/f", FilePayload: urpc.FilePayload{Files: []*os.File{out}}}, &struct{}{})
			fmt.Fprintf(w, "out %q\n", read())
		}
		call("Fs.TarRootfsUpperLayer", &controlapi.TarRootfsUpperLayerOpts{}, &struct{}{})
		// The tar of the tmpfs rootfs, as a sorted listing: directory
		// children come out in map order. The tmpfs golden compares the
		// archive bytes.
		{
			file, err := os.CreateTemp("", "ctlgolden-")
			if err != nil {
				t.Fatal(err)
			}
			os.Remove(file.Name())
			call("Fs.TarRootfsUpperLayer", &controlapi.TarRootfsUpperLayerOpts{FilePayload: urpc.FilePayload{Files: []*os.File{file}}}, &struct{}{})
			b, err := io.ReadAll(io.NewSectionReader(file, 0, 1<<30))
			file.Close()
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(w, "tar %s\n", controlTarListing(b))
		}
		out3, _ := tmp()
		call("Fs.TarRootfsUpperLayer", &controlapi.TarRootfsUpperLayerOpts{ContainerID: "zz", FilePayload: urpc.FilePayload{Files: []*os.File{out3}}}, &struct{}{})
	}

	// Stop c2 and wait for the reaper to mark it stopped.
	{
		call("Lifecycle.SignalContainer", &control.SignalContainerArgs{ContainerID: "c2", Signo: int32(linux.SIGKILL)}, &struct{}{})
		deadline := time.Now().Add(20 * time.Second)
		for {
			var running bool
			if err := client.Call("Lifecycle.IsContainerRunning", &control.ContainerArgs{ContainerID: "c2"}, &running); err != nil {
				t.Fatal(err)
			}
			if !running {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("container c2 did not stop")
			}
			time.Sleep(time.Millisecond)
		}
		// IsContainerRunning turns false once the tasks exit, which can be
		// before the reap goroutine records the stopped state. Wait for
		// that too; with no event emitters, a failed GetExitStatus has no
		// side effect.
		for {
			var st uint32
			if client.Call("Lifecycle.GetExitStatus", &control.ContainerArgs{ContainerID: "c2"}, &st) == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("container c2 was not reaped")
			}
			time.Sleep(time.Millisecond)
		}
		var st uint32
		call("Lifecycle.GetExitStatus", &control.ContainerArgs{ContainerID: "c2"}, &st)
		call("Lifecycle.SignalContainer", &control.SignalContainerArgs{ContainerID: "c2", Signo: int32(linux.SIGKILL)}, &struct{}{})
	}
	f.dump()

	// Profile: without a file, each call returns at once; with one, it
	// runs for its duration. The profile data is not compared.
	devnull := func() []*os.File {
		file, err := os.OpenFile("/dev/null", os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		return []*os.File{file}
	}
	call("Profile.CPU", &controlapi.CPUProfileOpts{Duration: time.Hour}, &struct{}{})
	call("Profile.Heap", &controlapi.HeapProfileOpts{Delay: time.Hour}, &struct{}{})
	call("Profile.Goroutine", &controlapi.GoroutineProfileOpts{}, &struct{}{})
	call("Profile.Block", &controlapi.BlockProfileOpts{Duration: time.Hour}, &struct{}{})
	call("Profile.Mutex", &controlapi.MutexProfileOpts{Duration: time.Hour}, &struct{}{})
	call("Profile.Trace", &controlapi.TraceProfileOpts{Duration: time.Hour}, &struct{}{})
	call("Profile.CPU", &controlapi.CPUProfileOpts{FilePayload: urpc.FilePayload{Files: devnull()}, Duration: time.Millisecond}, &struct{}{})
	call("Profile.Heap", &controlapi.HeapProfileOpts{FilePayload: urpc.FilePayload{Files: devnull()}}, &struct{}{})
	call("Profile.Goroutine", &controlapi.GoroutineProfileOpts{FilePayload: urpc.FilePayload{Files: devnull()}}, &struct{}{})
	call("Profile.Block", &controlapi.BlockProfileOpts{FilePayload: urpc.FilePayload{Files: devnull()}, Duration: time.Millisecond, Rate: 5}, &struct{}{})
	call("Profile.Mutex", &controlapi.MutexProfileOpts{FilePayload: urpc.FilePayload{Files: devnull()}, Duration: time.Millisecond}, &struct{}{})
	call("Profile.Trace", &controlapi.TraceProfileOpts{FilePayload: urpc.FilePayload{Files: devnull()}, Duration: time.Millisecond}, &struct{}{})

	// Metrics.Export: before and after metric.Initialize, filtered to the
	// metrics this test registers.
	opA := &metric.FieldValue{Value: "a"}
	opB := &metric.FieldValue{Value: "b"}
	ops := metric.MustCreateNewUint64Metric("/ctl/ops", metric.Uint64Metadata{Cumulative: true, Description: "Control golden operations.", Fields: []metric.Field{metric.NewField("op", opA, opB)}})
	level := metric.MustCreateNewUint64Metric("/ctl/level", metric.Uint64Metadata{Description: "Control golden level."})
	metric.MustCreateNewUint64Metric("/ctl/idle", metric.Uint64Metadata{Cumulative: true, Description: "Control golden idle counter."})
	lat := metric.MustCreateNewDistributionMetric("/ctl/latency", false, metric.NewExponentialBucketer(3, 10, 1, 2), metricpb.MetricMetadata_UNITS_NANOSECONDS, "Control golden latency.", metric.NewField("op", opA, opB))
	export := func(only string) {
		var out controlapi.MetricsExportData
		err := client.Call("Metrics.Export", &controlapi.MetricsExportOpts{OnlyMetrics: only}, &out)
		fmt.Fprintf(w, "call Metrics.Export %q %q\n", only, controlErr(err))
		if err == nil {
			controlSnapshot(w, &out)
		}
	}
	// A bad expression is not exported: Go's RE2 and .NET word their
	// errors differently (docs/port/divergences.md).
	export("ctl_.*")
	// direct calls the handler without urpc: Go's encoding/json cannot
	// encode the +Inf bound of a histogram's overflow bucket.
	direct := func(only string) {
		var out controlapi.MetricsExportData
		err := (&control.Metrics{}).Export(&controlapi.MetricsExportOpts{OnlyMetrics: only}, &out)
		fmt.Fprintf(w, "direct Metrics.Export %q %q\n", only, controlErr(err))
		if err == nil {
			controlSnapshot(w, &out)
		}
	}
	if err := metric.Initialize(); err != nil {
		t.Fatal(err)
	}
	ops.Increment(opA)
	ops.Increment(opA)
	ops.IncrementBy(5, opB)
	level.IncrementBy(7)
	lat.AddSample(15, opB)
	lat.AddSample(1000, opB)
	lat.AddSample(-3, opB)
	direct("ctl_.*")
	direct("nothing")
	export("ctl_(ops|level|idle)")
	export("ctl_level")
	// The histogram fails the encoding, and the server drops the client.
	export("ctl_.*")
	client.Close()
	server.Stop(0)

	controlStrace(t, dir)
}

// controlStrace writes strace.txt: the strace toggles of Logging.Change
// through urpc and the strace bits they leave in the syscall table. No
// syscall runs meanwhile: the fixture table has no Stracer.
func controlStrace(t *testing.T, dir string) {
	file, err := os.Create(filepath.Join(dir, "strace.txt"))
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(file)
	table, ok := kernel.LookupSyscallTable(abi.Linux, arch.AMD64)
	if !ok {
		t.Fatal("no amd64 syscall table")
	}
	server := urpc.NewServer()
	server.Register(&control.Logging{})
	cs, ss, err := unet.SocketPair(false)
	if err != nil {
		t.Fatal(err)
	}
	server.StartHandling(ss)
	client := urpc.NewClient(cs)
	change := func(args *controlapi.LoggingArgs) {
		var code int
		err := client.Call("Logging.Change", args, &code)
		fmt.Fprintf(w, "call Logging.Change %d %q\n", code, controlErr(err))
		fmt.Fprintf(w, "bits")
		// Only syscalls the fixture table has: the others follow the
		// missing syscalls' bits.
		for _, s := range []uintptr{3, 13, 56, 59, 60, 62, 231, 100000} {
			fmt.Fprintf(w, " %d=%#x", s, table.FeatureEnable.Word(s)&kernel.StraceEnableBits)
		}
		fmt.Fprintln(w)
	}
	change(&controlapi.LoggingArgs{SetStrace: true, EnableStrace: true, StraceAllowlist: []string{"close", "bogus"}})
	change(&controlapi.LoggingArgs{SetStrace: true, EnableStrace: true, StraceAllowlist: []string{"close", "kill"}})
	change(&controlapi.LoggingArgs{SetEventStrace: true, StraceEventAllowlist: []string{"clone", "close"}})
	change(&controlapi.LoggingArgs{SetEventStrace: true, StraceEventAllowlist: []string{"nope"}})
	change(&controlapi.LoggingArgs{SetStrace: true, EnableStrace: true})
	change(&controlapi.LoggingArgs{SetStrace: true})
	change(&controlapi.LoggingArgs{SetEventStrace: true})
	client.Close()
	server.Stop(0)
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}
