//go:build amd64

package syscallsgolden

// TestGoldenRestartSave writes the golden data of checkpoints that hold
// syscall restart blocks (pkg/sentry/syscalls/linux: clockNanosleepRestartBlock,
// futexWaitRestartBlock, and pollRestartBlock) to $GVX_GOLDEN_RESTARTSAVE.
//
// Each scenario builds the fixture kernel of syscalls_golden_test.go in a
// synctest bubble, with a fixed feature set and a random source of zeros,
// runs a script whose tasks block in sleeping syscalls, pauses the kernel,
// and saves it with the wire engine. Pausing interrupts the blocked
// syscalls, which leave restart blocks and ERESTART_RESTARTBLOCK returns.
// The files follow kernelgolden's kernel_save_test.go: <name>.state is the
// SaveTo output, <name>.reload.state the SaveTo output of its restore before
// it starts, and <name>.restore.txt the output of the restored kernel's
// script. The fixture's platform does not execute application code, so a
// restore script restarts a task's syscall itself ("sys <tid> 219",
// restart_syscall), as the rewound instruction pointer would.
// tests/Gvx.Tests/RestartSaveGoldenTests.cs replays the scenarios.

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"

	"gvx.oracle/statecanon"

	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/rand"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// rsScenarios lists the scripts that run before each save, and the
// scripts that run on the restored kernel.
var rsScenarios = []struct {
	name    string
	script  []string
	restore []string
}{
	// Task 1 forks tasks 2 to 6 after making a pipe (descriptors 3 and 4).
	// Task 2 sleeps in nanosleep, 3 in a timed futex wait, 4 in poll on the
	// pipe, 5 in nanosleep and then a group stop, and 6 in a relative
	// clock_nanosleep on CLOCK_BOOTTIME. One second passes before the save.
	{"restart", []string{
		"sys 1 22 0x10006000",
		"sys 1 57",
		"sys 1 57",
		"sys 1 57",
		"sys 1 57",
		"sys 1 57",
		"u64 2 0x10003100 5 0",
		"sys 2 35 0x10003100 0x10003200",
		"u32 3 0x10005000 7",
		"u64 3 0x10005100 3 0",
		"sys 3 202 0x10005000 128 7 0x10005100 0 0",
		"u64 4 0x10007000 0x100000003",
		"sys 4 7 0x10007000 1 4000",
		"u64 5 0x10003100 6 0",
		"sys 5 35 0x10003100 0",
		"sys 1 62 5 19",
		"u64 6 0x10003100 7 0",
		"sys 6 230 7 0 0x10003100 0x10003200",
		"sleep 1000000000",
	}, []string{
		"regs 2",
		"peek 2 0x10003200 16",
		"peek 6 0x10003200 16",
		"sys 2 219",
		"sys 3 219",
		"sys 4 219",
		"sys 6 219",
		"sys 1 62 5 18",
		"regs 5",
		"sys 5 219",
		"sys 1 1 4 0x10006100 1",
		"peek 4 0x10007000 8",
		"sleep 1500000000",
		"sleep 1000000000",
		"sleep 2000000000",
		"sleep 1000000000",
		"sleep 1000000000",
		"tasks",
	}},
	// Relative clock_nanosleep on CPU clocks, which the fixture's sleeping
	// tasks never advance: task 2 on its own process clock, task 3 on the
	// process clock of task 4 (a later task), and task 4 on the user
	// thread clock of task 2. The restored tasks restart their sleeps and
	// sleep on until SIGKILL ends them.
	{"restartcpu", []string{
		"sys 1 57",
		"sys 1 57",
		"sys 1 57",
		"u64 2 0x10003100 5 0",
		"sys 2 230 2 0 0x10003100 0x10003200",
		"u64 3 0x10003100 6 0",
		"sys 3 230 -38 0 0x10003100 0x10003200",
		"u64 4 0x10003100 7 0",
		"sys 4 230 -19 0 0x10003100 0x10003200",
		"sleep 1000000000",
	}, []string{
		"regs 2",
		"regs 3",
		"regs 4",
		"peek 3 0x10003200 16",
		"sys 2 219",
		"sys 3 219",
		"sys 4 219",
		"sleep 10000000000",
		"sys 1 62 3 9",
		"sleep 1000000",
		"sys 1 62 2 9",
		"sys 1 62 4 9",
		"sleep 1000000",
		"tasks",
	}},
}

// rsFeatureSet is the feature set of kernelgolden's procfs goldens.
func rsFeatureSet() cpuid.FeatureSet {
	return cpuid.Static{
		{Eax: 0}:          {Eax: 0xd, Ebx: 0x756e6547, Ecx: 0x6c65746e, Edx: 0x49656e69},
		{Eax: 1}:          {Eax: 0x000906ea, Ebx: 0x00040800, Ecx: 0x02982203, Edx: 0x07888111},
		{Eax: 7}:          {},
		{Eax: 0x80000000}: {Eax: 0x80000008},
		{Eax: 0x80000001}: {Ecx: 0x1, Edx: 0x20100800},
		{Eax: 0x80000008}: {Eax: 0x3027},
	}.ToFeatureSet()
}

type rsZeroReader struct{}

func (rsZeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

type rsNopWriteCloser struct{ io.Writer }

func (rsNopWriteCloser) Close() error { return nil }

func TestGoldenRestartSave(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_RESTARTSAVE")
	if dir == "" {
		t.Skip("GVX_GOLDEN_RESTARTSAVE is not set")
	}
	cpuid.Initialize()
	oldReader := rand.Reader
	rand.Reader = rsZeroReader{}
	defer func() { rand.Reader = oldReader }()
	fs := rsFeatureSet()
	sysFeatureSet = &fs
	defer func() { sysFeatureSet = nil }()
	for _, sc := range rsScenarios {
		rsBubble(t, func(t *testing.T) {
			f := newSysFixtureOpts(t, bufio.NewWriter(io.Discard), true)
			for _, line := range sc.script {
				rsOp(f, line)
			}
			f.quiesce()
			state := rsWriteState(t, dir, sc.name+".state", rsSave(t, f))
			r := rsRestore(t, f, state)
			rsWriteState(t, dir, sc.name+".reload.state", rsSave(t, r))
			var out bytes.Buffer
			r.w = bufio.NewWriter(&out)
			if err := r.k.Start(); err != nil {
				t.Fatalf("Start: %v", err)
			}
			rsOp(r, "tasks")
			for _, line := range sc.restore {
				rsOp(r, line)
			}
			r.w.Flush()
			if err := os.WriteFile(filepath.Join(dir, sc.name+".restore.txt"), out.Bytes(), 0o644); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// rsBubble runs fn in a synctest bubble. The kernels' CPU clock tickers
// never exit, so synctest.Test panics once fn returns.
func rsBubble(t *testing.T, fn func(t *testing.T)) {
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

// rsOp prints and runs one script line:
//
//	sleep <ns>   advance the bubble's clock, then print the returns
//	regs <tid>   print rax, orig_rax, and rip of a running task
//
// Other lines are those of sysFixture.exec.
func rsOp(f *sysFixture, line string) {
	fmt.Fprintf(f.w, "> %s\n", line)
	fs := strings.Fields(line)
	switch fs[0] {
	case "sleep":
		ns, err := strconv.ParseInt(fs[1], 0, 64)
		if err != nil {
			f.t.Fatalf("bad line %q", line)
		}
		time.Sleep(time.Duration(ns))
		f.returns()
	case "regs":
		tid, err := strconv.Atoi(fs[1])
		if err != nil {
			f.t.Fatalf("bad line %q", line)
		}
		var out string
		f.run(tid, func(t *kernel.Task) {
			r := &t.Arch().StateData().Regs
			out = fmt.Sprintf("rax=%#x orig_rax=%#x rip=%#x", r.Rax, r.Orig_rax, r.Rip)
		})
		fmt.Fprintln(f.w, out)
	default:
		f.exec(line)
	}
}

// rsSave pauses the fixture's kernel and saves it with the wire engine.
func rsSave(t *testing.T, f *sysFixture) []byte {
	f.k.Pause()
	defer f.k.Unpause()
	f.k.ReceiveTaskStates()
	rsSortCgroupSlots(f.k)
	var b bytes.Buffer
	graph := false
	if err := f.k.SaveTo(f.k.SupervisorContext(), rsNopWriteCloser{&b}, nil, nil, false, true, nil, vfs.PrepareSaveOptions{}, &graph); err != nil {
		t.Fatalf("SaveTo: %v", err)
	}
	return b.Bytes()
}

// rsWriteState writes state to dir/name and returns what it wrote. It
// keeps the committed stream when state encodes the same graphs.
func rsWriteState(t *testing.T, dir, name string, state []byte) []byte {
	old, err := os.ReadFile(filepath.Join("..", "..", "tests", "golden", "restartsave", name))
	if err == nil && statecanon.SameGraph(old, state) {
		state = old
	}
	if err := os.WriteFile(filepath.Join(dir, name), state, 0o644); err != nil {
		t.Fatal(err)
	}
	return state
}

// rsRestore loads state into a fresh kernel on f's platform and clocks
// (Kernel.LoadFrom into a Kernel holding only its platform and main
// MemoryFile) and returns a fixture for it. The restored tasks do not run
// until Start.
func rsRestore(t *testing.T, f *sysFixture, state []byte) *sysFixture {
	fd, err := memutil.CreateMemFD("syscalls-golden-restore", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "syscalls-golden-restore"), pgalloc.MemoryFileOpts{Accounting: usage.NewMemoryLocked()})
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
	k := &kernel.Kernel{Platform: f.plat}
	k.SetMemoryFile(mf)
	r := &sysFixture{
		t:      f.t,
		k:      k,
		mf:     mf,
		plat:   f.plat,
		w:      bufio.NewWriter(io.Discard),
		bubble: f.bubble,
		clocks: f.clocks,
	}
	if err := k.LoadFrom(k.SupervisorContext(), bytes.NewReader(state), nil, nil, nil, f.clocks, &vfs.CompleteRestoreOptions{}, nil); err != nil {
		t.Fatalf("LoadFrom: %v", err)
	}
	return r
}

// rsField returns the settable field name of the addressable struct v.
func rsField(v reflect.Value, name string) reflect.Value {
	f := v.FieldByName(name)
	return reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem()
}

// rsSortCgroupSlots orders the children of the cgroup2fs root by inode
// number, as kernelgolden's kernelSortCgroupSlots does:
// kernfs.OrderedChildren.Populate inserts the children of a map in Go's
// random iteration order; the port inserts them in inode number order.
func rsSortCgroupSlots(k *kernel.Kernel) {
	ns := rsField(reflect.ValueOf(k).Elem(), "rootCgroupNamespace")
	if ns.IsNil() {
		return
	}
	root := rsField(ns.Elem(), "root")
	if root.IsNil() {
		return
	}
	oc := rsField(root.Elem().Elem(), "OrderedChildren")
	order := rsField(oc, "order")
	var slots []reflect.Value
	for s := rsField(order, "head"); !s.IsNil(); s = rsField(rsField(s.Elem(), "slotEntry"), "next") {
		// Copy the pointer: s addresses the field that relinking rewrites.
		c := reflect.New(s.Type()).Elem()
		c.Set(s)
		slots = append(slots, c)
	}
	ino := func(s reflect.Value) uint64 {
		return rsField(s.Elem(), "inode").Interface().(interface{ Ino() uint64 }).Ino()
	}
	sort.SliceStable(slots, func(i, j int) bool { return ino(slots[i]) < ino(slots[j]) })
	for i, s := range slots {
		e := rsField(s.Elem(), "slotEntry")
		prev, next := reflect.Zero(s.Type()), reflect.Zero(s.Type())
		if i > 0 {
			prev = slots[i-1]
		}
		if i+1 < len(slots) {
			next = slots[i+1]
		}
		rsField(e, "prev").Set(prev)
		rsField(e, "next").Set(next)
	}
	if len(slots) > 0 {
		rsField(order, "head").Set(slots[0])
		rsField(order, "tail").Set(slots[len(slots)-1])
	}
}
