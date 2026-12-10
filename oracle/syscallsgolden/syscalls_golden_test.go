// Package syscallsgolden writes the golden data of pkg/sentry/syscalls and
// pkg/sentry/syscalls/linux. It is a separate test binary because importing
// pkg/sentry/syscalls/linux registers the real syscall tables, a
// process-wide registration that kernelgolden's own table must not meet.
//
// table.txt lists every entry of the amd64 and arm64 tables.
//
// scripts.txt runs scenario scripts. Each script boots a fresh kernel on a
// fake platform (the one of kernelgolden) with a tmpfs root, queues real
// syscalls through the real table, and prints every input and result.
// tests/Gvx.Tests/SyscallsGoldenTests.cs replays the scripts against the C#
// kernel and compares the output.
//
// kernellog.txt drives the kernel log ring behind syslog(2) with a manual
// clock (kernellog_golden_test.go).
package syscallsgolden

import (
	"bufio"
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"

	"z.gfire.dev/gvx/pkg/abi"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/devices/memdev"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroup2fs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/proc"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/loader"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	sclinux "z.gfire.dev/gvx/pkg/sentry/syscalls/linux"
	sentrytime "z.gfire.dev/gvx/pkg/sentry/time"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// scratchAddr is where init maps scratchPages pages of read-write memory
// that scripts use for syscall arguments.
const (
	scratchAddr  = 0x10000000
	scratchPages = 64
)

type sysPlatform struct {
	platform.NoCPUPreemptionDetection
	platform.NoCPUNumbers
	mu       sync.Mutex
	contexts map[*kernel.Task]*sysCtx
}

func (*sysPlatform) SupportsAddressSpaceIO() bool  { return false }
func (*sysPlatform) HaveGlobalMemoryBarrier() bool { return false }
func (*sysPlatform) GlobalMemoryBarrier() error    { return nil }
func (*sysPlatform) MinUserAddress() hostarch.Addr { return hostarch.Addr(hostarch.PageSize) }
func (*sysPlatform) MaxUserAddress() hostarch.Addr { return 0x0000_7fff_ffff_f000 }
func (*sysPlatform) MapUnit() uint64               { return 0 }
func (*sysPlatform) ConcurrencyCount() int         { return math.MaxInt }
func (*sysPlatform) SeccompInfo() platform.SeccompInfo {
	return platform.StaticSeccompInfo{PlatformName: "test"}
}

func (p *sysPlatform) NewContext(ctx context.Context) platform.Context {
	c := &sysCtx{intr: make(chan struct{}, 1), ret: make(chan uint64, 1)}
	t := kernel.TaskFromContext(ctx)
	p.mu.Lock()
	p.contexts[t] = c
	p.mu.Unlock()
	return c
}

func (p *sysPlatform) ctx(t *kernel.Task) *sysCtx {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.contexts[t]
}

func (*sysPlatform) NewAddressSpace(platform.AddressSpaceOptions) (platform.AddressSpace, error) {
	return sysAS{}, nil
}

// sysCtx is the platform context of kernelgolden: Switch returns
// ErrContextInterrupt when interrupted, and nil (a syscall) when the driver
// queued one.
type sysCtx struct {
	platform.NoCPUNumbers
	intr chan struct{}
	ret  chan uint64

	mu          sync.Mutex
	waiting     bool
	pending     *[7]uint64
	awaitingRet bool
	// fault, when set, makes the next Switch report a user fault instead of
	// a syscall (kernfeat_golden_test.go).
	fault *sysFault
}

func (*sysCtx) Release()                     {}
func (*sysCtx) FullStateChanged()            {}
func (*sysCtx) Preempt()                     {}
func (*sysCtx) PrepareSleep()                {}
func (*sysCtx) PrepareUninterruptibleSleep() {}
func (*sysCtx) PrepareStop()                 {}
func (*sysCtx) PrepareExecve()               {}
func (*sysCtx) PrepareExit()                 {}
func (*sysCtx) PullFullState(platform.AddressSpace, *arch.Context64) error {
	return nil
}

func (c *sysCtx) Interrupt() {
	select {
	case c.intr <- struct{}{}:
	default:
	}
}

func (c *sysCtx) Switch(_ context.Context, _ platform.MemoryManager, ac *arch.Context64, _ int32) (*linux.SignalInfo, hostarch.AccessType, error) {
	c.mu.Lock()
	if c.awaitingRet {
		c.awaitingRet = false
		c.ret <- uint64(ac.Return())
	}
	if fl := c.fault; fl != nil {
		c.fault = nil
		c.awaitingRet = true
		c.mu.Unlock()
		return fl.apply(ac)
	}
	if p := c.pending; p != nil {
		c.pending = nil
		c.awaitingRet = true
		c.mu.Unlock()
		r := &ac.StateData().Regs
		r.Rax, r.Orig_rax, r.Rdi, r.Rsi, r.Rdx, r.R10, r.R8, r.R9 = p[0], p[0], p[1], p[2], p[3], p[4], p[5], p[6]
		return nil, hostarch.NoAccess, nil
	}
	c.waiting = true
	c.mu.Unlock()
	<-c.intr
	c.mu.Lock()
	c.waiting = false
	c.mu.Unlock()
	return nil, hostarch.NoAccess, platform.ErrContextInterrupt
}

func (c *sysCtx) idle() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.waiting && len(c.intr) == 0 && c.pending == nil && c.fault == nil
}

type sysAS struct {
	platform.NoAddressSpaceIO
}

func (sysAS) Release()                    {}
func (sysAS) PreFork()                    {}
func (sysAS) PostFork()                   {}
func (sysAS) Unmap(hostarch.Addr, uint64) {}
func (sysAS) PrepareForPtrace(context.Context, platform.MemoryManager) error {
	return nil
}
func (sysAS) UserModifiedGS(context.Context, platform.MemoryManager) error { return nil }
func (sysAS) MapFile(hostarch.Addr, memmap.File, memmap.FileRange, hostarch.AccessType, bool) error {
	return nil
}

func sysELF() []byte {
	var hdr elf.Header64
	copy(hdr.Ident[:], []byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)})
	hdr.Type = uint16(elf.ET_EXEC)
	hdr.Machine = uint16(elf.EM_X86_64)
	hdr.Version = uint32(elf.EV_CURRENT)
	hdr.Entry = 0x400000
	hdr.Phoff = 64
	hdr.Ehsize = 64
	hdr.Phentsize = 56
	hdr.Phnum = 1
	phdr := elf.Prog64{Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R | elf.PF_X), Vaddr: 0x400000, Paddr: 0x400000, Filesz: 120, Memsz: 120, Align: 0x10000}
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, &hdr)
	_ = binary.Write(&buf, binary.LittleEndian, &phdr)
	return buf.Bytes()
}

type sysFixture struct {
	t    *testing.T
	k    *kernel.Kernel
	mf   *pgalloc.MemoryFile
	plat *sysPlatform
	w    *bufio.Writer
	// bubble is true when the fixture runs inside a synctest bubble
	// (strace_golden_test.go): quiesce is synctest.Wait, and the
	// Timekeeper reads the bubble's fake clock.
	bubble bool
	// lastRet holds the last syscall return printed for each task.
	lastRet map[int]int64
	// vars holds the values of load lines.
	vars map[string]uint64
	// clocks are the Timekeeper's clocks; a restored kernel reads them too
	// (restart_save_golden_test.go).
	clocks sentrytime.Clocks
}

type sysWorkFunc func(*kernel.Task)

func (f sysWorkFunc) TaskWork(t *kernel.Task) { f(t) }

func (f *sysFixture) task(tid int) *kernel.Task {
	t := f.k.TaskSet().Root.TaskWithID(kernel.ThreadID(tid))
	if t == nil {
		f.t.Fatalf("no task %d", tid)
	}
	return t
}

// run runs fn on the task goroutine of tid and waits for it. The task must
// be idle in Switch.
func (f *sysFixture) run(tid int, fn func(*kernel.Task)) {
	t := f.task(tid)
	done := make(chan struct{})
	t.RegisterWork(sysWorkFunc(func(t *kernel.Task) {
		fn(t)
		close(done)
	}))
	f.plat.ctx(t).Interrupt()
	if f.bubble {
		<-done
		return
	}
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		f.t.Fatalf("task %d did not run its work", tid)
	}
}

func (f *sysFixture) syscall(tid int, sysno uint64, args []uint64) {
	t := f.task(tid)
	c := f.plat.ctx(t)
	var p [7]uint64
	p[0] = sysno
	copy(p[1:], args)
	c.mu.Lock()
	c.pending = &p
	c.mu.Unlock()
	c.Interrupt()
}

// quiesce waits until every task is idle in Switch, stopped, blocked, or
// gone, three polls in a row. If AIO callbacks are still running then, it
// waits for them and polls again, because a callback can wake a task.
func (f *sysFixture) quiesce() {
	if f.bubble {
		synctest.Wait()
		return
	}
	f.pollIdle()
	if wg, state := f.aioGoroutines(); state.Load()>>32 != 0 {
		wg.Wait()
		f.pollIdle()
	}
}

// aioGoroutines returns the unexported TaskSet.aioGoroutines wait group and
// its state word (high 32 bits are the counter).
func (f *sysFixture) aioGoroutines() (*sync.WaitGroup, *atomic.Uint64) {
	v := reflect.ValueOf(f.k.TaskSet()).Elem().FieldByName("aioGoroutines")
	wg := (*sync.WaitGroup)(unsafe.Pointer(v.UnsafeAddr()))
	st := reflect.ValueOf(wg).Elem().FieldByName("state")
	return wg, (*atomic.Uint64)(unsafe.Pointer(st.UnsafeAddr()))
}

func (f *sysFixture) pollIdle() {
	deadline := time.Now().Add(20 * time.Second)
	stable := 0
	for stable < 3 {
		if time.Now().After(deadline) {
			// Flush what the script printed so far, to show the stuck op.
			f.w.Flush()
			f.t.Fatalf("tasks did not quiesce")
		}
		time.Sleep(2 * time.Millisecond)
		ok := true
		for _, t := range f.k.TaskSet().Root.Tasks() {
			switch t.TaskGoroutineState() {
			case kernel.TaskGoroutineNonexistent, kernel.TaskGoroutineStopped, kernel.TaskGoroutineBlockedInterruptible:
			case kernel.TaskGoroutineRunningApp:
				if c := f.plat.ctx(t); c == nil || !c.idle() {
					ok = false
				}
			default:
				ok = false
			}
		}
		if ok {
			stable++
		} else {
			stable = 0
		}
	}
}

func (f *sysFixture) sortedTasks() []*kernel.Task {
	root := f.k.TaskSet().Root
	ts := root.Tasks()
	sort.Slice(ts, func(i, j int) bool { return root.IDOfTask(ts[i]) < root.IDOfTask(ts[j]) })
	return ts
}

// returns prints the syscall returns that arrived, in TID order.
func (f *sysFixture) returns() {
	f.printReturns(false)
}

// printReturns prints the syscall returns that arrived, in TID order. With
// tok, it prints each positive return as a token $k1, $k2, ... numbered in
// order of first appearance, and later lines can pass the token.
func (f *sysFixture) printReturns(tok bool) {
	f.quiesce()
	root := f.k.TaskSet().Root
	for _, t := range f.sortedTasks() {
		c := f.plat.ctx(t)
		select {
		case r := <-c.ret:
			if tok && int64(r) > 0 {
				fmt.Fprintf(f.w, "= %d $%s\n", root.IDOfTask(t), f.token(r))
			} else {
				fmt.Fprintf(f.w, "= %d %d\n", root.IDOfTask(t), int64(r))
			}
			if f.lastRet == nil {
				f.lastRet = make(map[int]int64)
			}
			f.lastRet[int(root.IDOfTask(t))] = int64(r)
		default:
		}
	}
}

// token returns the name of the token whose value is v, making one if
// needed.
func (f *sysFixture) token(v uint64) string {
	if f.vars == nil {
		f.vars = make(map[string]uint64)
	}
	for i := 1; ; i++ {
		name := fmt.Sprintf("k%d", i)
		old, ok := f.vars[name]
		if !ok {
			f.vars[name] = v
			return name
		}
		if old == v {
			return name
		}
	}
}

func newSysFixture(t *testing.T, w *bufio.Writer) *sysFixture {
	return newSysFixtureOpts(t, w, false)
}

// newSysFixtureOpts builds the fixture; with bubble, the caller runs inside
// a synctest bubble and the kernel reads the bubble's clock.
func newSysFixtureOpts(t *testing.T, w *bufio.Writer, bubble bool) *sysFixture {
	f := &sysFixture{
		t:      t,
		plat:   &sysPlatform{contexts: make(map[*kernel.Task]*sysCtx)},
		w:      w,
		bubble: bubble,
	}
	fd, err := memutil.CreateMemFD("syscalls-golden", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "syscalls-golden"), pgalloc.MemoryFileOpts{Accounting: usage.NewMemoryLocked()})
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
	f.mf = mf
	k := &kernel.Kernel{Platform: f.plat}
	f.k = k
	k.SetMemoryFile(mf)
	vdso, err := loader.PrepareVDSO(mf)
	if err != nil {
		t.Fatalf("PrepareVDSO: %v", err)
	}
	tk := kernel.NewTimekeeper()
	paramsRange, err := mf.Allocate(hostarch.PageSize, pgalloc.AllocOpts{Kind: usage.System})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	params := kernel.NewVDSOParamPage(mf, paramsRange)
	var clocks sentrytime.Clocks = sentrytime.NewCalibratedClocks(false)
	if bubble {
		clocks = &sysBubbleClocks{start: time.Now()}
	}
	tk.SetClocks(clocks, params)
	f.clocks = clocks
	userNS := auth.NewRootUserNamespace()
	creds := auth.NewRootCredentials(userNS)
	featureSet := cpuid.HostFeatureSet()
	if sysFeatureSet != nil {
		featureSet = *sysFeatureSet
	}
	if err := k.Init(kernel.InitKernelArgs{
		FeatureSet:           featureSet,
		Timekeeper:           tk,
		RootUserNamespace:    userNS,
		ApplicationCores:     4,
		Vdso:                 vdso,
		VdsoParams:           params,
		RootUTSNamespace:     kernel.NewUTSNamespace("host", "domain", userNS),
		RootIPCNamespace:     kernel.NewIPCNamespace(userNS),
		RootPIDNamespace:     kernel.NewRootPIDNamespace(userNS),
		MaxFDLimit:           kernel.MaxFdLimit,
		Cgroup2FSInit:        cgroup2fs.NewFilesystem,
		RootNetworkNamespace: sysRootNetworkNamespace(userNS),
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	sctx := k.SupervisorContext()
	vfsObj := k.VFS()
	vfsObj.MustRegisterFilesystemType("tmpfs", tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	// Scripts may mount procfs (the procnet script reads /proc/net).
	vfsObj.MustRegisterFilesystemType(proc.Name, &proc.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	mntns, err := vfsObj.NewMountNamespace(sctx, creds, "", "tmpfs", &vfs.MountOptions{}, k)
	if err != nil {
		t.Fatalf("NewMountNamespace: %v", err)
	}
	root := mntns.Root(sctx)
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/init")}
	initFD, err := vfsObj.OpenAt(sctx, creds, pop, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_WRONLY, Mode: 0o755})
	if err != nil {
		t.Fatalf("OpenAt: %v", err)
	}
	if _, err := initFD.Write(sctx, usermem.BytesIOSequence(sysELF()), vfs.WriteOptions{}); err != nil {
		t.Fatalf("Write: %v", err)
	}
	initFD.DecRef(sctx)
	root.DecRef(sctx)
	ls, err := limits.NewLinuxLimitSet()
	if err != nil {
		t.Fatalf("NewLinuxLimitSet: %v", err)
	}
	ls.SetUnchecked(limits.AS, limits.Limit{Cur: limits.Infinity, Max: limits.Infinity})
	ls.SetUnchecked(limits.NumberOfFiles, limits.Limit{Cur: 64, Max: 4096})
	ls.SetUnchecked(limits.ProcessCount, limits.Limit{Cur: limits.Infinity, Max: limits.Infinity})
	fdTable := k.NewFDTable()
	_, _, err = k.CreateProcess(kernel.CreateProcessArgs{
		Filename:             "/init",
		Argv:                 []string{"/init"},
		WorkingDirectory:     "/",
		Credentials:          creds,
		FDTable:              fdTable,
		Umask:                0o022,
		MountNamespace:       mntns,
		Limits:               ls,
		MaxSymlinkTraversals: linux.MaxSymlinkTraversals,
		UTSNamespace:         k.RootUTSNamespace(),
		IPCNamespace:         k.RootIPCNamespace(),
		PIDNamespace:         k.RootPIDNamespace(),
		Origin:               kernel.OriginExec,
	})
	fdTable.DecRef(sctx)
	if err != nil {
		t.Fatalf("CreateProcess: %v", err)
	}
	if err := k.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	f.quiesce()
	f.run(1, func(t *kernel.Task) {
		mm := t.MemoryManager()
		stack, err := mm.MMap(t, memmap.MMapOpts{
			Length:   16 * hostarch.PageSize,
			Private:  true,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.AnyAccess,
		})
		if err != nil {
			f.t.Fatalf("MMap: %v", err)
		}
		t.Arch().SetStack(uintptr(stack + 16*hostarch.PageSize))
		if _, err := mm.MMap(t, memmap.MMapOpts{
			Length:   scratchPages * hostarch.PageSize,
			Addr:     scratchAddr,
			Fixed:    true,
			Private:  true,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.AnyAccess,
		}); err != nil {
			f.t.Fatalf("MMap: %v", err)
		}
		// Descriptors 0, 1, and 2 are read-only opens of the root.
		root := t.FSContext().RootDirectory()
		defer root.DecRef(t)
		pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/")}
		file, err := t.Kernel().VFS().OpenAt(t, t.Credentials(), pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			f.t.Fatalf("OpenAt: %v", err)
		}
		defer file.DecRef(t)
		if _, err := t.NewFDs(0, []*vfs.FileDescription{file, file, file}, kernel.FDFlags{}); err != nil {
			f.t.Fatalf("NewFDs: %v", err)
		}
	})
	return f
}

// sysNetStack, when set, backs the root network namespace of new fixtures
// (hostinet_golden_test.go). Other scripts run without a network stack.
var sysNetStack inet.Stack

// sysFeatureSet, when set, is the feature set of new fixtures, so that
// checkpoints do not depend on the host (restart_save_golden_test.go).
// Other scripts use the host's.
var sysFeatureSet *cpuid.FeatureSet

func sysRootNetworkNamespace(userNS *auth.UserNamespace) *inet.Namespace {
	if sysNetStack == nil {
		return nil
	}
	return inet.NewRootNamespace(sysNetStack, nil, userNS)
}

func (f *sysFixture) close() {
	f.k.Kill(linux.WaitStatusExit(0))
	f.k.WaitExited()
}

func (f *sysFixture) mm(tid int) interface {
	CopyIn(context.Context, hostarch.Addr, []byte, usermem.IOOpts) (int, error)
	CopyOut(context.Context, hostarch.Addr, []byte, usermem.IOOpts) (int, error)
} {
	return f.task(tid).MemoryManager()
}

func (f *sysFixture) copyIn(tid int, addr uint64, n int) []byte {
	b := make([]byte, n)
	if _, err := f.mm(tid).CopyIn(f.k.SupervisorContext(), hostarch.Addr(addr), b, usermem.IOOpts{}); err != nil {
		f.t.Fatalf("CopyIn %#x: %v", addr, err)
	}
	return b
}

func (f *sysFixture) copyOut(tid int, addr uint64, b []byte) {
	if _, err := f.mm(tid).CopyOut(f.k.SupervisorContext(), hostarch.Addr(addr), b, usermem.IOOpts{}); err != nil {
		f.t.Fatalf("CopyOut %#x: %v", addr, err)
	}
}

// op runs one script line and prints it and its results:
//
//	sys <tid> <sysno> <args...>     queue a syscall; prints "= <tid> <ret>" for each return
//	str <tid> <addr> <text>         write text and a NUL (text is the rest of the line)
//	poke <tid> <addr> <hex>         write bytes; prints "fault" if the access faults
//	u64 <tid> <addr> <values...>    write little-endian 64-bit values
//	u32 <tid> <addr> <values...>    write little-endian 32-bit values
//	peek <tid> <addr> <len>         print bytes in hex, or "fault"
//	peekret <tid> <addr>            peek as many bytes as tid's last return
//	cstr <tid> <addr> <max>         print the NUL-terminated string at addr
//	stat <tid> <addr>               print struct stat without its times
//	statx <tid> <addr>              print struct statx without its times
//	fds <tid>                       print the descriptors of tid: fd:status flags, * for close-on-exec
//	tasks                           print each task: tid, thread group, parent, exit state
//	load <name> <tid> <addr>        read a u64 that later lines pass as $name (prints nothing)
//	sysv <tid> <sysno> <args...>    like sys, but prints positive returns as tokens $k1, $k2, ...
//	enable <feature>                set Kernel.IOUringEnabled (iouring) or LandlockEnabled (landlock), or register cgroup2 or kmsg (with the log clock at 0)
func (f *sysFixture) op(line string) {
	fmt.Fprintf(f.w, "> %s\n", line)
	f.exec(line)
}

// exec runs one script line without printing it.
func (f *sysFixture) exec(line string) {
	fs := strings.Fields(line)
	n := func(i int) uint64 {
		if strings.HasPrefix(fs[i], "$") {
			v, ok := f.vars[fs[i][1:]]
			if !ok {
				f.t.Fatalf("unknown variable %q in %q", fs[i], line)
			}
			return v
		}
		v, err := strconv.ParseInt(fs[i], 0, 64)
		if err != nil {
			u, err2 := strconv.ParseUint(fs[i], 0, 64)
			if err2 != nil {
				f.t.Fatalf("bad number %q in %q", fs[i], line)
			}
			return u
		}
		return uint64(v)
	}
	tid := func() int { return int(n(1)) }
	le := binary.LittleEndian
	switch fs[0] {
	case "sys", "sysv":
		var args []uint64
		for i := 3; i < len(fs); i++ {
			args = append(args, n(i))
		}
		f.syscall(tid(), n(2), args)
		f.printReturns(fs[0] == "sysv")
	case "str":
		rest := strings.SplitN(line, " ", 4)
		text := ""
		if len(rest) == 4 {
			text = rest[3]
		}
		f.copyOut(tid(), n(2), append([]byte(text), 0))
	case "poke":
		b, err := hex.DecodeString(fs[3])
		if err != nil {
			f.t.Fatalf("bad hex in %q", line)
		}
		// A user access that faults prints "fault" instead of failing.
		if _, err := f.mm(tid()).CopyOut(f.k.SupervisorContext(), hostarch.Addr(n(2)), b, usermem.IOOpts{}); err != nil {
			fmt.Fprintln(f.w, "fault")
		}
	case "u64", "u32":
		var b []byte
		for i := 3; i < len(fs); i++ {
			if fs[0] == "u64" {
				b = le.AppendUint64(b, n(i))
			} else {
				b = le.AppendUint32(b, uint32(n(i)))
			}
		}
		f.copyOut(tid(), n(2), b)
	case "peek":
		b := make([]byte, n(3))
		if _, err := f.mm(tid()).CopyIn(f.k.SupervisorContext(), hostarch.Addr(n(2)), b, usermem.IOOpts{}); err != nil {
			fmt.Fprintln(f.w, "fault")
		} else {
			fmt.Fprintf(f.w, "%x\n", b)
		}
	case "peekret":
		// peekret TID ADDR: peek as many bytes as the last return of TID.
		cnt := f.lastRet[tid()]
		if cnt < 0 {
			cnt = 0
		}
		b := make([]byte, cnt)
		if _, err := f.mm(tid()).CopyIn(f.k.SupervisorContext(), hostarch.Addr(n(2)), b, usermem.IOOpts{}); err != nil {
			fmt.Fprintln(f.w, "fault")
		} else {
			fmt.Fprintf(f.w, "%x\n", b)
		}
	case "peektable":
		// peektable TID ADDR: print the last return of TID's bytes as quoted
		// lines, the first (a header) as is and the rest sorted, since
		// tables such as /proc/net/unix follow map order.
		cnt := f.lastRet[tid()]
		if cnt < 0 {
			cnt = 0
		}
		b := make([]byte, cnt)
		if _, err := f.mm(tid()).CopyIn(f.k.SupervisorContext(), hostarch.Addr(n(2)), b, usermem.IOOpts{}); err != nil {
			fmt.Fprintln(f.w, "fault")
			break
		}
		lines := strings.SplitAfter(string(b), "\n")
		if len(lines) > 0 && lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}
		if len(lines) > 1 {
			sort.Strings(lines[1:])
		}
		for _, l := range lines {
			fmt.Fprintf(f.w, "%q\n", l)
		}
	case "cstr":
		b := f.copyIn(tid(), n(2), int(n(3)))
		if i := bytes.IndexByte(b, 0); i >= 0 {
			b = b[:i]
		}
		fmt.Fprintf(f.w, "%q\n", b)
	case "stat":
		b := f.copyIn(tid(), n(2), 144)
		fmt.Fprintf(f.w, "dev=%#x ino=%d nlink=%d mode=%#o uid=%d gid=%d rdev=%#x size=%d blksize=%d blocks=%d\n",
			le.Uint64(b[0:]), le.Uint64(b[8:]), le.Uint64(b[16:]), le.Uint32(b[24:]), le.Uint32(b[28:]), le.Uint32(b[32:]),
			le.Uint64(b[40:]), int64(le.Uint64(b[48:])), int64(le.Uint64(b[56:])), int64(le.Uint64(b[64:])))
	case "statx":
		b := f.copyIn(tid(), n(2), 256)
		fmt.Fprintf(f.w, "mask=%#x blksize=%d attr=%#x nlink=%d uid=%d gid=%d mode=%#o ino=%d size=%d blocks=%d amask=%#x rdev=%d:%d dev=%d:%d\n",
			le.Uint32(b[0:]), le.Uint32(b[4:]), le.Uint64(b[8:]), le.Uint32(b[16:]), le.Uint32(b[20:]), le.Uint32(b[24:]), le.Uint16(b[28:]),
			le.Uint64(b[32:]), le.Uint64(b[40:]), le.Uint64(b[48:]), le.Uint64(b[56:]),
			le.Uint32(b[128:]), le.Uint32(b[132:]), le.Uint32(b[136:]), le.Uint32(b[140:]))
	case "fds":
		var out []string
		sctx := f.k.SupervisorContext()
		f.task(tid()).FDTable().ForEach(sctx, func(fd int32, file *vfs.FileDescription, flags kernel.FDFlags) bool {
			s := fmt.Sprintf("%d:%#x", fd, file.StatusFlags())
			if flags.CloseOnExec {
				s += "*"
			}
			out = append(out, s)
			return true
		})
		fmt.Fprintf(f.w, "fds [%s]\n", strings.Join(out, " "))
	case "enable":
		// enable <feature>: turn on a kernel feature flag.
		switch fs[1] {
		case "iouring":
			f.k.IOUringEnabled = true
		case "landlock":
			f.k.LandlockEnabled = true
		case "kmsg":
			// Register /dev/kmsg and pin the kernel log's clock at 0.
			if err := memdev.RegisterKmsg(f.k.VFS()); err != nil {
				f.t.Fatalf("RegisterKmsg: %v", err)
			}
			v := reflect.ValueOf(f.k.KernelLog()).Elem().FieldByName("now")
			*(*func() time.Duration)(unsafe.Pointer(v.UnsafeAddr())) = func() time.Duration { return 0 }
		case "cgroup2":
			f.k.VFS().MustRegisterFilesystemType(cgroup2fs.Name, &cgroup2fs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true})
		default:
			f.t.Fatalf("unknown feature in %q", line)
		}
	case "load":
		// load <name> <tid> <addr>: a later argument $name is the u64 at addr.
		if f.vars == nil {
			f.vars = make(map[string]uint64)
		}
		f.vars[fs[1]] = le.Uint64(f.copyIn(int(n(2)), n(3), 8))
	case "tasks":
		f.quiesce()
		root := f.k.TaskSet().Root
		for _, t := range f.sortedTasks() {
			var ppid kernel.ThreadID
			if p := t.Parent(); p != nil {
				ppid = root.IDOfTask(p)
			}
			fmt.Fprintf(f.w, "t %d tg=%d pp=%d x=%v es=%#x\n", root.IDOfTask(t), root.IDOfThreadGroup(t.ThreadGroup()), ppid, t.ExitState(), uint32(t.ExitStatus()))
		}
	default:
		f.t.Fatalf("unknown op %q", line)
	}
}

// sysScript is a named scenario.
type sysScript struct {
	name  string
	lines []string
}

func TestGoldenSyscalls(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_SYSCALLS")
	if dir == "" {
		t.Skip("GVX_GOLDEN_SYSCALLS is not set")
	}
	cpuid.Initialize()
	if err := writeFile(filepath.Join(dir, "table.txt"), writeTable); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(filepath.Join(dir, "scripts.txt"), func(w *bufio.Writer) error {
		for _, s := range sysScripts {
			fmt.Fprintf(w, "# %s\n", s.name)
			if mk, ok := sysScriptStacks[s.name]; ok {
				sysNetStack = mk()
			}
			f := newSysFixture(t, w)
			for _, line := range s.lines {
				f.op(line)
			}
			f.close()
			sysNetStack = nil
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(filepath.Join(dir, "kernellog.txt"), writeKernelLog); err != nil {
		t.Fatal(err)
	}
}

// writeTable writes table.txt:
//
//	table <arch> audit=<n> missing=<errno of Missing>
//	<sysno> <name> <support level> <quoted note> [urls]
//	emulate <addr> <sysno>
func writeTable(w *bufio.Writer) error {
	for _, st := range []*kernel.SyscallTable{sclinux.AMD64, sclinux.ARM64} {
		fmt.Fprintf(w, "table %v audit=%#x\n", st.Arch, st.AuditNumber)
		if st.OS != abi.Linux {
			return fmt.Errorf("unexpected OS %v", st.OS)
		}
		nums := make([]uintptr, 0, len(st.Table))
		for n := range st.Table {
			nums = append(nums, n)
		}
		sort.Slice(nums, func(i, j int) bool { return nums[i] < nums[j] })
		for _, n := range nums {
			sc := st.Table[n]
			fmt.Fprintf(w, "%d %s %d %q %q\n", n, sc.Name, int(sc.SupportLevel), sc.Note, sc.URLs)
		}
		addrs := make([]hostarch.Addr, 0, len(st.Emulate))
		for a := range st.Emulate {
			addrs = append(addrs, a)
		}
		sort.Slice(addrs, func(i, j int) bool { return addrs[i] < addrs[j] })
		for _, a := range addrs {
			fmt.Fprintf(w, "emulate %#x %d\n", uint64(a), st.Emulate[a])
		}
	}
	return nil
}

func writeFile(path string, fn func(w *bufio.Writer) error) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(file)
	// Flush what was written if a script fails, to help debug it.
	defer w.Flush()
	if err := fn(w); err != nil {
		file.Close()
		return err
	}
	if err := w.Flush(); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}
