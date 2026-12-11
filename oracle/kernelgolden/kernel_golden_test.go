// Package kernelgolden writes the golden data of pkg/sentry/kernel. It is a
// separate test binary because the kernel registers a syscall table, a
// process-wide registration that other golden steps must not see.
//
// tasks.txt drives a real kernel.Kernel on a fake platform, the way
// pkg/sentry/fsimpl/devpts tests do. Each platform context blocks in Switch
// until it is interrupted or the driver queues a syscall for it; the
// syscall table holds small handlers over the kernel API. After each
// operation the driver waits until every task is idle and prints the
// state of every task. tests/Gvx.Tests/KernelGoldenTests.cs replays the
// operations against the C# kernel and compares the output.
//
// timekeeper.txt runs a Timekeeper over fake clocks and prints the vDSO
// parameter page and clock readings.
package kernelgolden

import (
	"bufio"
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"z.gfire.dev/gvx/pkg/abi"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroup2fs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/pipefs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/loader"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	sentrytime "z.gfire.dev/gvx/pkg/sentry/time"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// kernelHandlerBase is where fake signal handlers live: handler of sig is
// kernelHandlerBase + sig*0x100. The addresses are never mapped; the fake
// platform never runs application code.
const kernelHandlerBase = 0x10000

type kernelPlatform struct {
	platform.NoCPUPreemptionDetection
	platform.NoCPUNumbers
	mu       sync.Mutex
	contexts map[*kernel.Task]*kernelCtx
}

func (*kernelPlatform) SupportsAddressSpaceIO() bool  { return false }
func (*kernelPlatform) HaveGlobalMemoryBarrier() bool { return false }
func (*kernelPlatform) GlobalMemoryBarrier() error    { return nil }
func (*kernelPlatform) MinUserAddress() hostarch.Addr { return hostarch.Addr(hostarch.PageSize) }
func (*kernelPlatform) MaxUserAddress() hostarch.Addr { return 0x0000_7fff_ffff_f000 }
func (*kernelPlatform) MapUnit() uint64               { return 0 }
func (*kernelPlatform) ConcurrencyCount() int         { return math.MaxInt }
func (*kernelPlatform) SeccompInfo() platform.SeccompInfo {
	return platform.StaticSeccompInfo{PlatformName: "test"}
}

func (p *kernelPlatform) NewContext(ctx context.Context) platform.Context {
	c := &kernelCtx{intr: make(chan struct{}, 1), ret: make(chan uint64, 1)}
	t := kernel.TaskFromContext(ctx)
	p.mu.Lock()
	p.contexts[t] = c
	p.mu.Unlock()
	return c
}

func (p *kernelPlatform) ctx(t *kernel.Task) *kernelCtx {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.contexts[t]
}

func (*kernelPlatform) NewAddressSpace(platform.AddressSpaceOptions) (platform.AddressSpace, error) {
	return kernelAS{}, nil
}

// kernelCtx is a platform context. Switch returns ErrContextInterrupt when
// interrupted, and nil (a syscall) when the driver queued one.
type kernelCtx struct {
	platform.NoCPUNumbers
	intr chan struct{}
	ret  chan uint64

	mu          sync.Mutex
	waiting     bool
	pending     *[7]uint64
	awaitingRet bool
}

func (*kernelCtx) Release()                     {}
func (*kernelCtx) FullStateChanged()            {}
func (*kernelCtx) Preempt()                     {}
func (*kernelCtx) PrepareSleep()                {}
func (*kernelCtx) PrepareUninterruptibleSleep() {}
func (*kernelCtx) PrepareStop()                 {}
func (*kernelCtx) PrepareExecve()               {}
func (*kernelCtx) PrepareExit()                 {}
func (*kernelCtx) PullFullState(platform.AddressSpace, *arch.Context64) error {
	return nil
}

func (c *kernelCtx) Interrupt() {
	select {
	case c.intr <- struct{}{}:
	default:
	}
}

func (c *kernelCtx) Switch(_ context.Context, _ platform.MemoryManager, ac *arch.Context64, _ int32) (*linux.SignalInfo, hostarch.AccessType, error) {
	c.mu.Lock()
	if c.awaitingRet {
		c.awaitingRet = false
		c.ret <- uint64(ac.Return())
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

func (c *kernelCtx) idle() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.waiting && len(c.intr) == 0 && c.pending == nil
}

type kernelAS struct {
	platform.NoAddressSpaceIO
}

func (kernelAS) Release()                    {}
func (kernelAS) PreFork()                    {}
func (kernelAS) PostFork()                   {}
func (kernelAS) Unmap(hostarch.Addr, uint64) {}
func (kernelAS) PrepareForPtrace(context.Context, platform.MemoryManager) error {
	return nil
}
func (kernelAS) UserModifiedGS(context.Context, platform.MemoryManager) error { return nil }
func (kernelAS) MapFile(hostarch.Addr, memmap.File, memmap.FileRange, hostarch.AccessType, bool) error {
	return nil
}

func kernelELF() []byte {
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

// kernelFixture is the kernel under test and the driver state.
type kernelFixture struct {
	t     *testing.T
	k     *kernel.Kernel
	plat  *kernelPlatform
	w     *bufio.Writer
	creds *auth.Credentials
	// Mapped regions each task may use as a stack, by root TID.
	names map[*vfs.FileDescription]string
	pipes int
	// The alternate stack region, mapped in init's address space.
	alt hostarch.Addr
	// Wait results of the last wait4 of each task, by root TID.
	waitMu sync.Mutex
	waits  map[kernel.ThreadID]string
	// bubble is true when the fixture runs inside a synctest bubble: quiesce
	// is synctest.Wait, and the Timekeeper reads the bubble's fake clock.
	bubble bool
	// cpu adds CPU clock readings to dump.
	cpu bool
	// seccomp adds the seccomp mode and no_new_privs to dump.
	seccomp bool
	// identity adds credentials and namespaces to dump; nsIDs numbers
	// namespaces, and pidfds counts pidfd names.
	identity bool
	nsIDs    map[any]int
	pidfds   int
	// ptrace adds each task's tracer to dump.
	ptrace bool
	// clocks are the Timekeeper's clocks, which a restored kernel reuses.
	clocks sentrytime.Clocks
}

// kernelCur is the fixture whose operations the registered syscall table
// serves. The table is process-wide, so it is registered once.
var (
	kernelCur       *kernelFixture
	kernelTableOnce sync.Once
)

// kernelExtraSyscalls, if set before newKernelFixture, adds handlers to the
// syscall table. Sibling golden tests use it for their own system calls.
var kernelExtraSyscalls func(f *kernelFixture, table map[uintptr]kernel.Syscall)

type kernelWorkFunc func(*kernel.Task)

func (f kernelWorkFunc) TaskWork(t *kernel.Task) { f(t) }

func (f *kernelFixture) task(tid int) *kernel.Task {
	t := f.k.TaskSet().Root.TaskWithID(kernel.ThreadID(tid))
	if t == nil {
		f.w.Flush()
		f.t.Fatalf("no task %d", tid)
	}
	return t
}

// run runs fn on the task goroutine of tid and waits for it.
func (f *kernelFixture) run(tid int, fn func(*kernel.Task)) {
	t := f.task(tid)
	done := make(chan struct{})
	t.RegisterWork(kernelWorkFunc(func(t *kernel.Task) {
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

// syscall queues a syscall for tid.
func (f *kernelFixture) syscall(tid int, sysno uintptr, args ...uint64) {
	t := f.task(tid)
	c := f.plat.ctx(t)
	var p [7]uint64
	p[0] = uint64(sysno)
	copy(p[1:], args)
	c.mu.Lock()
	c.pending = &p
	c.mu.Unlock()
	c.Interrupt()
}

func (f *kernelFixture) mmap(tid int) hostarch.Addr {
	var addr hostarch.Addr
	f.run(tid, func(t *kernel.Task) {
		a, err := t.MemoryManager().MMap(t, memmap.MMapOpts{
			Length:   16 * hostarch.PageSize,
			Private:  true,
			Perms:    hostarch.ReadWrite,
			MaxPerms: hostarch.AnyAccess,
		})
		if err != nil {
			f.t.Fatalf("MMap: %v", err)
		}
		addr = a
	})
	return addr
}

// quiesce waits until every task is idle in Switch, stopped, blocked, or
// gone, three polls in a row.
func (f *kernelFixture) quiesce() {
	// A live gofer client keeps a goroutine in a host system call, so the
	// bubble never idles; poll without sleeping on its frozen clock.
	spin := f.bubble && kernelGoferActive
	if f.bubble && !spin {
		synctest.Wait()
		return
	}
	deadline := time.Now().Add(20 * time.Second)
	stable := 0
	for polls := 0; stable < 3; polls++ {
		if spin {
			if polls > 1000000 {
				f.t.Fatalf("tasks did not quiesce")
			}
			for range 100 {
				runtime.Gosched()
			}
		} else {
			if time.Now().After(deadline) {
				f.t.Fatalf("tasks did not quiesce")
			}
			time.Sleep(2 * time.Millisecond)
		}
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

func (f *kernelFixture) sortedTasks() []*kernel.Task {
	root := f.k.TaskSet().Root
	ts := root.Tasks()
	sort.Slice(ts, func(i, j int) bool { return root.IDOfTask(ts[i]) < root.IDOfTask(ts[j]) })
	return ts
}

func (f *kernelFixture) fdName(file *vfs.FileDescription) string {
	if n, ok := f.names[file]; ok {
		return n
	}
	return "?"
}

// dump prints the syscall returns that arrived and the state of each task.
func (f *kernelFixture) dump() {
	f.quiesce()
	root := f.k.TaskSet().Root
	ts := f.sortedTasks()
	for _, t := range ts {
		c := f.plat.ctx(t)
		select {
		case r := <-c.ret:
			tid := root.IDOfTask(t)
			line := fmt.Sprintf("= %d %d", tid, int64(r))
			f.waitMu.Lock()
			if w, ok := f.waits[tid]; ok {
				line += " " + w
				delete(f.waits, tid)
			}
			f.waitMu.Unlock()
			fmt.Fprintln(f.w, line)
		default:
		}
	}
	sctx := f.k.SupervisorContext()
	f.dumpHeader()
	for _, t := range ts {
		tid := root.IDOfTask(t)
		tg := t.ThreadGroup()
		var ppid kernel.ThreadID
		if p := t.Parent(); p != nil {
			ppid = root.IDOfTask(p)
		}
		var pgid kernel.ProcessGroupID
		var sid kernel.SessionID
		if pg := tg.ProcessGroup(); pg != nil {
			pgid = root.IDOfProcessGroup(pg)
			sid = root.IDOfSession(pg.Session())
		}
		fmt.Fprintf(f.w, "  t %d tg=%d nst=%d pp=%d pg=%d sid=%d x=%v s=%q m=%#x p=%#x gp=%#x es=%#x",
			tid, root.IDOfThreadGroup(tg), t.ThreadID(), ppid, pgid, sid, t.ExitState(), t.StateStatus(),
			uint64(t.SignalMask()), uint64(t.TaskPendingSignals()), uint64(tg.PendingSignals()), uint32(t.ExitStatus()))
		if t.ExitState() == kernel.TaskExitNone {
			regs := &t.Arch().StateData().Regs
			// The alternate stack region's address is random; print
			// addresses in it relative to its start.
			if f.alt != 0 && hostarch.Addr(regs.Rip) >= f.alt && hostarch.Addr(regs.Rip) < f.alt+16*hostarch.PageSize {
				fmt.Fprintf(f.w, " ip=a+%#x", regs.Rip-uint64(f.alt))
			} else {
				fmt.Fprintf(f.w, " ip=%#x", regs.Rip)
			}
			if regs.Rip >= kernelHandlerBase && regs.Rip < kernelHandlerBase+65*0x100 {
				var si [128]byte
				var uc [8]byte
				mm := t.MemoryManager()
				mm.CopyIn(sctx, hostarch.Addr(regs.Rsi), si[:], usermem.IOOpts{})
				mm.CopyIn(sctx, hostarch.Addr(regs.Rdx+296), uc[:], usermem.IOOpts{})
				le := binary.LittleEndian
				fmt.Fprintf(f.w, " h=%d si=%d,%d,%d,%d,%d um=%#x onalt=%v", regs.Rdi,
					int32(le.Uint32(si[0:])), int32(le.Uint32(si[8:])), int32(le.Uint32(si[16:])), int32(le.Uint32(si[20:])), int32(le.Uint32(si[24:])),
					le.Uint64(uc[:]), f.alt != 0 && hostarch.Addr(regs.Rsp) > f.alt && hostarch.Addr(regs.Rsp) <= f.alt+16*hostarch.PageSize)
			}
			if t == tg.Leader() && t.FDTable() != nil {
				var fds []string
				t.FDTable().ForEach(sctx, func(fd int32, file *vfs.FileDescription, flags kernel.FDFlags) bool {
					s := fmt.Sprintf("%d:%s", fd, f.fdName(file))
					if flags.CloseOnExec {
						s += "*"
					}
					fds = append(fds, s)
					return true
				})
				fmt.Fprintf(f.w, " fds=[%s]", strings.Join(fds, " "))
			}
		}
		f.dumpExtra(t)
		fmt.Fprintln(f.w)
	}
}

func kernelErrno(err error) int64 {
	if err == nil {
		return 0
	}
	return -int64(kernel.ExtractErrno(err, -1))
}

func kernelSyscallTable() *kernel.SyscallTable {
	sc := func(name string, fn kernel.SyscallFn) kernel.Syscall { return kernel.Syscall{Name: name, Fn: fn} }
	table := map[uintptr]kernel.Syscall{
		15: sc("rt_sigreturn", func(t *kernel.Task, _ uintptr, _ arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
			ctrl, err := t.SignalReturn(true)
			return 0, ctrl, err
		}),
		56: sc("clone", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
			args := linux.CloneArgs{
				Flags:      a[0].Uint64() &^ 0xff,
				ExitSignal: a[0].Uint64() & 0xff,
				Stack:      a[1].Uint64(),
				Pidfd:      a[2].Uint64(),
			}
			ntid, ctrl, err := t.Clone(&args)
			return uintptr(ntid), ctrl, err
		}),
		60: sc("exit", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
			t.PrepareExit(linux.WaitStatusExit(a[0].Int() & 0xff))
			return 0, kernel.CtrlDoExit, nil
		}),
		231: sc("exit_group", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
			t.PrepareGroupExit(linux.WaitStatusExit(a[0].Int() & 0xff))
			return 0, kernel.CtrlDoExit, nil
		}),
		59: sc("execve", func(t *kernel.Task, _ uintptr, _ arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
			return 0, t.Execve([]string{"/init"}, nil, 0, "/init", nil, false), nil
		}),
		61: sc("wait4", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
			f := kernelCur
			pid, options := int(a[0].Int()), int(a[1].Int())
			wopts := kernel.WaitOptions{Events: kernel.EventExit | kernel.EventTraceeStop, ConsumeEvent: true}
			switch {
			case pid < -1:
				wopts.SpecificPGID = kernel.ProcessGroupID(-pid)
			case pid == -1:
			case pid == 0:
				wopts.SpecificPGID = t.PIDNamespace().IDOfProcessGroup(t.ThreadGroup().ProcessGroup())
			default:
				wopts.SpecificTID = kernel.ThreadID(pid)
			}
			switch options & (linux.WCLONE | linux.WALL) {
			case 0:
				wopts.NonCloneTasks = true
			case linux.WCLONE:
				wopts.CloneTasks = true
			default:
				wopts.NonCloneTasks = true
				wopts.CloneTasks = true
			}
			if options&linux.WCONTINUED != 0 {
				wopts.Events |= kernel.EventGroupContinue
			}
			if options&linux.WNOHANG == 0 {
				wopts.BlockInterruptErr = linuxerr.ERESTARTSYS
			}
			if options&linux.WNOTHREAD == 0 {
				wopts.SiblingChildren = true
			}
			if options&linux.WUNTRACED != 0 {
				wopts.Events |= kernel.EventChildGroupStop
			}
			wr, err := t.Wait(&wopts)
			if err == kernel.ErrNoWaitableEvent {
				return 0, nil, nil
			}
			if err != nil {
				return 0, nil, err
			}
			f.waitMu.Lock()
			f.waits[f.k.TaskSet().Root.IDOfTask(t)] = fmt.Sprintf("status=%#x event=%d uid=%d", uint32(wr.Status), wr.Event, wr.UID)
			f.waitMu.Unlock()
			return uintptr(wr.TID), nil, nil
		}),
		13: sc("rt_sigaction", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
			act := linux.SigAction{Handler: a[1].Uint64(), Flags: a[2].Uint64(), Mask: linux.SignalSet(a[3].Uint64())}
			old, err := t.ThreadGroup().SetSigAction(linux.Signal(a[0].Int()), &act)
			return uintptr(old.Handler), nil, err
		}),
		14: sc("rt_sigprocmask", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
			old := t.SignalMask()
			t.SetSignalMask(linux.SignalSet(a[0].Uint64()) &^ kernel.UnblockableSignals)
			return uintptr(old), nil, nil
		}),
		62: sc("kill", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
			pid, sig := int(a[0].Int()), linux.Signal(a[1].Int())
			switch {
			case pid > 0:
				target := t.PIDNamespace().TaskWithID(kernel.ThreadID(pid))
				if target == nil {
					return 0, nil, linuxerr.ESRCH
				}
				info := kernel.SignalInfoNoInfo(sig, t, target)
				return 0, nil, target.ThreadGroup().SendSignalFrom(t, info)
			default:
				pgid := kernel.ProcessGroupID(-pid)
				if pid == 0 {
					pgid = t.PIDNamespace().IDOfProcessGroup(t.ThreadGroup().ProcessGroup())
				}
				pg := t.PIDNamespace().ProcessGroupWithID(pgid)
				if pg == nil {
					return 0, nil, linuxerr.ESRCH
				}
				info := kernel.SignalInfoNoInfo(sig, t, t)
				return 0, nil, pg.SendSignalFrom(t, info)
			}
		}),
		200: sc("tkill", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
			target := t.PIDNamespace().TaskWithID(kernel.ThreadID(a[0].Int()))
			if target == nil {
				return 0, nil, linuxerr.ESRCH
			}
			info := kernel.SignalInfoNoInfo(linux.Signal(a[1].Int()), t, target)
			info.Code = linux.SI_TKILL
			return 0, nil, target.SendSignalFrom(t, info)
		}),
		112: sc("setsid", func(t *kernel.Task, _ uintptr, _ arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
			sid, err := t.ThreadGroup().CreateSession(t)
			return uintptr(sid), nil, err
		}),
		109: sc("setpgid", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
			tg := t.ThreadGroup()
			if pid := kernel.ThreadID(a[0].Int()); pid != 0 {
				ot := t.PIDNamespace().TaskWithID(pid)
				if ot == nil {
					return 0, nil, linuxerr.ESRCH
				}
				tg = ot.ThreadGroup()
			}
			pgid := kernel.ProcessGroupID(a[1].Int())
			def := kernel.ProcessGroupID(t.PIDNamespace().IDOfThreadGroup(tg))
			if pgid == 0 {
				pgid = def
			}
			if pgid == def {
				return 0, nil, tg.CreateProcessGroup()
			}
			return 0, nil, tg.JoinProcessGroup(t.PIDNamespace(), pgid)
		}),
		131: sc("sigaltstack", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
			f := kernelCur
			ss := linux.SignalStack{Flags: linux.SS_DISABLE}
			if a[0].Uint64() != 0 {
				ss = linux.SignalStack{Addr: uint64(f.alt), Size: 16 * hostarch.PageSize}
			}
			if !t.SetSignalStack(ss) {
				return 0, nil, linuxerr.EPERM
			}
			return 0, nil, nil
		}),
		157: sc("prctl", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
			t.SetParentDeathSignal(linux.Signal(a[0].Int()))
			return 0, nil, nil
		}),
		22: sc("pipe", func(t *kernel.Task, _ uintptr, _ arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
			f := kernelCur
			r, w, err := pipefs.NewConnectedPipeFDs(t, f.k.PipeMount(), 0)
			if err != nil {
				return 0, nil, err
			}
			defer r.DecRef(t)
			defer w.DecRef(t)
			f.pipes++
			f.names[r] = fmt.Sprintf("p%dr", f.pipes)
			f.names[w] = fmt.Sprintf("p%dw", f.pipes)
			fds, err := t.NewFDs(0, []*vfs.FileDescription{r, w}, kernel.FDFlags{})
			if err != nil {
				return 0, nil, err
			}
			return uintptr(fds[0]), nil, nil
		}),
		32: sc("dup", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
			file := t.GetFile(a[0].Int())
			if file == nil {
				return 0, nil, linuxerr.EBADF
			}
			defer file.DecRef(t)
			fd, err := t.NewFDFrom(a[1].Int(), file, kernel.FDFlags{})
			return uintptr(fd), nil, err
		}),
		33: sc("dup2", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
			file := t.GetFile(a[0].Int())
			if file == nil {
				return 0, nil, linuxerr.EBADF
			}
			defer file.DecRef(t)
			df, err := t.NewFDAt(a[1].Int(), file, kernel.FDFlags{})
			if err != nil {
				return 0, nil, err
			}
			if df != nil {
				df.DecRef(t)
			}
			return uintptr(a[1].Int()), nil, nil
		}),
		3: sc("close", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
			file := t.FDTable().Remove(t, a[0].Int())
			if file == nil {
				return 0, nil, linuxerr.EBADF
			}
			file.DecRef(t)
			return 0, nil, nil
		}),
		72: sc("fcntl", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
			return 0, nil, t.FDTable().SetFlags(t, a[0].Int(), kernel.FDFlags{CloseOnExec: a[1].Int() != 0})
		}),
		160: sc("setrlimit", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
			lim := limits.Limit{Cur: a[0].Uint64(), Max: limits.Infinity}
			_, err := t.ThreadGroup().Limits().Set(limits.NumberOfFiles, lim, true)
			return 0, nil, err
		}),
	}
	kernelStage2Syscalls(table)
	if kernelExtraSyscalls != nil {
		kernelExtraSyscalls(kernelCur, table)
	}
	return &kernel.SyscallTable{
		OS:          abi.Linux,
		Arch:        arch.AMD64,
		AuditNumber: linux.AUDIT_ARCH_X86_64,
		Table:       table,
		Missing: func(*kernel.Task, uintptr, arch.SyscallArguments) (uintptr, error) {
			return 0, linuxerr.ENOSYS
		},
	}
}

// kernelFixtureOpts changes the kernel that newKernelFixtureOpts builds. The
// zero value gives the kernel of tasks.txt.
type kernelFixtureOpts struct {
	// featureSet replaces the host feature set.
	featureSet *cpuid.FeatureSet
	// clocks replaces the calibrated host clocks.
	clocks sentrytime.Clocks
	// netns is the root network namespace.
	netns func(userNS *auth.UserNamespace) *inet.Namespace
	// argv and envv replace the arguments and environment of init.
	argv, envv []string
	// setup runs on the root of the mount namespace before init starts.
	setup func(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry)
	// bubble runs the fixture inside a synctest bubble with its fake clock.
	bubble bool
}

func newKernelFixture(t *testing.T, w *bufio.Writer) *kernelFixture {
	return newKernelFixtureOpts(t, w, kernelFixtureOpts{})
}

func newKernelFixtureOpts(t *testing.T, w *bufio.Writer, opts kernelFixtureOpts) *kernelFixture {
	cpuid.Initialize()
	f := &kernelFixture{
		t:      t,
		plat:   &kernelPlatform{contexts: make(map[*kernel.Task]*kernelCtx)},
		w:      w,
		names:  make(map[*vfs.FileDescription]string),
		waits:  make(map[kernel.ThreadID]string),
		bubble: opts.bubble,
	}
	kernelCur = f
	kernelTableOnce.Do(func() { kernel.RegisterSyscallTable(kernelSyscallTable()) })
	fd, err := memutil.CreateMemFD("kernel-golden", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "kernel-golden"), pgalloc.MemoryFileOpts{Accounting: usage.NewMemoryLocked()})
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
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
	var clocks sentrytime.Clocks
	switch {
	case opts.clocks != nil:
		clocks = opts.clocks
	case opts.bubble:
		clocks = &kernelBubbleClocks{start: time.Now()}
	default:
		clocks = sentrytime.NewCalibratedClocks(false)
	}
	tk.SetClocks(clocks, params)
	f.clocks = clocks
	userNS := auth.NewRootUserNamespace()
	f.creds = auth.NewRootCredentials(userNS)
	fs := cpuid.HostFeatureSet()
	if opts.featureSet != nil {
		fs = *opts.featureSet
	}
	var netns *inet.Namespace
	if opts.netns != nil {
		netns = opts.netns(userNS)
	}
	if err := k.Init(kernel.InitKernelArgs{
		FeatureSet:           fs,
		RootNetworkNamespace: netns,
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
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	sctx := k.SupervisorContext()
	vfsObj := k.VFS()
	vfsObj.MustRegisterFilesystemType("tmpfs", tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	mntns, err := vfsObj.NewMountNamespace(sctx, f.creds, "", "tmpfs", &vfs.MountOptions{}, k)
	if err != nil {
		t.Fatalf("NewMountNamespace: %v", err)
	}
	root := mntns.Root(sctx)
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/init")}
	initFD, err := vfsObj.OpenAt(sctx, f.creds, pop, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_WRONLY, Mode: 0o755})
	if err != nil {
		t.Fatalf("OpenAt: %v", err)
	}
	if _, err := initFD.Write(sctx, usermem.BytesIOSequence(kernelELF()), vfs.WriteOptions{}); err != nil {
		t.Fatalf("Write: %v", err)
	}
	initFD.DecRef(sctx)
	if opts.setup != nil {
		opts.setup(sctx, vfsObj, f.creds, root)
	}
	root.DecRef(sctx)
	ls, err := limits.NewLinuxLimitSet()
	if err != nil {
		t.Fatalf("NewLinuxLimitSet: %v", err)
	}
	ls.SetUnchecked(limits.AS, limits.Limit{Cur: limits.Infinity, Max: limits.Infinity})
	ls.SetUnchecked(limits.NumberOfFiles, limits.Limit{Cur: 64, Max: limits.Infinity})
	ls.SetUnchecked(limits.ProcessCount, limits.Limit{Cur: limits.Infinity, Max: limits.Infinity})
	fdTable := k.NewFDTable()
	argv := []string{"/init"}
	if opts.argv != nil {
		argv = opts.argv
	}
	_, _, err = k.CreateProcess(kernel.CreateProcessArgs{
		Filename:             "/init",
		Argv:                 argv,
		Envv:                 opts.envv,
		WorkingDirectory:     "/",
		Credentials:          f.creds,
		FDTable:              fdTable,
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
	// Give init a stack and map the alternate signal stack.
	stack := f.mmap(1)
	f.run(1, func(t *kernel.Task) { t.Arch().SetStack(uintptr(stack + 16*hostarch.PageSize)) })
	f.alt = f.mmap(1)
	return f
}

// op parses and runs one operation line, then prints it and the state.
func (f *kernelFixture) op(line string) {
	fmt.Fprintf(f.w, "> %s\n", line)
	fs := strings.Fields(line)
	n := func(i int) uint64 {
		v, err := strconv.ParseInt(fs[i], 0, 64)
		if err != nil {
			f.t.Fatalf("bad number %q in %q", fs[i], line)
		}
		return uint64(v)
	}
	tid := func() int { return int(n(1)) }
	switch fs[0] {
	case "fork":
		f.syscall(tid(), 56, uint64(linux.SIGCHLD), 0)
	case "clone":
		var stack uint64
		if fs[3] == "1" {
			stack = uint64(f.mmap(tid()) + 16*hostarch.PageSize)
		}
		f.syscall(tid(), 56, n(2), stack)
	case "exit":
		f.syscall(tid(), 60, n(2))
	case "exitgroup":
		f.syscall(tid(), 231, n(2))
	case "execve":
		f.syscall(tid(), 59)
	case "sigaction":
		handler := uint64(linux.SIG_DFL)
		switch fs[3] {
		case "ign":
			handler = linux.SIG_IGN
		case "h":
			handler = kernelHandlerBase + n(2)*0x100
		}
		f.syscall(tid(), 13, n(2), handler, n(4)|linux.SA_RESTORER, n(5))
	case "sigmask":
		f.syscall(tid(), 14, n(2))
	case "kill":
		f.syscall(tid(), 62, n(2), n(3))
	case "tkill":
		f.syscall(tid(), 200, n(2), n(3))
	case "sigreturn":
		// The handler's return pops the restorer address first.
		f.run(tid(), func(t *kernel.Task) { t.Arch().SetStack(t.Arch().Stack() + 8) })
		f.syscall(tid(), 15)
	case "wait":
		f.syscall(tid(), 61, n(2), n(3))
	case "setsid":
		f.syscall(tid(), 112)
	case "setpgid":
		f.syscall(tid(), 109, n(2), n(3))
	case "altstack":
		f.syscall(tid(), 131, n(2))
	case "pdeathsig":
		f.syscall(tid(), 157, n(2))
	case "pipe":
		f.syscall(tid(), 22)
	case "dup":
		f.syscall(tid(), 32, n(2), n(3))
	case "dup2":
		f.syscall(tid(), 33, n(2), n(3))
	case "close":
		f.syscall(tid(), 3, n(2))
	case "cloexec":
		f.syscall(tid(), 72, n(2), n(3))
	case "nofile":
		f.syscall(tid(), 160, n(2))
	case "nosys":
		f.syscall(tid(), 999)
	case "ext":
		f.k.SendExternalSignal(&linux.SignalInfo{Signo: int32(n(1)), Code: linux.SI_USER}, "golden")
	case "killall":
		f.k.Kill(linux.WaitStatusExit(int32(n(1))))
		f.k.WaitExited()
	default:
		if !f.extraOp(fs, n) {
			f.t.Fatalf("unknown op %q", line)
		}
	}
	f.dump()
}

// kernelScript lists the operations. Handler addresses are
// kernelHandlerBase+sig*0x100; masks and flags are hex.
var kernelScript = []string{
	// Process creation, threads, and the PID namespace tree.
	"fork 1",
	"fork 2",
	"clone 1 0x50f00 1",    // CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM
	"clone 1 0x20000011 0", // CLONE_NEWPID with SIGCHLD
	"clone 5 0x8011 0",     // CLONE_PARENT from the namespace init: EINVAL
	"fork 5",
	"clone 2 0x8011 0", // CLONE_PARENT
	"clone 1 0x800 0",  // CLONE_SIGHAND without CLONE_VM: EINVAL
	"nosys 1",
	// Sessions and process groups.
	"setsid 2",
	"setsid 2",
	"setpgid 1 3 0",
	"setpgid 2 0 0",
	"setpgid 1 7 2",
	// Signal actions, masks, and delivery to handlers.
	"sigaction 1 10 h 0x0 0x200",
	"sigaction 1 9 h 0x0 0x0",
	"sigmask 1 0x200",
	"tkill 1 1 10",
	"tkill 1 1 10",
	"sigmask 1 0x0",
	"sigreturn 1",
	"sigaction 1 12 h 0x40000000 0x0", // SA_NODEFER
	"kill 2 1 12",
	"sigreturn 1",
	"altstack 1 1",
	"sigaction 1 14 h 0x8000000 0x0", // SA_ONSTACK
	"tkill 1 1 14",
	"altstack 1 0",
	"sigreturn 1",
	"altstack 1 0",
	"sigaction 1 15 h 0x80000000 0x0", // SA_RESETHAND
	"tkill 1 1 15",
	"sigreturn 1",
	"sigaction 1 15 dfl 0x0 0x0",
	// Realtime signal queueing.
	"sigmask 3 0x300000200",
	"tkill 1 3 33",
	"tkill 1 3 33",
	"tkill 1 3 10",
	"kill 1 3 34",
	"sigaction 3 33 ign 0x0 0x0",
	"sigaction 3 34 h 0x0 0x0",
	"sigmask 3 0x200",
	"sigreturn 3",
	// Group stop and continue.
	"kill 1 2 19",
	"wait 1 2 0x2",
	"wait 1 2 0x3",
	"kill 1 2 18",
	"wait 1 2 0x9",
	"wait 1 2 0x1",
	// Default actions terminate the group; waits from a child PID namespace.
	"kill 1 6 15",
	"wait 1 -1 0x1",
	"wait 5 2 0x0",
	// Threads: exit of a thread, then of the leader with a live thread.
	"clone 2 0x50f00 1",
	"exit 8 3",
	"wait 2 8 0x40000000",
	"clone 2 0x50f00 1",
	"exit 2 4",
	"wait 1 2 0x1",
	"exit 9 5",
	"wait 1 2 0x0",
	// Parent death signal and reparenting to init.
	"fork 7",
	"pdeathsig 10 10",
	"sigaction 10 10 h 0x0 0x0",
	"exitgroup 7 2",
	"wait 1 7 0x0",
	"sigreturn 10",
	"exitgroup 10 7",
	"wait 1 10 0x0",
	// A blocking wait woken by a child exit, and one interrupted by a signal.
	"fork 1",
	"wait 1 11 0x0",
	"exit 11 9",
	"sigaction 1 17 h 0x10000000 0x0", // SIGCHLD handler with SA_RESTART
	"fork 1",
	"wait 1 12 0x0",
	"tkill 12 1 17",
	"sigreturn 1",
	"exit 12 0",
	"wait 1 12 0x1",
	"sigreturn 1",
	// vfork stops the parent until the child exits.
	"sigaction 1 17 dfl 0x0 0x0",
	"clone 1 0x4111 0", // CLONE_VM|CLONE_VFORK|SIGCHLD
	"exitgroup 13 1",
	"wait 1 13 0x0",
	// execve kills sibling threads and promotes the execing thread.
	"fork 1",
	"clone 14 0x50f00 1",
	"sigaction 14 10 h 0x0 0x0",
	"execve 15",
	"wait 1 14 0x1",
	// File descriptor tables.
	"pipe 1",
	"dup 1 0 0",
	"dup 1 1 10",
	"dup2 1 0 5",
	"cloexec 1 5 1",
	"close 1 1",
	"close 1 1",
	"fork 1",
	"close 16 0",
	"pipe 16",
	"execve 16",
	"nofile 1 6",
	"dup 1 0 0",
	"dup 1 0 0",
	"dup 1 0 0",
	"dup 1 0 0",
	"dup2 1 0 6",
	// External signals go to init; SIGKILL ends a group, then everything.
	"ext 10",
	"sigreturn 1",
	"kill 1 16 9",
	"wait 1 16 0x0",
	"killall 0",
}

func TestGoldenKernel(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_KERNEL")
	if dir == "" {
		t.Skip("GVX_GOLDEN_KERNEL is not set")
	}
	file, err := os.Create(filepath.Join(dir, "tasks.txt"))
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(file)
	defer w.Flush()
	f := newKernelFixture(t, w)
	f.dump()
	for _, line := range kernelScript {
		f.op(line)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := kernelTimekeeperGolden(filepath.Join(dir, "timekeeper.txt")); err != nil {
		t.Fatal(err)
	}
	kernelTimersGolden(t, filepath.Join(dir, "timers.txt"))
	kernelSeccompGolden(t, filepath.Join(dir, "seccomp.txt"))
	kernelIdentityGolden(t, filepath.Join(dir, "identity.txt"))
	kernelPtraceGolden(t, filepath.Join(dir, "ptrace.txt"))
	kernelUsertrapGolden(t, filepath.Join(dir, "usertrap.txt"))
}

// kernelClocks is a fake sentrytime.Clocks whose readings come from lists.
type kernelClocks struct {
	mono, real []int64
	raw        bool
	updates    int
}

func (c *kernelClocks) Update(parked bool) sentrytime.UpdateResult {
	c.updates++
	p := func(base int64) sentrytime.Parameters {
		return sentrytime.Parameters{BaseCycles: sentrytime.TSCValue(c.updates * 1000), BaseRef: sentrytime.ReferenceNS(base), Frequency: 1_000_000_000}
	}
	r := sentrytime.UpdateResult{
		Monotonic:   p(5000 + int64(c.updates)),
		MonotonicOk: c.updates%3 != 0,
		Realtime:    p(9000 + int64(c.updates)),
		RealtimeOk:  true,
	}
	if c.raw {
		r.MonotonicRaw = p(7000)
		r.MonotonicRawOk = parked
	}
	return r
}

func (c *kernelClocks) GetTime(id sentrytime.ClockID) (int64, error) {
	var v int64
	switch id {
	case sentrytime.Realtime:
		v, c.real = c.real[0], c.real[1:]
	default:
		v, c.mono = c.mono[0], c.mono[1:]
	}
	return v, nil
}

func (c *kernelClocks) MonotonicRawEnabled() bool { return c.raw }

func (c *kernelClocks) TSCSnapshot() (sentrytime.TSCSnapshot, bool) {
	return sentrytime.TSCSnapshot{}, false
}

// kernelTimekeeperGolden writes timekeeper.txt:
//
//	page <seq> <14 parameter words>     after SetClocks and after each GetTime that ran an update
//	get <clock> <ns>                    Timekeeper.GetTime
//	boot <ns>                           BootTime
func kernelTimekeeperGolden(path string) error {
	return kernelCreate(path, func(w *bufio.Writer) error {
		for _, raw := range []bool{false, true} {
			fd, err := memutil.CreateMemFD("kernel-tk", 0)
			if err != nil {
				return err
			}
			mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "kernel-tk"), pgalloc.MemoryFileOpts{Accounting: usage.NewMemoryLocked()})
			if err != nil {
				return err
			}
			fr, err := mf.Allocate(hostarch.PageSize, pgalloc.AllocOpts{Kind: usage.System})
			if err != nil {
				return err
			}
			params := kernel.NewVDSOParamPage(mf, fr)
			clocks := &kernelClocks{
				mono: []int64{100, 150, 140, 160, 400, 390, 500, 510, 520},
				real: []int64{1_000_000, 1_000_500, 1_000_700},
				raw:  raw,
			}
			tk := kernel.NewTimekeeper()
			tk.SetClocks(clocks, params)
			dumpPage := func() error {
				bs, err := mf.MapInternal(fr, hostarch.Read)
				if err != nil {
					return err
				}
				b := make([]byte, 8+14*8)
				copy(b, bs.Head().ToSlice())
				fmt.Fprintf(w, "page")
				for i := 0; i < len(b); i += 8 {
					fmt.Fprintf(w, " %d", int64(binary.LittleEndian.Uint64(b[i:])))
				}
				fmt.Fprintln(w)
				return nil
			}
			fmt.Fprintf(w, "raw %v\nboot %d\n", raw, tk.BootTime().Nanoseconds())
			if err := dumpPage(); err != nil {
				return err
			}
			for _, c := range []sentrytime.ClockID{sentrytime.Monotonic, sentrytime.Realtime, sentrytime.Monotonic, sentrytime.Boottime, sentrytime.MonotonicRaw, sentrytime.Monotonic, sentrytime.Realtime, sentrytime.Monotonic} {
				v, err := tk.GetTime(c)
				if err != nil {
					return err
				}
				fmt.Fprintf(w, "get %d %d\n", c, v)
			}
			if err := dumpPage(); err != nil {
				return err
			}
			tk.Destroy()
		}
		return nil
	})
}

func kernelCreate(path string, fn func(w *bufio.Writer) error) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(file)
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
