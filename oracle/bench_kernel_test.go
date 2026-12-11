package main

// Go side of the kernel comparison. The C# twin lives in
// bench/Gvx.Benchmarks/KernelBench.cs under the same names. The fixture is
// a kernel with one created (not started) init task on a fake platform.
// Each iteration repeats its operation 1024 times.

import (
	"bytes"
	_ "unsafe" // for go:linkname
	"debug/elf"
	"encoding/binary"
	"io"
	"math"
	"os"
	"testing"

	"z.gfire.dev/gvx/pkg/abi"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/bpf"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/log"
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

// kernelBenchEvaluateSyscallFilters runs the seccomp filters of a task, as
// syscall entry does.
//
//go:linkname kernelBenchEvaluateSyscallFilters z.gfire.dev/gvx/pkg/sentry/kernel.(*Task).evaluateSyscallFilters
func kernelBenchEvaluateSyscallFilters(t *kernel.Task, sysno int32, args arch.SyscallArguments, ip hostarch.Addr) uint32

type kernelBenchPlatform struct {
	platform.NoCPUPreemptionDetection
	platform.NoCPUNumbers
}

func (*kernelBenchPlatform) SupportsAddressSpaceIO() bool  { return false }
func (*kernelBenchPlatform) HaveGlobalMemoryBarrier() bool { return false }
func (*kernelBenchPlatform) GlobalMemoryBarrier() error    { return nil }
func (*kernelBenchPlatform) MinUserAddress() hostarch.Addr { return hostarch.Addr(hostarch.PageSize) }
func (*kernelBenchPlatform) MaxUserAddress() hostarch.Addr { return 0x0000_7fff_ffff_f000 }
func (*kernelBenchPlatform) MapUnit() uint64               { return 0 }
func (*kernelBenchPlatform) ConcurrencyCount() int         { return math.MaxInt }
func (*kernelBenchPlatform) SeccompInfo() platform.SeccompInfo {
	return platform.StaticSeccompInfo{PlatformName: "bench"}
}
func (*kernelBenchPlatform) NewContext(context.Context) platform.Context { return &kernelBenchCtx{} }
func (*kernelBenchPlatform) NewAddressSpace(platform.AddressSpaceOptions) (platform.AddressSpace, error) {
	return kernelBenchAS{}, nil
}

type kernelBenchCtx struct{ platform.NoCPUNumbers }

func (*kernelBenchCtx) Release()                     {}
func (*kernelBenchCtx) FullStateChanged()            {}
func (*kernelBenchCtx) Preempt()                     {}
func (*kernelBenchCtx) PrepareSleep()                {}
func (*kernelBenchCtx) PrepareUninterruptibleSleep() {}
func (*kernelBenchCtx) PrepareStop()                 {}
func (*kernelBenchCtx) PrepareExecve()               {}
func (*kernelBenchCtx) PrepareExit()                 {}
func (*kernelBenchCtx) Interrupt()                   {}
func (*kernelBenchCtx) PullFullState(platform.AddressSpace, *arch.Context64) error {
	return nil
}
func (*kernelBenchCtx) Switch(context.Context, platform.MemoryManager, *arch.Context64, int32) (*linux.SignalInfo, hostarch.AccessType, error) {
	return nil, hostarch.NoAccess, platform.ErrContextInterrupt
}

type kernelBenchAS struct{ platform.NoAddressSpaceIO }

func (kernelBenchAS) Release()                    {}
func (kernelBenchAS) PreFork()                    {}
func (kernelBenchAS) PostFork()                   {}
func (kernelBenchAS) Unmap(hostarch.Addr, uint64) {}
func (kernelBenchAS) PrepareForPtrace(context.Context, platform.MemoryManager) error {
	return nil
}
func (kernelBenchAS) UserModifiedGS(context.Context, platform.MemoryManager) error { return nil }
func (kernelBenchAS) MapFile(hostarch.Addr, memmap.File, memmap.FileRange, hostarch.AccessType, bool) error {
	return nil
}

func kernelBenchELF() []byte {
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

// kernelBenchSetup returns a kernel and its created init task.
// kernelBenchNetNS, when set, builds the root network namespace of the next
// kernelBenchSetup.
var kernelBenchNetNS func(*auth.UserNamespace) *inet.Namespace

func kernelBenchSetup(b *testing.B) (*kernel.Kernel, *kernel.Task) {
	oldTarget := log.Log().Emitter
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	b.Cleanup(func() { log.SetTarget(oldTarget) })
	cpuid.Initialize()
	if _, ok := kernel.LookupSyscallTable(abi.Linux, arch.AMD64); !ok {
		kernel.RegisterSyscallTable(&kernel.SyscallTable{OS: abi.Linux, Arch: arch.AMD64})
	}
	fd, err := memutil.CreateMemFD("kernel-bench", 0)
	if err != nil {
		b.Fatal(err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "kernel-bench"), pgalloc.MemoryFileOpts{Accounting: usage.NewMemoryLocked()})
	if err != nil {
		b.Fatal(err)
	}
	k := &kernel.Kernel{Platform: &kernelBenchPlatform{}}
	k.SetMemoryFile(mf)
	vdso, err := loader.PrepareVDSO(mf)
	if err != nil {
		b.Fatal(err)
	}
	tk := kernel.NewTimekeeper()
	fr, err := mf.Allocate(hostarch.PageSize, pgalloc.AllocOpts{Kind: usage.System})
	if err != nil {
		b.Fatal(err)
	}
	params := kernel.NewVDSOParamPage(mf, fr)
	tk.SetClocks(sentrytime.NewCalibratedClocks(false), params)
	userNS := auth.NewRootUserNamespace()
	creds := auth.NewRootCredentials(userNS)
	var netns *inet.Namespace
	if kernelBenchNetNS != nil {
		netns = kernelBenchNetNS(userNS)
	}
	if err := k.Init(kernel.InitKernelArgs{
		RootNetworkNamespace: netns,
		FeatureSet:           cpuid.HostFeatureSet(),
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
		b.Fatal(err)
	}
	sctx := k.SupervisorContext()
	vfsObj := k.VFS()
	vfsObj.MustRegisterFilesystemType("tmpfs", tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	mntns, err := vfsObj.NewMountNamespace(sctx, creds, "", "tmpfs", &vfs.MountOptions{}, k)
	if err != nil {
		b.Fatal(err)
	}
	root := mntns.Root(sctx)
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/init")}
	initFD, err := vfsObj.OpenAt(sctx, creds, pop, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_WRONLY, Mode: 0o755})
	if err != nil {
		b.Fatal(err)
	}
	if _, err := initFD.Write(sctx, usermem.BytesIOSequence(kernelBenchELF()), vfs.WriteOptions{}); err != nil {
		b.Fatal(err)
	}
	initFD.DecRef(sctx)
	root.DecRef(sctx)
	ls := limits.NewLimitSet()
	fdTable := k.NewFDTable()
	tg, _, err := k.CreateProcess(kernel.CreateProcessArgs{
		Filename:             "/init",
		Argv:                 []string{"/init"},
		WorkingDirectory:     "/",
		Credentials:          creds,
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
		b.Fatal(err)
	}
	return k, tg.Leader()
}

func BenchmarkKernel(b *testing.B) {
	k, t := kernelBenchSetup(b)
	sctx := k.SupervisorContext()
	r, w, err := pipefs.NewConnectedPipeFDs(sctx, k.PipeMount(), 0)
	if err != nil {
		b.Fatal(err)
	}
	fdt := t.FDTable()
	if _, err := fdt.NewFDs(sctx, 0, []*vfs.FileDescription{r, w}, kernel.FDFlags{}); err != nil {
		b.Fatal(err)
	}
	// SIGUSR1 stays blocked, so sends queue without interrupting the task.
	t.SetSignalMask(linux.SignalSetOf(linux.SIGUSR1))
	set := linux.SignalSetOf(linux.SIGUSR1)
	b.Run("SignalSendDequeue", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for j := 0; j < 1024; j++ {
				if err := t.SendSignal(&linux.SignalInfo{Signo: int32(linux.SIGUSR1), Code: linux.SI_TKILL}); err != nil {
					b.Fatal(err)
				}
				if _, err := t.Sigtimedwait(set, 0); err != nil {
					b.Fatal(err)
				}
			}
		}
	})
	b.Run("FDTableGet", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for j := 0; j < 1024; j++ {
				f, _ := fdt.Get(int32(j & 1))
				f.DecRef(sctx)
			}
		}
	})
	b.Run("FDTableSet", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for j := 0; j < 1024; j++ {
				old, err := fdt.NewFDAt(sctx, 5, r, kernel.FDFlags{CloseOnExec: j&1 != 0})
				if err != nil {
					b.Fatal(err)
				}
				if old != nil {
					old.DecRef(sctx)
				}
			}
		}
	})
	b.Run("TimerArmDisarm", func(b *testing.B) {
		id, err := t.IntervalTimerCreate(k.MonotonicClock(), &linux.Sigevent{Notify: linux.SIGEV_NONE})
		if err != nil {
			b.Fatal(err)
		}
		arm := linux.Itimerspec{Value: linux.Timespec{Sec: 1}}
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for j := 0; j < 1024; j++ {
				if _, err := t.IntervalTimerSettime(id, arm, false); err != nil {
					b.Fatal(err)
				}
				if _, err := t.IntervalTimerSettime(id, linux.Itimerspec{}, false); err != nil {
					b.Fatal(err)
				}
			}
		}
		b.StopTimer()
		if err := t.IntervalTimerDelete(id); err != nil {
			b.Fatal(err)
		}
	})
	// A filter that returns EPERM for kill(pid, SIGUSR1): its result for
	// kill depends on an argument, so kill runs the BPF program, and the
	// result for every other syscall comes from the cache.
	prog, err := bpf.Compile([]bpf.Instruction{
		bpf.Stmt(bpf.Ld|bpf.Abs|bpf.W, 0),
		bpf.Jump(bpf.Jmp|bpf.Jeq|bpf.K, 62, 0, 3),
		bpf.Stmt(bpf.Ld|bpf.Abs|bpf.W, 24),
		bpf.Jump(bpf.Jmp|bpf.Jeq|bpf.K, uint32(linux.SIGUSR1), 0, 1),
		bpf.Stmt(bpf.Ret|bpf.K, uint32(linux.SECCOMP_RET_ERRNO)|1),
		bpf.Stmt(bpf.Ret|bpf.K, uint32(linux.SECCOMP_RET_ALLOW)),
	}, false)
	if err != nil {
		b.Fatal(err)
	}
	if err := t.AppendSyscallFilter(kernel.NewSyscallFilter(prog), false); err != nil {
		b.Fatal(err)
	}
	args := arch.SyscallArguments{{Value: 1}, {Value: uintptr(linux.SIGUSR1)}}
	b.Run("SeccompEvaluate", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for j := 0; j < 1024; j++ {
				if kernelBenchEvaluateSyscallFilters(t, 62, args, 0x400000) != uint32(linux.SECCOMP_RET_ERRNO)|1 {
					b.Fatal("bad verdict")
				}
			}
		}
	})
	b.Run("SeccompCached", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for j := 0; j < 1024; j++ {
				if kernelBenchEvaluateSyscallFilters(t, 39, args, 0x400000) != uint32(linux.SECCOMP_RET_ALLOW) {
					b.Fatal("bad verdict")
				}
			}
		}
	})
	b.Run("TaskWithID", func(b *testing.B) {
		root := k.RootPIDNamespace()
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for j := 0; j < 1024; j++ {
				if root.TaskWithID(kernel.ThreadID(1+j&1)) == nil && j&1 == 0 {
					b.Fatal("no task")
				}
			}
		}
	})
}
