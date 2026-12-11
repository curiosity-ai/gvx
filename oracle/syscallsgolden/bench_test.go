package syscallsgolden

import (
	"encoding/binary"
	"io"
	"os"
	"runtime"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroup2fs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/pipefs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/loader"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	sclinux "z.gfire.dev/gvx/pkg/sentry/syscalls/linux"
	sentrytime "z.gfire.dev/gvx/pkg/sentry/time"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// syscallsBenchSetup returns the created (not started) init task of a
// kernel with a tmpfs root, as kernelBenchSetup does in the oracle package,
// plus: scratch memory at scratchAddr, fd 3 open read-write on a 4 KiB
// tmpfs file /bench, and pipes at fds 4 (read) and 5 (write) and 6 and 7. The
// benchmarks call syscall handlers directly on the task.
func syscallsBenchSetup(b *testing.B) *kernel.Task {
	oldTarget := log.Log().Emitter
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	b.Cleanup(func() { log.SetTarget(oldTarget) })
	cpuid.Initialize()
	fd, err := memutil.CreateMemFD("syscalls-bench", 0)
	if err != nil {
		b.Fatal(err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "syscalls-bench"), pgalloc.MemoryFileOpts{Accounting: usage.NewMemoryLocked()})
	if err != nil {
		b.Fatal(err)
	}
	k := &kernel.Kernel{Platform: &sysPlatform{contexts: make(map[*kernel.Task]*sysCtx)}}
	k.SetMemoryFile(mf)
	vdso, err := loader.PrepareVDSO(mf)
	if err != nil {
		b.Fatal(err)
	}
	tk := kernel.NewTimekeeper()
	fr, err := mf.Allocate(uint64(hostarch.PageSize), pgalloc.AllocOpts{Kind: usage.System})
	if err != nil {
		b.Fatal(err)
	}
	params := kernel.NewVDSOParamPage(mf, fr)
	tk.SetClocks(sentrytime.NewCalibratedClocks(false), params)
	userNS := auth.NewRootUserNamespace()
	creds := auth.NewRootCredentials(userNS)
	if err := k.Init(kernel.InitKernelArgs{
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
		RootNetworkNamespace: sysRootNetworkNamespace(userNS),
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
	if _, err := initFD.Write(sctx, usermem.BytesIOSequence(sysELF()), vfs.WriteOptions{}); err != nil {
		b.Fatal(err)
	}
	initFD.DecRef(sctx)
	root.DecRef(sctx)
	fdTable := k.NewFDTable()
	tg, _, err := k.CreateProcess(kernel.CreateProcessArgs{
		Filename:             "/init",
		Argv:                 []string{"/init"},
		WorkingDirectory:     "/",
		Credentials:          creds,
		FDTable:              fdTable,
		MountNamespace:       mntns,
		Limits:               limits.NewLimitSet(),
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
	t := tg.Leader()
	if _, err := t.MemoryManager().MMap(t, memmap.MMapOpts{
		Length:   uint64(scratchPages * hostarch.PageSize),
		Addr:     scratchAddr,
		Fixed:    true,
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	}); err != nil {
		b.Fatal(err)
	}
	// Fault the scratch pages in.
	if _, err := t.MemoryManager().ZeroOut(t, scratchAddr, int64(scratchPages*hostarch.PageSize), usermem.IOOpts{}); err != nil {
		b.Fatal(err)
	}
	if _, err := t.MemoryManager().CopyOut(t, scratchAddr, []byte("/bench\x00"), usermem.IOOpts{}); err != nil {
		b.Fatal(err)
	}
	nfds := t.FDTable()
	root = t.FSContext().RootDirectory()
	pop = &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/")}
	dir, err := vfsObj.OpenAt(t, creds, pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		b.Fatal(err)
	}
	if _, err := nfds.NewFDs(t, 0, []*vfs.FileDescription{dir, dir, dir}, kernel.FDFlags{}); err != nil {
		b.Fatal(err)
	}
	dir.DecRef(t)
	pop = &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/bench")}
	file, err := vfsObj.OpenAt(t, creds, pop, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_RDWR, Mode: 0o644})
	if err != nil {
		b.Fatal(err)
	}
	root.DecRef(t)
	if _, err := file.Write(t, usermem.BytesIOSequence(make([]byte, 4096)), vfs.WriteOptions{}); err != nil {
		b.Fatal(err)
	}
	r, w, err := pipefs.NewConnectedPipeFDs(t, k.PipeMount(), 0)
	if err != nil {
		b.Fatal(err)
	}
	if _, err := nfds.NewFDs(t, 3, []*vfs.FileDescription{file, r, w}, kernel.FDFlags{}); err != nil {
		b.Fatal(err)
	}
	file.DecRef(t)
	r.DecRef(t)
	w.DecRef(t)
	// A second pipe at fds 6 (read) and 7 (write).
	r, w, err = pipefs.NewConnectedPipeFDs(t, k.PipeMount(), 0)
	if err != nil {
		b.Fatal(err)
	}
	if _, err := nfds.NewFDs(t, 6, []*vfs.FileDescription{r, w}, kernel.FDFlags{}); err != nil {
		b.Fatal(err)
	}
	r.DecRef(t)
	w.DecRef(t)
	return t
}

func sysArgs(vals ...uintptr) arch.SyscallArguments {
	var a arch.SyscallArguments
	for i, v := range vals {
		a[i].Value = v
	}
	return a
}

func BenchmarkSyscalls(b *testing.B) {
	t := syscallsBenchSetup(b)
	buf := uintptr(scratchAddr + 4*hostarch.PageSize)
	lseek := sysArgs(3, 0, linux.SEEK_SET)
	b.Run("Getpid", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for j := 0; j < 1024; j++ {
				sclinux.Getpid(t, 39, arch.SyscallArguments{})
			}
		}
	})
	b.Run("ReadTmpfs4K", func(b *testing.B) {
		args := sysArgs(3, buf, 4096)
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for j := 0; j < 1024; j++ {
				sclinux.Lseek(t, 8, lseek)
				if n, _, err := sclinux.Read(t, 0, args); n != 4096 || err != nil {
					b.Fatalf("read: %d %v", n, err)
				}
			}
		}
	})
	b.Run("WriteTmpfs4K", func(b *testing.B) {
		args := sysArgs(3, buf, 4096)
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for j := 0; j < 1024; j++ {
				sclinux.Lseek(t, 8, lseek)
				if n, _, err := sclinux.Write(t, 1, args); n != 4096 || err != nil {
					b.Fatalf("write: %d %v", n, err)
				}
			}
		}
	})
	b.Run("Pipe4K", func(b *testing.B) {
		wargs := sysArgs(5, buf, 4096)
		rargs := sysArgs(4, buf, 4096)
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for j := 0; j < 1024; j++ {
				if n, _, err := sclinux.Write(t, 1, wargs); n != 4096 || err != nil {
					b.Fatalf("write: %d %v", n, err)
				}
				if n, _, err := sclinux.Read(t, 0, rargs); n != 4096 || err != nil {
					b.Fatalf("read: %d %v", n, err)
				}
			}
		}
	})
	b.Run("OpenatClose", func(b *testing.B) {
		open := sysArgs(uintptr(linux.AT_FDCWD&0xffffffff), scratchAddr, linux.O_RDONLY, 0)
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for j := 0; j < 1024; j++ {
				fd, _, err := sclinux.Openat(t, 257, open)
				if err != nil {
					b.Fatalf("openat: %v", err)
				}
				if _, _, err := sclinux.Close(t, 3, sysArgs(fd)); err != nil {
					b.Fatalf("close: %v", err)
				}
			}
		}
	})
	// FutexWakeWait runs the non-blocking futex paths on one task: a
	// FUTEX_WAKE_PRIVATE with no waiters, then a FUTEX_WAIT_PRIVATE whose
	// value differs (EAGAIN). The created task cannot block.
	b.Run("FutexWakeWait", func(b *testing.B) {
		futexWord := uintptr(scratchAddr + 8*hostarch.PageSize)
		wake := sysArgs(futexWord, linux.FUTEX_WAKE|linux.FUTEX_PRIVATE_FLAG, 1)
		wait := sysArgs(futexWord, linux.FUTEX_WAIT|linux.FUTEX_PRIVATE_FLAG, 1)
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for j := 0; j < 1024; j++ {
				if n, _, err := sclinux.Futex(t, 202, wake); n != 0 || err != nil {
					b.Fatalf("wake: %d %v", n, err)
				}
				if _, _, err := sclinux.Futex(t, 202, wait); err != linuxerr.EAGAIN {
					b.Fatalf("wait: %v", err)
				}
			}
		}
	})
	// SplicePipe4K moves 4 KiB from the pipe at 4 and 5 to the pipe at 6
	// and 7 and back with two splices.
	b.Run("SplicePipe4K", func(b *testing.B) {
		if n, _, err := sclinux.Write(t, 1, sysArgs(5, buf, 4096)); n != 4096 || err != nil {
			b.Fatalf("write: %d %v", n, err)
		}
		there := sysArgs(4, 0, 7, 0, 4096, 0)
		back := sysArgs(6, 0, 5, 0, 4096, 0)
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for j := 0; j < 1024; j++ {
				if n, _, err := sclinux.Splice(t, 275, there); n != 4096 || err != nil {
					b.Fatalf("splice: %d %v", n, err)
				}
				if n, _, err := sclinux.Splice(t, 275, back); n != 4096 || err != nil {
					b.Fatalf("splice: %d %v", n, err)
				}
			}
		}
		b.StopTimer()
		if n, _, err := sclinux.Read(t, 0, sysArgs(4, buf, 4096)); n != 4096 || err != nil {
			b.Fatalf("read: %d %v", n, err)
		}
	})
	// SendfileTmpfsToPipe4K sends 4 KiB of /bench into the pipe at 6 and 7,
	// then reads it back out of the pipe.
	b.Run("SendfileTmpfsToPipe4K", func(b *testing.B) {
		send := sysArgs(7, 3, 0, 4096)
		read := sysArgs(6, buf, 4096)
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for j := 0; j < 1024; j++ {
				sclinux.Lseek(t, 8, lseek)
				if n, _, err := sclinux.Sendfile(t, 40, send); n != 4096 || err != nil {
					b.Fatalf("sendfile: %d %v", n, err)
				}
				if n, _, err := sclinux.Read(t, 0, read); n != 4096 || err != nil {
					b.Fatalf("read: %d %v", n, err)
				}
			}
		}
	})
	// AioPread4K submits an IOCB_CMD_PREAD of 4 KiB of /bench with
	// io_submit and polls io_getevents (min_nr 0), yielding the processor,
	// until it completes. The created task cannot block.
	b.Run("AioPread4K", func(b *testing.B) {
		mm := t.MemoryManager()
		ctxAddr := hostarch.Addr(scratchAddr + 12*hostarch.PageSize)
		iocb := ctxAddr + 64
		iocbp := ctxAddr + 128
		events := ctxAddr + 256
		le := binary.LittleEndian
		mm.CopyOut(t, ctxAddr, make([]byte, 8), usermem.IOOpts{})
		if _, _, err := sclinux.IoSetup(t, 206, sysArgs(128, uintptr(ctxAddr))); err != nil {
			b.Fatalf("io_setup: %v", err)
		}
		idb := make([]byte, 8)
		mm.CopyIn(t, ctxAddr, idb, usermem.IOOpts{})
		id := uintptr(le.Uint64(idb))
		var cb []byte
		for _, v := range []uint64{1, 0, linux.IOCB_CMD_PREAD | 3<<32, uint64(buf), 4096, 0, 0, 0} {
			cb = le.AppendUint64(cb, v)
		}
		mm.CopyOut(t, iocb, cb, usermem.IOOpts{})
		mm.CopyOut(t, iocbp, le.AppendUint64(nil, uint64(iocb)), usermem.IOOpts{})
		submit := sysArgs(id, 1, uintptr(iocbp))
		get := sysArgs(id, 0, 1, uintptr(events), 0)
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for j := 0; j < 1024; j++ {
				if n, _, err := sclinux.IoSubmit(t, 209, submit); n != 1 || err != nil {
					b.Fatalf("io_submit: %d %v", n, err)
				}
				for {
					n, _, err := sclinux.IoGetevents(t, 208, get)
					if err != nil {
						b.Fatalf("io_getevents: %v", err)
					}
					if n == 1 {
						break
					}
					runtime.Gosched()
				}
			}
		}
		b.StopTimer()
		sclinux.IoDestroy(t, 207, sysArgs(id))
	})
	// IOUringReadv4K submits an IORING_OP_READV of 4 KiB of /bench through
	// io_uring_enter, advancing the SQ tail and the CQ head through the
	// task's mappings of the rings.
	b.Run("IOUringReadv4K", func(b *testing.B) {
		mm := t.MemoryManager()
		t.Kernel().IOUringEnabled = true
		le := binary.LittleEndian
		params := hostarch.Addr(scratchAddr + 16*hostarch.PageSize)
		iov := params + 256
		mm.CopyOut(t, params, make([]byte, 120), usermem.IOOpts{})
		fd, _, err := sclinux.IOUringSetup(t, 425, sysArgs(4, uintptr(params)))
		if err != nil {
			b.Fatalf("io_uring_setup: %v", err)
		}
		const rings, sqes = 0x30000000, 0x30100000
		if _, _, err := sclinux.Mmap(t, 9, sysArgs(rings, 0x1000, linux.PROT_READ|linux.PROT_WRITE, linux.MAP_SHARED|linux.MAP_FIXED, fd, 0)); err != nil {
			b.Fatalf("mmap: %v", err)
		}
		if _, _, err := sclinux.Mmap(t, 9, sysArgs(sqes, 0x1000, linux.PROT_READ|linux.PROT_WRITE, linux.MAP_SHARED|linux.MAP_FIXED, fd, linux.IORING_OFF_SQES)); err != nil {
			b.Fatalf("mmap: %v", err)
		}
		mm.CopyOut(t, iov, append(le.AppendUint64(nil, uint64(buf)), le.AppendUint64(nil, 4096)...), usermem.IOOpts{})
		var sqe []byte
		for _, v := range []uint64{linux.IORING_OP_READV | 3<<32, 0, uint64(iov), 1, 7, 0, 0, 0} {
			sqe = le.AppendUint64(sqe, v)
		}
		for k := 0; k < 4; k++ {
			mm.CopyOut(t, hostarch.Addr(sqes+64*k), sqe, usermem.IOOpts{})
		}
		enter := sysArgs(fd, 1, 0, 0, 0)
		var tail uint32
		word := make([]byte, 4)
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for j := 0; j < 1024; j++ {
				le.PutUint32(word, tail)
				mm.CopyOut(t, rings+0x80, word, usermem.IOOpts{})
				tail++
				le.PutUint32(word, tail)
				mm.CopyOut(t, rings+0x40, word, usermem.IOOpts{})
				if n, _, err := sclinux.IOUringEnter(t, 426, enter); n != 1 || err != nil {
					b.Fatalf("io_uring_enter: %d %v", n, err)
				}
			}
		}
		b.StopTimer()
		sclinux.Munmap(t, 11, sysArgs(rings, 0x1000))
		sclinux.Munmap(t, 11, sysArgs(sqes, 0x1000))
		sclinux.Close(t, 3, sysArgs(fd))
	})
}
