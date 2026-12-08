package main

// Go side of the devpts, memdev, and host fd comparison. The C# twin lives
// in bench/Gvx.Benchmarks/DevptsBench.cs under the same names. The fixture
// is the kernel of bench_kernel_test.go with devpts mounted, /dev/zero, and
// an imported host pipe. Each iteration moves 4 KiB.

import (
	"testing"

	"golang.org/x/sys/unix"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/devices/memdev"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/devpts"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/host"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func BenchmarkDevpts(b *testing.B) {
	k, t := kernelBenchSetup(b)
	sctx := k.SupervisorContext()
	creds := t.Credentials()
	vfsObj := k.VFS()
	vfsObj.MustRegisterFilesystemType(devpts.Name, &devpts.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	if err := memdev.Register(vfsObj); err != nil {
		b.Fatal(err)
	}
	mnt, err := vfsObj.MountDisconnected(sctx, creds, "", devpts.Name, &vfs.MountOptions{})
	if err != nil {
		b.Fatal(err)
	}
	pts := vfs.MakeVirtualDentry(mnt, mnt.Root())
	master, err := vfsObj.OpenAt(sctx, creds, &vfs.PathOperation{Root: pts, Start: pts, Path: fspath.Parse("ptmx")}, &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_NONBLOCK})
	if err != nil {
		b.Fatal(err)
	}
	// Opening the replica needs a task.
	replica, err := vfsObj.OpenAt(t, creds, &vfs.PathOperation{Root: pts, Start: pts, Path: fspath.Parse("0")}, &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_NONBLOCK | linux.O_NOCTTY})
	if err != nil {
		b.Fatal(err)
	}
	// Raw mode: TCSETS reads the termios from task memory.
	mm := t.MemoryManager()
	addr, err := mm.MMap(t, memmap.MMapOpts{Length: hostarch.PageSize, Private: true, Perms: hostarch.ReadWrite, MaxPerms: hostarch.AnyAccess})
	if err != nil {
		b.Fatal(err)
	}
	term := linux.DefaultReplicaTermios.ToTermios()
	term.InputFlags, term.OutputFlags, term.LocalFlags = 0, 0, 0
	tb := make([]byte, term.SizeBytes())
	term.MarshalBytes(tb)
	if _, err := t.CopyOutBytes(addr, tb); err != nil {
		b.Fatal(err)
	}
	if _, err := replica.Ioctl(t, mm, 16, arch.SyscallArguments{{}, {Value: linux.TCSETS}, {Value: uintptr(addr)}}); err != nil {
		b.Fatal(err)
	}

	root := t.FSContext().RootDirectory()
	if err := vfsObj.MknodAt(sctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/zero")},
		&vfs.MknodOptions{Mode: linux.ModeCharacterDevice | 0o666, DevMajor: linux.MEM_MAJOR, DevMinor: 5}); err != nil {
		b.Fatal(err)
	}
	zero, err := vfsObj.OpenAt(sctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/zero")}, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		b.Fatal(err)
	}
	root.DecRef(sctx)

	hostFS, err := host.NewFilesystem(vfsObj)
	if err != nil {
		b.Fatal(err)
	}
	k.SetHostMount(vfsObj.NewDisconnectedMount(hostFS, nil, &vfs.MountOptions{}))
	hostFS.DecRef(sctx)
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
		b.Fatal(err)
	}
	hr, err := host.NewFD(sctx, k.HostMount(), p[0], &host.NewFDOptions{})
	if err != nil {
		b.Fatal(err)
	}
	hw, err := host.NewFD(sctx, k.HostMount(), p[1], &host.NewFDOptions{})
	if err != nil {
		b.Fatal(err)
	}

	src := make([]byte, 4096)
	dst := make([]byte, 4096)
	srcSeq := usermem.BytesIOSequence(src)
	dstSeq := usermem.BytesIOSequence(dst)
	b.Run("PtyWriteRead4K", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if n, err := master.Write(sctx, srcSeq, vfs.WriteOptions{}); err != nil || n != 4096 {
				b.Fatalf("Write: %d, %v", n, err)
			}
			for got := int64(0); got < 4096; {
				n, err := replica.Read(sctx, dstSeq.DropFirst64(got), vfs.ReadOptions{})
				if err != nil {
					b.Fatalf("Read: %v", err)
				}
				got += n
			}
		}
	})
	b.Run("ZeroRead4K", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if n, err := zero.Read(sctx, dstSeq, vfs.ReadOptions{}); err != nil || n != 4096 {
				b.Fatalf("Read: %d, %v", n, err)
			}
		}
	})
	b.Run("HostPipeWriteRead4K", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if n, err := hw.Write(sctx, srcSeq, vfs.WriteOptions{}); err != nil || n != 4096 {
				b.Fatalf("Write: %d, %v", n, err)
			}
			if n, err := hr.Read(sctx, dstSeq, vfs.ReadOptions{}); err != nil || n != 4096 {
				b.Fatalf("Read: %d, %v", n, err)
			}
		}
	})
	hr.DecRef(sctx)
	hw.DecRef(sctx)
	zero.DecRef(sctx)
	replica.DecRef(t)
	master.DecRef(sctx)
}
