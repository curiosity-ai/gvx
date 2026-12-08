package main

// BenchmarkCgroupfs measures the cgroup hot paths on the kernel of
// kernelBenchSetup: the pids charge of task creation on a v1 hierarchy, a
// cgroup.procs read on the cgroup2fs root, and /proc/[pid]/cgroup
// generation. Each iteration repeats the operation 1024 times.
// bench/Gvx.Benchmarks/CgroupfsBench.cs is the C# twin.

import (
	"bytes"
	"testing"

	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroup2fs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroupfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func BenchmarkCgroupfs(b *testing.B) {
	k, t := kernelBenchSetup(b)
	sctx := k.SupervisorContext()
	creds := t.Credentials()
	vfsObj := k.VFS()
	vfsObj.MustRegisterFilesystemType(cgroupfs.Name, &cgroupfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	// The init task joins the root of the new pids hierarchy.
	if _, err := vfsObj.MountDisconnected(sctx, creds, "", cgroupfs.Name, &vfs.MountOptions{GetFilesystemOptions: vfs.GetFilesystemOptions{Data: "pids"}}); err != nil {
		b.Fatal(err)
	}
	cg2 := cgroup2fs.NewInternalMount(k)
	root := vfs.MakeVirtualDentry(cg2, cg2.Root())
	procs, err := vfsObj.OpenAt(sctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("cgroup.procs")}, &vfs.OpenOptions{})
	if err != nil {
		b.Fatal(err)
	}
	b.Run("ChargeFor", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for j := 0; j < 1024; j++ {
				charged, cg, err := t.ChargeFor(t, kernel.CgroupControllerPIDs, kernel.CgroupResourcePID, 1)
				if err != nil || !charged {
					b.Fatal(err)
				}
				if err := cg.Charge(t, kernel.CgroupControllerPIDs, kernel.CgroupResourcePID, -1); err != nil {
					b.Fatal(err)
				}
				cg.DecRef(sctx)
			}
		}
	})
	buf := make([]byte, 64)
	dst := usermem.BytesIOSequence(buf)
	b.Run("ReadProcs", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for j := 0; j < 1024; j++ {
				if n, err := procs.PRead(sctx, dst, 0, vfs.ReadOptions{}); err != nil || n != 2 {
					b.Fatal(n, err)
				}
			}
		}
	})
	var out bytes.Buffer
	b.Run("ProcCgroup", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for j := 0; j < 1024; j++ {
				out.Reset()
				t.GenerateProcTaskCgroup(&out)
			}
		}
	})
}
