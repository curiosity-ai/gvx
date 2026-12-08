package main

// Go side of the procfs comparison. The C# twin lives in
// bench/Gvx.Benchmarks/ProcfsBench.cs under the same names. The fixture is
// the kernel of kernelBenchSetup with proc mounted at /proc. Each iteration
// reads a whole file with pread at offset 0, which generates its contents
// again, as a guest rereading the file does.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/proc"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// procfsBenchOpen mounts proc and opens the files the benchmarks read.
func procfsBenchOpen(b *testing.B, paths ...string) (context.Context, []*vfs.FileDescription) {
	k, t := kernelBenchSetup(b)
	sctx := k.SupervisorContext()
	creds := auth.CredentialsFromContext(sctx)
	vfsObj := k.VFS()
	vfsObj.MustRegisterFilesystemType(proc.Name, &proc.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	root := t.MountNamespace().Root(sctx)
	defer root.DecRef(sctx)
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/proc")}
	if err := vfsObj.MkdirAt(sctx, creds, pop, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
		b.Fatal(err)
	}
	if _, err := vfsObj.MountAt(sctx, creds, "none", pop, proc.Name, &vfs.MountOptions{}); err != nil {
		b.Fatal(err)
	}
	var fds []*vfs.FileDescription
	for _, p := range paths {
		pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(p), FollowFinalSymlink: true}
		fd, err := vfsObj.OpenAt(sctx, creds, pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			b.Fatal(err)
		}
		fds = append(fds, fd)
	}
	return sctx, fds
}

func BenchmarkProcfs(b *testing.B) {
	names := []string{"TaskStat", "TaskMaps", "Meminfo"}
	ctx, fds := procfsBenchOpen(b, "/proc/1/stat", "/proc/1/maps", "/proc/meminfo")
	buf := make([]byte, 4096)
	for i, fd := range fds {
		b.Run(names[i], func(b *testing.B) {
			b.ReportAllocs()
			for j := 0; j < b.N; j++ {
				n, err := fd.PRead(ctx, usermem.BytesIOSequence(buf), 0, vfs.ReadOptions{})
				if err != nil || n == 0 {
					b.Fatalf("PRead: %d, %v", n, err)
				}
			}
		})
	}
}
