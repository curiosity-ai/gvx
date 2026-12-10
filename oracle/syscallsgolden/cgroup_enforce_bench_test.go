package syscallsgolden

import (
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/cgroup2fs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// cgBenchFile opens path in the internal cgroup2 mount of the kernel of t.
func cgBenchFile(b *testing.B, t *kernel.Task, root vfs.VirtualDentry, path string, flags uint32) *vfs.FileDescription {
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
	fd, err := t.Kernel().VFS().OpenAt(t, t.Credentials(), pop, &vfs.OpenOptions{Flags: flags})
	if err != nil {
		b.Fatalf("open %s: %v", path, err)
	}
	return fd
}

func cgBenchWrite(b *testing.B, t *kernel.Task, root vfs.VirtualDentry, path, text string) {
	fd := cgBenchFile(b, t, root, path, linux.O_WRONLY)
	defer fd.DecRef(t)
	if _, err := fd.Write(t, usermem.BytesIOSequence([]byte(text)), vfs.WriteOptions{}); err != nil {
		b.Fatalf("write %s: %v", path, err)
	}
}

// BenchmarkCgroupEnforce reads the accounting files of a cgroup with cpu.max
// and memory.max set and the init task in it: cpu.stat sums the measured CPU
// time and reads the budget, and memory.current scans the memory file for the
// committed pages of the cgroup, as each check of the memory.max enforcer
// does. The task touched 1 MiB of memory in the cgroup.
func BenchmarkCgroupEnforce(b *testing.B) {
	t := syscallsBenchSetup(b)
	k := t.Kernel()
	mnt := cgroup2fs.NewInternalMount(k)
	root := vfs.MakeVirtualDentry(mnt, mnt.Root())
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("lim")}
	cgBenchWrite(b, t, root, "cgroup.subtree_control", "+cpu +memory")
	if err := k.VFS().MkdirAt(t, t.Credentials(), pop, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
		b.Fatal(err)
	}
	cgBenchWrite(b, t, root, "lim/cpu.max", "50000 100000")
	cgBenchWrite(b, t, root, "lim/memory.max", "1073741824")
	cgBenchWrite(b, t, root, "lim/cgroup.procs", "1")
	const touchAddr = 0x20000000
	if _, err := t.MemoryManager().MMap(t, memmap.MMapOpts{
		Length:   uint64(256 * hostarch.PageSize),
		Addr:     touchAddr,
		Fixed:    true,
		Private:  true,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.AnyAccess,
	}); err != nil {
		b.Fatal(err)
	}
	if _, err := t.MemoryManager().ZeroOut(t, touchAddr, int64(256*hostarch.PageSize), usermem.IOOpts{}); err != nil {
		b.Fatal(err)
	}
	buf := make([]byte, 512)
	for _, f := range []struct{ name, path string }{
		{"CPUStatRead", "lim/cpu.stat"},
		{"MemoryCurrentRead", "lim/memory.current"},
	} {
		fd := cgBenchFile(b, t, root, f.path, linux.O_RDONLY)
		b.Run(f.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				for j := 0; j < 1024; j++ {
					if n, err := fd.PRead(t, usermem.BytesIOSequence(buf), 0, vfs.ReadOptions{}); n == 0 || err != nil {
						b.Fatalf("read: %d %v", n, err)
					}
				}
			}
		})
		fd.DecRef(t)
	}
}
