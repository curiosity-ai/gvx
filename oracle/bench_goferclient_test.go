package main

// Go side of the gofer client comparison. The C# twins live in
// bench/Gvx.Benchmarks/GoferClientBench.cs under the same names. Both sides
// mount the gofer client over a lisafs connection to the memfs fixture
// through the golden interpreter's state, write an 8 KiB file, and read it
// once so that its pages are in the client's page cache. 4 KiB buffers come
// from make, which Go's allocator page-aligns; the C# twins page-align theirs.

import (
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func goferClientBenchState(b *testing.B) (*gcState, *vfs.FileDescription) {
	gc := &gcState{tf: &tmpfsState{}}
	for _, cmd := range []string{
		"newgc 8589934592", "mkdir /m 0755", "gmount /m a -",
		"open w /m/dir/bench creat|rdwr 0644", "pwbytes w 0 8192 a", "close w",
		"open f /m/dir/bench rdwr 0", "rsum f 0 8192",
	} {
		if r := gc.run(cmd); !strings.HasPrefix(r, "ok") {
			b.Fatal(cmd, r)
		}
	}
	b.Cleanup(func() {
		gc.run("close f")
		gc.run("umount /m")
		gc.tf.mf.Destroy()
	})
	return gc, gc.tf.vt.fds["f"]
}

func BenchmarkGoferClient(b *testing.B) {
	b.Run("ReadCached4K", func(b *testing.B) {
		gc, fd := goferClientBenchState(b)
		buf := usermem.BytesIOSequence(make([]byte, 4096))
		b.ReportAllocs()
		for b.Loop() {
			if n, err := fd.PRead(gc.tf.vt.ctx, buf, 0, vfs.ReadOptions{}); err != nil || n != 4096 {
				b.Fatal(n, err)
			}
		}
	})
	b.Run("WriteCached4K", func(b *testing.B) {
		gc, fd := goferClientBenchState(b)
		buf := usermem.BytesIOSequence(make([]byte, 4096))
		b.ReportAllocs()
		for b.Loop() {
			if n, err := fd.PWrite(gc.tf.vt.ctx, buf, 0, vfs.WriteOptions{}); err != nil || n != 4096 {
				b.Fatal(n, err)
			}
		}
	})
	b.Run("StatCached", func(b *testing.B) {
		gc, _ := goferClientBenchState(b)
		st := gc.tf.vt
		root := st.roots[0]
		pop := &vfs.PathOperation{Root: root, Start: root, FollowFinalSymlink: true}
		b.ReportAllocs()
		for b.Loop() {
			pop.Path = fspath.Parse("/m/dir/bench")
			if _, err := st.vfs.StatAt(st.ctx, st.creds, pop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS}); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("OpenClose", func(b *testing.B) {
		gc, _ := goferClientBenchState(b)
		st := gc.tf.vt
		root := st.roots[0]
		pop := &vfs.PathOperation{Root: root, Start: root, FollowFinalSymlink: true}
		b.ReportAllocs()
		for b.Loop() {
			pop.Path = fspath.Parse("/m/dir/bench")
			fd, err := st.vfs.OpenAt(st.ctx, st.creds, pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
			if err != nil {
				b.Fatal(err)
			}
			fd.DecRef(st.ctx)
		}
	})
}
