package main

// Go side of the tmpfs comparison. The C# twins live in
// bench/Gvx.Benchmarks/TmpfsBench.cs under the same names. Both sides drive
// tmpfs through the golden interpreter's state over a memfd-backed
// MemoryFile.

import (
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func tmpfsBenchState(b *testing.B) (*tmpfsState, *vfs.FileDescription) {
	tf := &tmpfsState{}
	for _, cmd := range []string{"newtf 8589934592", "mkdir /t 0755", "tmount /t ''", "mkdir /t/d 0755", "mkdir /t/d/sub 0755", "open f /t/d/sub/file creat|rdwr 0644"} {
		if r := tf.run(cmd); !strings.HasPrefix(r, "ok") {
			b.Fatal(cmd, r)
		}
	}
	b.Cleanup(func() { tf.mf.Destroy() })
	return tf, tf.vt.fds["f"]
}

func BenchmarkTmpfs(b *testing.B) {
	b.Run("Write4K", func(b *testing.B) {
		tf, fd := tmpfsBenchState(b)
		src := usermem.BytesIOSequence(make([]byte, 4096))
		b.ReportAllocs()
		for b.Loop() {
			if n, err := fd.PWrite(tf.vt.ctx, src, 0, vfs.WriteOptions{}); err != nil || n != 4096 {
				b.Fatal(n, err)
			}
		}
	})
	b.Run("Read4K", func(b *testing.B) {
		tf, fd := tmpfsBenchState(b)
		buf := usermem.BytesIOSequence(make([]byte, 4096))
		if _, err := fd.PWrite(tf.vt.ctx, buf, 0, vfs.WriteOptions{}); err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		for b.Loop() {
			if n, err := fd.PRead(tf.vt.ctx, buf, 0, vfs.ReadOptions{}); err != nil || n != 4096 {
				b.Fatal(n, err)
			}
		}
	})
	b.Run("Lookup", func(b *testing.B) {
		tf, _ := tmpfsBenchState(b)
		st := tf.vt
		root := st.roots[0]
		pop := &vfs.PathOperation{Root: root, Start: root, FollowFinalSymlink: true}
		b.ReportAllocs()
		for b.Loop() {
			pop.Path = fspath.Parse("/t/d/sub/file")
			vd, err := st.vfs.GetDentryAt(st.ctx, st.creds, pop, &vfs.GetDentryOptions{})
			if err != nil {
				b.Fatal(err)
			}
			vd.DecRef(st.ctx)
		}
	})
}
