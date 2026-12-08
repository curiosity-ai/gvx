package main

// Go side of the EROFS filesystem comparison. The C# twins live in
// bench/Gvx.Benchmarks/ErofsfsBench.cs under the same names. Both sides
// mount the "main" golden image through the interpreter's state.

import (
	"io"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func erofsfsBenchState(b *testing.B) *erofsfsState {
	oldTarget := log.Log().Emitter
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	b.Cleanup(func() { log.SetTarget(oldTarget) })
	es := &erofsfsState{ov: &overlayState{tf: &tmpfsState{}}, dir: b.TempDir(), images: map[string][]byte{}}
	for _, cmd := range []string{
		"newefs 8589934592", "eimg main", "mkdir /e 0755", "emount /e main",
		"open f /e/etc/big rdonly 0", "open d /e/etc rdonly|directory 0",
	} {
		if r := es.run(cmd); !strings.HasPrefix(r, "ok") {
			b.Fatal(cmd, r)
		}
	}
	b.Cleanup(func() {
		for _, fd := range es.ov.tf.vt.fds {
			fd.DecRef(es.ov.tf.vt.ctx)
		}
		es.ov.tf.mf.Destroy()
	})
	return es
}

type erofsfsCount struct{ n int }

func (c *erofsfsCount) Handle(vfs.Dirent) error {
	c.n++
	return nil
}

func BenchmarkErofsfs(b *testing.B) {
	b.Run("Lookup", func(b *testing.B) {
		es := erofsfsBenchState(b)
		st := es.ov.tf.vt
		root := st.roots[0]
		pop := &vfs.PathOperation{Root: root, Start: root, FollowFinalSymlink: true}
		b.ReportAllocs()
		for b.Loop() {
			pop.Path = fspath.Parse("/e/usr/include/linux/netfilter/xt_connmark.h")
			vd, err := st.vfs.GetDentryAt(st.ctx, st.creds, pop, &vfs.GetDentryOptions{})
			if err != nil {
				b.Fatal(err)
			}
			vd.DecRef(st.ctx)
		}
	})
	b.Run("Read4K", func(b *testing.B) {
		es := erofsfsBenchState(b)
		fd := es.ov.tf.vt.fds["f"]
		buf := usermem.BytesIOSequence(make([]byte, 4096))
		b.ReportAllocs()
		for b.Loop() {
			if n, err := fd.PRead(es.ov.tf.vt.ctx, buf, 0, vfs.ReadOptions{}); err != nil || n != 4096 {
				b.Fatal(n, err)
			}
		}
	})
	b.Run("Readdir", func(b *testing.B) {
		es := erofsfsBenchState(b)
		fd := es.ov.tf.vt.fds["d"]
		ctx := es.ov.tf.vt.ctx
		var cb erofsfsCount
		b.ReportAllocs()
		for b.Loop() {
			if _, err := fd.Seek(ctx, 0, linux.SEEK_SET); err != nil {
				b.Fatal(err)
			}
			cb.n = 0
			if err := fd.IterDirents(ctx, &cb); err != nil || cb.n == 0 {
				b.Fatal(cb.n, err)
			}
		}
	})
}
