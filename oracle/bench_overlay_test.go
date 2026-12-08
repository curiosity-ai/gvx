package main

// Go side of the overlay comparison. The C# twins live in
// bench/Gvx.Benchmarks/OverlayBench.cs under the same names. Both sides
// drive an overlay of two tmpfs layers through the golden interpreter's
// state: a lower file under directories merged from both layers.

import (
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func overlayBenchState(b *testing.B) (*overlayState, *vfs.FileDescription) {
	ov := &overlayState{tf: &tmpfsState{}}
	for _, cmd := range []string{
		"newov 8589934592", "mkdir /lower 0755", "mkdir /upper 0755", "mkdir /m 0755", "tmount /lower ''", "tmount /upper ''",
		"mkdir /lower/d 0755", "mkdir /lower/d/sub 0755", "open w /lower/d/sub/file creat|rdwr 0644", "wbytes w 4096 a", "close w",
		"mkdir /upper/d 0755", "mkdir /upper/d/sub 0755", "omount /m lowerdir=/lower,upperdir=/upper", "open f /m/d/sub/file rdonly 0",
	} {
		if r := ov.run(cmd); !strings.HasPrefix(r, "ok") {
			b.Fatal(cmd, r)
		}
	}
	b.Cleanup(func() { ov.tf.mf.Destroy() })
	return ov, ov.tf.vt.fds["f"]
}

func BenchmarkOverlay(b *testing.B) {
	b.Run("Lookup2Layers", func(b *testing.B) {
		ov, _ := overlayBenchState(b)
		st := ov.tf.vt
		root := st.roots[0]
		pop := &vfs.PathOperation{Root: root, Start: root, FollowFinalSymlink: true}
		b.ReportAllocs()
		for b.Loop() {
			pop.Path = fspath.Parse("/m/d/sub/file")
			vd, err := st.vfs.GetDentryAt(st.ctx, st.creds, pop, &vfs.GetDentryOptions{})
			if err != nil {
				b.Fatal(err)
			}
			vd.DecRef(st.ctx)
		}
	})
	b.Run("ReadLower4K", func(b *testing.B) {
		ov, fd := overlayBenchState(b)
		buf := usermem.BytesIOSequence(make([]byte, 4096))
		b.ReportAllocs()
		for b.Loop() {
			if n, err := fd.PRead(ov.tf.vt.ctx, buf, 0, vfs.ReadOptions{}); err != nil || n != 4096 {
				b.Fatal(n, err)
			}
		}
	})
}
