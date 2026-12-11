package main

// Go side of the kernfs comparison. The C# twins live in
// bench/Gvx.Benchmarks/KernfsBench.cs under the same names. Both sides drive
// ktfs (golden_kernfs.go) through the scripts' state.

import (
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func kernfsBenchState(b *testing.B) *ktState {
	kt := &ktState{}
	for _, cmd := range []string{"newkt", "mkdir /k 0755", "mount kt0 /k type=ktfs data=cache=16", "stat /k/static/sub/deep", "open d /k rdonly|directory 0"} {
		if r := kt.run(cmd); !strings.HasPrefix(r, "ok") {
			b.Fatal(cmd, r)
		}
	}
	return kt
}

func BenchmarkKernfs(b *testing.B) {
	b.Run("Lookup", func(b *testing.B) {
		st := kernfsBenchState(b).vt
		root := st.roots[0]
		pop := &vfs.PathOperation{Root: root, Start: root, FollowFinalSymlink: true}
		b.ReportAllocs()
		for b.Loop() {
			pop.Path = fspath.Parse("/k/static/sub/deep")
			vd, err := st.vfs.GetDentryAt(st.ctx, st.creds, pop, &vfs.GetDentryOptions{})
			if err != nil {
				b.Fatal(err)
			}
			vd.DecRef(st.ctx)
		}
	})
	b.Run("Readdir", func(b *testing.B) {
		st := kernfsBenchState(b).vt
		fd := st.fds["d"]
		n := 0
		cb := vfs.IterDirentsCallbackFunc(func(vfs.Dirent) error {
			n++
			return nil
		})
		b.ReportAllocs()
		for b.Loop() {
			if _, err := fd.Seek(st.ctx, 0, linux.SEEK_SET); err != nil {
				b.Fatal(err)
			}
			if err := fd.IterDirents(st.ctx, cb); err != nil {
				b.Fatal(err)
			}
		}
		if n%12 != 0 {
			b.Fatal(n)
		}
	})
}
