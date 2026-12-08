package main

// Go side of the hostfs comparison. The C# twins live in
// bench/Gvx.Benchmarks/HostfsBench.cs under the same names. Both sides mount
// the fixed tree of golden_hostfs.go through the script interpreter.

import (
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func hostfsBenchState(b *testing.B) *hostfsState {
	hs := &hostfsState{vt: &vtState{}}
	for _, cmd := range []string{"newvfs", "tree", "mkdir /h 755", "hostmount /h", "hstat /h/sub/b.txt", "open f /h/big.bin rdonly 0"} {
		if r := hs.run(cmd); !strings.HasPrefix(r, "ok") {
			b.Fatal(cmd, r)
		}
	}
	b.Cleanup(func() { hs.run("end") })
	return hs
}

func BenchmarkHostfs(b *testing.B) {
	b.Run("Lookup", func(b *testing.B) {
		st := hostfsBenchState(b).vt
		root := st.roots[0]
		pop := &vfs.PathOperation{Root: root, Start: root, FollowFinalSymlink: true}
		b.ReportAllocs()
		for b.Loop() {
			pop.Path = fspath.Parse("/h/sub/b.txt")
			vd, err := st.vfs.GetDentryAt(st.ctx, st.creds, pop, &vfs.GetDentryOptions{})
			if err != nil {
				b.Fatal(err)
			}
			vd.DecRef(st.ctx)
		}
	})
	// LookupMiss resolves a missing name: each lookup asks the host through
	// locateIn, the boundary of the name codec.
	b.Run("LookupMiss", func(b *testing.B) {
		st := hostfsBenchState(b).vt
		root := st.roots[0]
		pop := &vfs.PathOperation{Root: root, Start: root, FollowFinalSymlink: true}
		b.ReportAllocs()
		for b.Loop() {
			pop.Path = fspath.Parse("/h/sub/missing.txt")
			if _, err := st.vfs.GetDentryAt(st.ctx, st.creds, pop, &vfs.GetDentryOptions{}); err == nil {
				b.Fatal("found")
			}
		}
	})
	b.Run("Read4K", func(b *testing.B) {
		st := hostfsBenchState(b).vt
		fd := st.fds["f"]
		buf := make([]byte, 4096)
		b.ReportAllocs()
		for b.Loop() {
			n, err := fd.PRead(st.ctx, usermem.BytesIOSequence(buf), 4096, vfs.ReadOptions{})
			if err != nil || n != 4096 {
				b.Fatal(n, err)
			}
		}
	})
}
