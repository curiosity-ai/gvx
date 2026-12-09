package main

// Go side of the ext4lite filesystem comparison. The C# twins live in
// bench/Gvx.Benchmarks/Ext4liteBench.cs under the same names. Both sides
// mount a fresh volume in a host file through the script interpreter's
// state: Read4K reads a block of a 1 MiB file (an extent lookup and a host
// read), Write4K overwrites a mapped block in place (the write path without
// allocation), and Lookup resolves a path four directories deep.

import (
	"io"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

var ext4liteBenchSetup = []string{
	"newtf 8589934592", "mkdir /m 0755", "e4mount /m bench.img",
	"mkdir /m/a 0755", "mkdir /m/a/b 0755", "mkdir /m/a/b/c 0755",
	"open f /m/a/b/c/data creat|rdwr 0644", "wbytes f 1048576 x", "e4fsync f",
}

func ext4liteBenchState(b *testing.B) *e4vState {
	oldTarget := log.Log().Emitter
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	b.Cleanup(func() { log.SetTarget(oldTarget) })
	s := &e4vState{tf: &tmpfsState{}, dir: b.TempDir()}
	for _, cmd := range ext4liteBenchSetup {
		if r := s.run(cmd); !strings.HasPrefix(r, "ok") {
			b.Fatal(cmd, r)
		}
	}
	b.Cleanup(func() {
		for _, fd := range s.tf.vt.fds {
			fd.DecRef(s.tf.vt.ctx)
		}
		s.run("umount /m")
		s.tf.mf.Destroy()
	})
	return s
}

func BenchmarkExt4lite(b *testing.B) {
	b.Run("Read4K", func(b *testing.B) {
		s := ext4liteBenchState(b)
		fd := s.tf.vt.fds["f"]
		buf := usermem.BytesIOSequence(make([]byte, 4096))
		b.ReportAllocs()
		for b.Loop() {
			if n, err := fd.PRead(s.tf.vt.ctx, buf, 65536, vfs.ReadOptions{}); err != nil || n != 4096 {
				b.Fatal(n, err)
			}
		}
	})
	b.Run("Write4K", func(b *testing.B) {
		s := ext4liteBenchState(b)
		fd := s.tf.vt.fds["f"]
		buf := usermem.BytesIOSequence(make([]byte, 4096))
		b.ReportAllocs()
		for b.Loop() {
			if n, err := fd.PWrite(s.tf.vt.ctx, buf, 65536, vfs.WriteOptions{}); err != nil || n != 4096 {
				b.Fatal(n, err)
			}
		}
	})
	b.Run("Lookup", func(b *testing.B) {
		s := ext4liteBenchState(b)
		st := s.tf.vt
		root := st.roots[0]
		pop := &vfs.PathOperation{Root: root, Start: root, FollowFinalSymlink: true}
		b.ReportAllocs()
		for b.Loop() {
			pop.Path = fspath.Parse("/m/a/b/c/data")
			vd, err := st.vfs.GetDentryAt(st.ctx, st.creds, pop, &vfs.GetDentryOptions{})
			if err != nil {
				b.Fatal(err)
			}
			vd.DecRef(st.ctx)
		}
	})
}
