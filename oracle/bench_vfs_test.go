package main

// Go side of the vfs comparison. The C# twins live in
// bench/Gvx.Benchmarks/VfsBench.cs under the same names. Both sides drive
// vtfs (golden_vfs_fs.go) through the scripts' state.

import (
	"strconv"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

const vfsBenchDeep = "/d0/d1/d2/d3/d4/d5/d6/d7/d8/d9/d10/d11/d12/d13/d14/d15/f"

func vfsBenchState(b *testing.B) *vtState {
	st := &vtState{}
	st.reset()
	for _, cmd := range []string{"mkdir /a 0755", "mkdir /a/b 0755", "mknod /a/b/f 0100644"} {
		if r := st.run(cmd); r != "ok" {
			b.Fatal(cmd, r)
		}
	}
	p := ""
	parts := strings.Split(strings.TrimPrefix(vfsBenchDeep, "/"), "/")
	for _, c := range parts[:len(parts)-1] {
		p += "/" + c
		if r := st.run("mkdir " + p + " 0755"); r != "ok" {
			b.Fatal(p, r)
		}
	}
	if r := st.run("mknod " + vfsBenchDeep + " 0100644"); r != "ok" {
		b.Fatal(r)
	}
	return st
}

func BenchmarkVfs(b *testing.B) {
	resolve := func(path string) func(b *testing.B) {
		return func(b *testing.B) {
			st := vfsBenchState(b)
			root := st.roots[0]
			pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path), FollowFinalSymlink: true}
			b.ReportAllocs()
			for b.Loop() {
				pop.Path = fspath.Parse(path)
				vd, err := st.vfs.GetDentryAt(st.ctx, st.creds, pop, &vfs.GetDentryOptions{})
				if err != nil {
					b.Fatal(err)
				}
				vd.DecRef(st.ctx)
			}
		}
	}
	b.Run("ResolveShort", resolve("/a/b/f"))
	b.Run("ResolveDeep", resolve(vfsBenchDeep))
	b.Run("EpollWait", func(b *testing.B) {
		st := vfsBenchState(b)
		st.run("epoll e")
		for i := 0; i < 8; i++ {
			n := "f" + string(rune('0'+i))
			st.run("evfd " + n)
			st.run("ectl e add " + n + " 1 0x1 0")
			st.run("ready " + n + " 0x1")
		}
		ep := st.fds["e"].Impl().(*vfs.EpollInstance)
		events := make([]linux.EpollEvent, 0, 16)
		b.ReportAllocs()
		for b.Loop() {
			if n := len(ep.ReadEvents(events[:0], 16)); n != 8 {
				b.Fatal(n)
			}
		}
	})
	// epoll_wait with a large maxevents, as redis passes: waitEpoll reads
	// into a 16-event stack array and appends past it.
	epollMax := func(ready int) func(b *testing.B) {
		return func(b *testing.B) {
			st := vfsBenchState(b)
			st.run("epoll e")
			for i := 0; i < ready; i++ {
				n := "f" + strconv.Itoa(i)
				st.run("evfd " + n)
				st.run("ectl e add " + n + " 1 0x1 0")
				st.run("ready " + n + " 0x1")
			}
			ep := st.fds["e"].Impl().(*vfs.EpollInstance)
			b.ReportAllocs()
			for b.Loop() {
				var eventsArr [16]linux.EpollEvent
				if n := len(ep.ReadEvents(eventsArr[:0], 10128)); n != ready {
					b.Fatal(n)
				}
			}
		}
	}
	b.Run("EpollWaitMax", epollMax(8))
	b.Run("EpollWaitGrow", epollMax(40))
	b.Run("InotifyDeliver", func(b *testing.B) {
		st := vfsBenchState(b)
		st.run("inotify i")
		st.run("iwatch i /a 0xfff")
		vd, err := st.vfs.GetDentryAt(st.ctx, st.creds, &vfs.PathOperation{Root: st.roots[0], Start: st.roots[0], Path: fspath.Parse("/a/b"), FollowFinalSymlink: true}, &vfs.GetDentryOptions{})
		if err != nil {
			b.Fatal(err)
		}
		fd := st.fds["i"]
		buf := make([]byte, 64)
		dst := usermem.BytesIOSequence(buf)
		b.ReportAllocs()
		for b.Loop() {
			vd.Dentry().InotifyWithParent(st.ctx, linux.IN_MODIFY, 0, vfs.PathEvent)
			if n, err := fd.Read(st.ctx, dst, vfs.ReadOptions{}); err != nil || n != 32 {
				b.Fatal(n, err)
			}
		}
	})
}
