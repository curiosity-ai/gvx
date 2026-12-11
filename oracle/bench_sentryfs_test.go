package main

// Go side of the sentry filesystem and inet comparison. The C# twins live in
// bench/Gvx.Benchmarks/SentryFsBench.cs under the same names. Both sides
// build their state with the golden interpreter (golden_sentryfs.go).

import (
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/timerfd"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

func sentryfsBenchState(b *testing.B, cmds ...string) *sfState {
	sf := &sfState{}
	for _, cmd := range append([]string{"newsf"}, cmds...) {
		if r := sf.run(cmd); !strings.HasPrefix(r, "ok") {
			b.Fatal(cmd, r)
		}
	}
	return sf
}

// sfBenchClock is a SampledClock that never moves.
type sfBenchClock struct {
	ktime.ClockEventsQueue
	ktime.WallRateClock
}

func (*sfBenchClock) Now() ktime.Time                         { return ktime.FromNanoseconds(1000) }
func (c *sfBenchClock) NewTimer(l ktime.Listener) ktime.Timer { return ktime.NewSampledTimer(c, l) }

func BenchmarkEventfd(b *testing.B) {
	b.Run("WriteRead", func(b *testing.B) {
		sf := sentryfsBenchState(b, "efd e 0")
		st := sf.vt
		fd := st.fds["e"]
		wbuf := []byte{3, 0, 0, 0, 0, 0, 0, 0}
		src := usermem.BytesIOSequence(wbuf)
		dst := usermem.BytesIOSequence(make([]byte, 8))
		b.ReportAllocs()
		for b.Loop() {
			if _, err := fd.Write(st.ctx, src, vfs.WriteOptions{}); err != nil {
				b.Fatal(err)
			}
			if _, err := fd.Read(st.ctx, dst, vfs.ReadOptions{}); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("SignalReadiness", func(b *testing.B) {
		sf := sentryfsBenchState(b, "efd e 0 sem")
		st := sf.vt
		fd := st.fds["e"]
		efd := fd.Impl().(*eventfd.EventFileDescription)
		dst := usermem.BytesIOSequence(make([]byte, 8))
		b.ReportAllocs()
		for b.Loop() {
			if err := efd.Signal(1); err != nil {
				b.Fatal(err)
			}
			if fd.Readiness(waiter.ReadableEvents) == 0 {
				b.Fatal("not readable")
			}
			if _, err := fd.Read(st.ctx, dst, vfs.ReadOptions{}); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkTimerfd(b *testing.B) {
	b.Run("ExpireRead", func(b *testing.B) {
		sf := sentryfsBenchState(b)
		st := sf.vt
		fd, err := timerfd.New(st.ctx, st.vfs, &sfBenchClock{}, linux.O_RDWR)
		if err != nil {
			b.Fatal(err)
		}
		defer fd.DecRef(st.ctx)
		tfd := fd.Impl().(*timerfd.TimerFileDescription)
		dst := usermem.BytesIOSequence(make([]byte, 8))
		b.ReportAllocs()
		for b.Loop() {
			tfd.NotifyTimer(2)
			if fd.Readiness(waiter.ReadableEvents) == 0 {
				b.Fatal("not readable")
			}
			if _, err := fd.Read(st.ctx, dst, vfs.ReadOptions{}); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkNsfs(b *testing.B) {
	b.Run("GetNsType", func(b *testing.B) {
		sf := sentryfsBenchState(b, "nsfs", "nsnew n net", "nsopen f n rdonly")
		st := sf.vt
		fd := st.fds["f"]
		var args arch.SyscallArguments
		args[1].Value = linux.NS_GET_NSTYPE
		io := &usermem.BytesIO{Bytes: make([]byte, 8)}
		b.ReportAllocs()
		for b.Loop() {
			if r, err := fd.Ioctl(st.ctx, io, 16, args); err != nil || r != linux.CLONE_NEWNET {
				b.Fatal(r, err)
			}
		}
	})
}

func BenchmarkInet(b *testing.B) {
	b.Run("McastLinkEvent", func(b *testing.B) {
		sf := sentryfsBenchState(b, "inetroot r none none", "nlsock a 0 0", "nlsock b 0 4", "nlsock c 15 ffffffff", "nlsock d 0 10",
			"mcadd r a", "mcadd r b", "mcadd r c", "mcadd r d")
		t := sf.inets["r"].NetlinkMcastTable()
		ctx := sf.vt.ctx
		iface := inet.Interface{Name: "eth0"}
		b.ReportAllocs()
		for b.Loop() {
			t.OnInterfaceChangeEvent(ctx, 2, iface)
		}
	})
}
