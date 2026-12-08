package main

// Go side of the SysV IPC comparison. The C# twins live in
// bench/Gvx.Benchmarks/SysvIpcBench.cs under the same names. Each op runs
// 1024 times per iteration.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/kernel/msgqueue"
	"z.gfire.dev/gvx/pkg/sentry/kernel/semaphore"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
)

func sysvBenchCtx() *ipcCtx {
	ns := auth.NewRootUserNamespace()
	clock := &ktime.SyntheticClock{}
	clock.Store(ktime.FromNanoseconds(1_700_000_000_000_000_000))
	return &ipcCtx{Context: context.Background(), creds: auth.NewRootCredentials(ns), clock: clock}
}

func BenchmarkSysvIpc(b *testing.B) {
	b.Run("SemopIncDec", func(b *testing.B) {
		ctx := sysvBenchCtx()
		reg := semaphore.NewRegistry(ctx.creds.UserNamespace)
		set, err := reg.FindOrCreate(ctx, linux.IPC_PRIVATE, 4, 0o600, true, true, false)
		if err != nil {
			b.Fatal(err)
		}
		inc := []linux.Sembuf{{SemNum: 0, SemOp: 1}, {SemNum: 1, SemOp: 1}}
		dec := []linux.Sembuf{{SemNum: 0, SemOp: -1}, {SemNum: 1, SemOp: -1}}
		for b.Loop() {
			for i := 0; i < 512; i++ {
				if _, _, err := set.ExecuteOps(ctx, inc, ctx.creds, 1); err != nil {
					b.Fatal(err)
				}
				if _, _, err := set.ExecuteOps(ctx, dec, ctx.creds, 1); err != nil {
					b.Fatal(err)
				}
			}
		}
	})
	b.Run("MsgSendReceive", func(b *testing.B) {
		ctx := sysvBenchCtx()
		reg := msgqueue.NewRegistry(ctx.creds.UserNamespace)
		q, err := reg.FindOrCreate(ctx, linux.IPC_PRIVATE, 0o600, true, true, false)
		if err != nil {
			b.Fatal(err)
		}
		text := make([]byte, 64)
		var n int
		for b.Loop() {
			for i := 0; i < 512; i++ {
				if err := q.Send(ctx, msgqueue.Message{Type: 1, Text: text}, false, 1); err != nil {
					b.Fatal(err)
				}
				m, err := q.Receive(ctx, 0, 1024, 0, 1)
				if err != nil {
					b.Fatal(err)
				}
				n += len(m.Text)
			}
		}
		sink += uint64(n)
	})
}
