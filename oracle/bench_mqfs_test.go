package main

// Go side of the mqfs comparison. The C# twin lives in
// bench/Gvx.Benchmarks/MqfsBench.cs under the same names.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/mqfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/kernel/mq"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func mqfsBenchSetup(b *testing.B) (*ipcCtx, *mq.Registry) {
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	ctx := &ipcCtx{Context: context.Background(), creds: creds, clock: &ktime.SyntheticClock{}}
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		b.Fatal(err)
	}
	impl, err := mqfs.NewRegistryImpl(ctx, vfsObj, creds)
	if err != nil {
		b.Fatal(err)
	}
	reg := mq.NewRegistry(creds.UserNamespace, impl)
	fd, err := reg.FindOrCreate(ctx, mq.OpenOpts{Name: "q", Access: mq.ReadWrite, Create: true}, 0o644, nil)
	if err != nil {
		b.Fatal(err)
	}
	fd.DecRef(ctx)
	return ctx, reg
}

func BenchmarkMqfs(b *testing.B) {
	b.Run("OpenExisting", func(b *testing.B) {
		ctx, reg := mqfsBenchSetup(b)
		defer reg.Destroy(ctx)
		for b.Loop() {
			fd, err := reg.FindOrCreate(ctx, mq.OpenOpts{Name: "q", Access: mq.ReadOnly}, 0, nil)
			if err != nil {
				b.Fatal(err)
			}
			fd.DecRef(ctx)
		}
	})
	b.Run("ReadStatus", func(b *testing.B) {
		ctx, reg := mqfsBenchSetup(b)
		defer reg.Destroy(ctx)
		fd, err := reg.FindOrCreate(ctx, mq.OpenOpts{Name: "q", Access: mq.ReadOnly}, 0, nil)
		if err != nil {
			b.Fatal(err)
		}
		defer fd.DecRef(ctx)
		dst := usermem.BytesIOSequence(make([]byte, 128))
		for b.Loop() {
			if _, err := fd.PRead(ctx, dst, 0, vfs.ReadOptions{}); err != nil {
				b.Fatal(err)
			}
		}
	})
}
