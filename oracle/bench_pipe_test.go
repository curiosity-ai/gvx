package main

// Go side of the pipe comparison. The C# twin lives in
// bench/Gvx.Benchmarks/PipeBench.cs under the same names. Each iteration
// moves 512 bytes 1024 times.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/kernel/pipe"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func pipeBenchPairs(b *testing.B) (*ipcCtx, [2]*vfs.FileDescription, [2]*vfs.FileDescription, func()) {
	clock := &ktime.SyntheticClock{}
	ctx := &ipcCtx{Context: context.Background(), creds: auth.NewRootCredentials(auth.NewRootUserNamespace()), clock: clock}
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		b.Fatal(err)
	}
	vd := vfsObj.NewAnonVirtualDentry("pipe")
	var a, c [2]*vfs.FileDescription
	var err error
	if a[0], a[1], err = pipe.NewVFSPipe(false, pipe.DefaultPipeSize).ReaderWriterPair(ctx, vd.Mount(), vd.Dentry(), 0); err != nil {
		b.Fatal(err)
	}
	if c[0], c[1], err = pipe.NewVFSPipe(false, pipe.DefaultPipeSize).ReaderWriterPair(ctx, vd.Mount(), vd.Dentry(), 0); err != nil {
		b.Fatal(err)
	}
	return ctx, a, c, func() {
		for _, fd := range []*vfs.FileDescription{a[0], a[1], c[0], c[1]} {
			fd.DecRef(ctx)
		}
		vd.DecRef(ctx)
	}
}

func BenchmarkPipe(b *testing.B) {
	b.Run("WriteRead512", func(b *testing.B) {
		ctx, a, _, done := pipeBenchPairs(b)
		defer done()
		src := usermem.BytesIOSequence(make([]byte, 512))
		dst := usermem.BytesIOSequence(make([]byte, 512))
		for b.Loop() {
			for i := 0; i < 1024; i++ {
				if _, err := a[1].Write(ctx, src, vfs.WriteOptions{}); err != nil {
					b.Fatal(err)
				}
				if _, err := a[0].Read(ctx, dst, vfs.ReadOptions{}); err != nil {
					b.Fatal(err)
				}
			}
		}
	})
	b.Run("Splice512", func(b *testing.B) {
		ctx, a, c, done := pipeBenchPairs(b)
		defer done()
		src := usermem.BytesIOSequence(make([]byte, 512))
		dst := usermem.BytesIOSequence(make([]byte, 512))
		ra := a[0].Impl().(*pipe.VFSPipeFD)
		wc := c[1].Impl().(*pipe.VFSPipeFD)
		for b.Loop() {
			for i := 0; i < 1024; i++ {
				if _, err := a[1].Write(ctx, src, vfs.WriteOptions{}); err != nil {
					b.Fatal(err)
				}
				if _, err := pipe.Splice(ctx, wc, ra, 512); err != nil {
					b.Fatal(err)
				}
				if _, err := c[0].Read(ctx, dst, vfs.ReadOptions{}); err != nil {
					b.Fatal(err)
				}
			}
		}
	})
}
