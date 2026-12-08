package main

// Go side of the pipefs comparison. The C# twin lives in
// bench/Gvx.Benchmarks/PipefsBench.cs under the same name. Each iteration
// creates a connected pipe pair, as pipe(2) does, and closes both ends.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/pipefs"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func BenchmarkPipefs(b *testing.B) {
	b.Run("NewPipe", func(b *testing.B) {
		ctx := &ipcCtx{Context: context.Background(), creds: auth.NewRootCredentials(auth.NewRootUserNamespace()), clock: &ktime.SyntheticClock{}}
		vfsObj := &vfs.VirtualFilesystem{}
		if err := vfsObj.Init(ctx); err != nil {
			b.Fatal(err)
		}
		fs, err := pipefs.NewFilesystem(vfsObj)
		if err != nil {
			b.Fatal(err)
		}
		mnt := vfsObj.NewDisconnectedMount(fs, nil, &vfs.MountOptions{})
		fs.DecRef(ctx)
		defer mnt.DecRef(ctx)
		for b.Loop() {
			r, w, err := pipefs.NewConnectedPipeFDs(ctx, mnt, 0)
			if err != nil {
				b.Fatal(err)
			}
			r.DecRef(ctx)
			w.DecRef(ctx)
		}
	})
}
