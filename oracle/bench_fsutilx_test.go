package main

// Go side of the fsutilx comparison. The C# twin lives in
// bench/Gvx.Benchmarks/FsutilxBench.cs under the same names.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/fsutilx"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
)

func BenchmarkFsutilx(b *testing.B) {
	b.Run("CheckGetXattr", func(b *testing.B) {
		creds := auth.NewUserCredentials(1000, 1000, nil, nil, auth.NewRootUserNamespace())
		mode := linux.FileMode(linux.ModeRegular | 0644)
		for b.Loop() {
			if err := fsutilx.CheckGetXattr(creds, mode, 1000, 1000, "user.attr"); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("SeekRegular", func(b *testing.B) {
		size := func() (int64, error) { return 1 << 20, nil }
		var i int64
		for b.Loop() {
			off, _ := fsutilx.SeekRegular(i&1023, 100, linux.SEEK_END, size)
			sink += uint64(off)
			i++
		}
	})
}
