package main

// Go side of the memxattr comparison. The C# twin lives in
// bench/Gvx.Benchmarks/MemxattrBench.cs under the same names.

import (
	"fmt"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/sentry/vfs/memxattr"
)

func BenchmarkMemxattr(b *testing.B) {
	creds := auth.NewRootCredentials(auth.NewRootUserNamespace())
	mode := linux.FileMode(linux.ModeRegular | 0644)
	var x memxattr.SimpleExtendedAttributes
	for i := 0; i < 16; i++ {
		opts := vfs.SetXattrOptions{Name: fmt.Sprintf("user.attr%d", i), Value: "value"}
		if err := x.SetXattr(creds, mode, 0, 0, &opts); err != nil {
			b.Fatal(err)
		}
	}
	b.Run("GetXattr", func(b *testing.B) {
		opts := vfs.GetXattrOptions{Name: "user.attr7"}
		for b.Loop() {
			v, _ := x.GetXattr(creds, mode, 0, &opts)
			sink += uint64(len(v))
		}
	})
	b.Run("SetXattr", func(b *testing.B) {
		for b.Loop() {
			opts := vfs.SetXattrOptions{Name: "user.attr3", Value: "value"}
			if err := x.SetXattr(creds, mode, 0, 0, &opts); err != nil {
				b.Fatal(err)
			}
		}
	})
}
