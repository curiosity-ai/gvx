package main

// Go side of the auth comparison. The C# twin lives in
// bench/Gvx.Benchmarks/AuthBench.cs under the same names.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
)

// authBenchWorld returns a root namespace, a child namespace with 64 UID
// map entries, and credentials inside the child.
func authBenchWorld(b *testing.B) (*auth.UserNamespace, *auth.UserNamespace, *auth.Credentials) {
	root := auth.NewRootUserNamespace()
	rc := auth.NewRootCredentials(root)
	child, err := rc.NewChildUserNamespace()
	if err != nil {
		b.Fatal(err)
	}
	var es []auth.IDMapEntry
	for i := uint32(0); i < 64; i++ {
		es = append(es, auth.IDMapEntry{FirstID: i * 1000, FirstParentID: 100000 + i*2000, Length: 500})
	}
	ctx := auth.ContextWithCredentials(context.Background(), rc)
	if err := child.SetUIDMap(ctx, es); err != nil {
		b.Fatal(err)
	}
	return root, child, rc.ForkIntoUserNamespace(child)
}

func BenchmarkAuth(b *testing.B) {
	root, child, cc := authBenchWorld(b)
	b.Run("IDMapLookup", func(b *testing.B) {
		for b.Loop() {
			for i := uint32(0); i < 64; i++ {
				sink += uint64(child.MapToKUID(auth.UID(i*1000 + i)))
				sink += uint64(child.MapFromKUID(auth.KUID(100000 + i*2000 + i)))
			}
		}
	})
	b.Run("CapabilityCheck", func(b *testing.B) {
		caps := []linux.Capability{linux.CAP_SYS_ADMIN, linux.CAP_SETUID, linux.CAP_CHOWN, linux.CAP_NET_ADMIN}
		for b.Loop() {
			for _, cp := range caps {
				if cc.HasCapabilityIn(cp, child) {
					sink++
				}
				if cc.HasCapabilityIn(cp, root) {
					sink++
				}
			}
		}
	})
}
