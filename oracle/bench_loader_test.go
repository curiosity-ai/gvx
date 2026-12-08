package main

// Go side of the loader comparison. The C# twins live in
// bench/Gvx.Benchmarks/LoaderBench.cs under the same names. Both sides set
// up a tmpfs with the committed testelf fixtures and the vDSO, then load an
// image into a fresh memory manager and drop it on each iteration.

import (
	"encoding/hex"
	"io"
	"os"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/loader"
	"z.gfire.dev/gvx/pkg/sentry/mm"
)

func loaderBenchState(b *testing.B) *ldState {
	cpuid.Initialize()
	// Failed loads log at info level; keep any out of the benchmark output.
	oldTarget := log.Log().Emitter
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	b.Cleanup(func() { log.SetTarget(oldTarget) })
	raw, err := os.ReadFile("../tests/golden/loader/fixtures.txt")
	if err != nil {
		b.Fatal(err)
	}
	fix := map[string][]byte{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		name, h, _ := strings.Cut(line, " ")
		if fix[name], err = hex.DecodeString(h); err != nil {
			b.Fatal(err)
		}
	}
	ld := &ldState{tf: &tmpfsState{}, fixtures: fix}
	for _, cmd := range []string{"newld", "vdso", "mkdir /t 0755", "tmount /t ''",
		"elf prog static_amd64", "put /t/prog prog 0755", "elf pie dyn_amd64", "put /t/pie pie 0755"} {
		if r := ld.run(cmd); !strings.HasPrefix(r, "ok") {
			b.Fatal(cmd, r)
		}
	}
	b.Cleanup(func() {
		ld.vdso.Release(ld.tf.vt.ctx)
		ld.tf.mf.Destroy()
	})
	return ld
}

func BenchmarkLoader(b *testing.B) {
	for _, c := range []struct{ name, path string }{{"LoadStatic", "/t/prog"}, {"LoadPIE", "/t/pie"}} {
		b.Run(c.name, func(b *testing.B) {
			ld := loaderBenchState(b)
			st := ld.tf.vt
			b.ReportAllocs()
			for b.Loop() {
				m, err := mm.NewMemoryManager(&mmPlatform{log: ld.log, names: ld.names}, ld.tf.mf)
				if err != nil {
					b.Fatal(err)
				}
				trav := uint(40)
				args := loader.LoadArgs{
					MemoryManager:       m,
					RemainingTraversals: &trav,
					ResolveFinal:        true,
					Filename:            c.path,
					Root:                st.roots[st.cur],
					WorkingDir:          st.cwd,
					Argv:                []string{c.path},
					Envv:                []string{"HOME=/"},
					AllowSUID:           true,
				}
				if _, _, _, serr := loader.Load(st.ctx, args, nil, ld.vdso); serr != nil {
					b.Fatal(serr)
				}
				m.DecUsers(st.ctx)
			}
		})
	}
}
