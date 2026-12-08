package main

// Go side of the Sentry seccomp filter comparison. The C# twin lives in
// bench/Gvx.Benchmarks/BootFilterBench.cs under the same name.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/runsc/boot/filter/config"
)

// BenchmarkBootFilter computes the Sentry rules for systrap with host
// networking and read-write host filesystem access, with pinned variables,
// and builds the BPF program, as Install does without a precompiled program.
func BenchmarkBootFilter(b *testing.B) {
	ctor, err := platform.Lookup("systrap")
	if err != nil {
		b.Fatal(err)
	}
	opt := config.Options{
		Platform:    ctor.PrecompiledSeccompInfo()[0],
		HostNetwork: true,
		HostFS:      config.HostFSReadWrite,
	}
	vars, _ := bfPinnedVars(opt.Vars())
	b.Run("Build", func(b *testing.B) {
		for b.Loop() {
			rules, deny := bfRules(opt, vars)
			p := &seccomp.Program{
				RuleSets: []seccomp.RuleSet{
					{Rules: deny},
					{Rules: rules, Action: seccomp.Allow},
				},
				Options: config.SeccompOptions(opt),
			}
			insns, _, err := p.Build()
			if err != nil {
				b.Fatal(err)
			}
			sink += uint64(len(insns))
		}
	})
}
