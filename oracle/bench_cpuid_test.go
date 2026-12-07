package main

// Go side of the pkg/cpuid comparison. The C# twin lives in
// bench/Gvx.Benchmarks/CpuidBench.cs under the same names.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/cpuid"
)

// benchCpuidStatic returns a Skylake server CPUID table. The C# twin builds
// the same table.
func benchCpuidStatic() cpuid.Static {
	return cpuid.Static{
		{Eax: 0}:           {Eax: 0x16, Ebx: 0x756e6547, Ecx: 0x6c65746e, Edx: 0x49656e69},
		{Eax: 1}:           {Eax: 0x50654, Ebx: 0x00100800, Ecx: 0x7ffefbff, Edx: 0xbfebfbff},
		{Eax: 4, Ecx: 0}:   {Eax: 0x1c004121, Ebx: 0x01c0003f, Ecx: 0x3f},
		{Eax: 4, Ecx: 1}:   {Eax: 0x1c004122, Ebx: 0x01c0003f, Ecx: 0x3f},
		{Eax: 7}:           {Ebx: 0xd39ffffb, Ecx: 0x8, Edx: 0xbc002400},
		{Eax: 0xd}:         {Eax: 0x2ff, Ebx: 0xa88, Ecx: 0xa88},
		{Eax: 0xd, Ecx: 1}: {Eax: 0xf, Ebx: 0xa08},
		{Eax: 0x80000000}:  {Eax: 0x80000008},
		{Eax: 0x80000001}:  {Ecx: 0x121, Edx: 0x2c100800},
		{Eax: 0x80000008}:  {Eax: 0x302e},
	}
}

func BenchmarkCpuid(b *testing.B) {
	fs := benchCpuidStatic().ToFeatureSet()
	all := cpuid.AllFeatures()
	b.Run("HasFeature", func(b *testing.B) {
		for b.Loop() {
			n := 0
			for _, f := range all {
				if fs.HasFeature(f) {
					n++
				}
			}
			sink += uint64(n)
		}
	})
	b.Run("UseXsavec", func(b *testing.B) {
		for b.Loop() {
			if fs.UseXsavec() {
				sink++
			}
		}
	})
	b.Run("FlagString", func(b *testing.B) {
		for b.Loop() {
			sink += uint64(len(fs.FlagString()))
		}
	})
	b.Run("Fixed", func(b *testing.B) {
		for b.Loop() {
			sink += uint64(fs.Fixed().CacheLine())
		}
	})
}
