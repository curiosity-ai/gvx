package main

// Go side of the systrap patcher comparison. The C# twins live in
// bench/Gvx.Benchmarks/SystrapBench.cs under the same names. Both decode the
// same real code: the .text of the amd64 vDSO followed by the amd64 sysmsg
// signal handler.

import (
	"debug/elf"
	"os"
	"path/filepath"
	"testing"

	"gvx.oracle/systrapbench"
)

func systrapBenchCorpus(b *testing.B) []byte {
	refs := filepath.Join("..", ".references", "pkg", "sentry")
	f, err := elf.Open(filepath.Join(refs, "loader", "vdsodata", "vdso_amd64.so"))
	if err != nil {
		b.Fatal(err)
	}
	defer f.Close()
	text, err := f.Section(".text").Data()
	if err != nil {
		b.Fatal(err)
	}
	blob, err := os.ReadFile(filepath.Join(refs, "platform", "systrap", "sysmsg", "sighandler.built-in.amd64.bin"))
	if err != nil {
		b.Fatal(err)
	}
	return append(append([]byte{}, text...), blob...)
}

func BenchmarkSystrap(b *testing.B) {
	code := systrapBenchCorpus(b)
	// One linear decode sweep over the whole corpus per iteration.
	b.Run("X86DecodeStream", func(b *testing.B) {
		for b.Loop() {
			n := 0
			for off := 0; off < len(code); {
				l := systrapbench.DecodeX86(code[off:])
				off += max(l, 1)
				n++
			}
			if n == 0 {
				b.Fatal("no instructions")
			}
		}
	})
	// The patcher scan of one 4 KB code page with its 64-byte lead and
	// 15-byte tail, reporting GS memory instructions too.
	b.Run("ScanAMD64Page", func(b *testing.B) {
		before, page, after := code[0:64], code[64:64+4096], code[64+4096:64+4096+15]
		for b.Loop() {
			systrapbench.ScanAMD64GS(before, page, after, true)
		}
	})
}
