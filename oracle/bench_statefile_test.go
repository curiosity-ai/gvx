package main

// Go side of the pkg/state/statefile benchmark. The C# twin lives in
// bench/Gvx.Benchmarks/StatefileBench.cs under the same name.

import (
	"bytes"
	"testing"

	"z.gfire.dev/gvx/pkg/state/statefile"
)

// BenchmarkStatefileMetadata reads and checks a keyed metadata section.
func BenchmarkStatefileMetadata(b *testing.B) {
	var file bytes.Buffer
	meta := map[string]string{"compression": "none", "container": "abc123", "kernel": "4.4.0"}
	w, err := statefile.NewWriter(&file, compressioKey32, meta)
	if err != nil {
		b.Fatal(err)
	}
	w.Close()
	for b.Loop() {
		m, err := statefile.Metadata(bytes.NewReader(file.Bytes()), compressioKey32)
		if err != nil || len(m) != 4 {
			b.Fatal(err)
		}
	}
}
