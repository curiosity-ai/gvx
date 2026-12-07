package main

// Go side of the pkg/compressio benchmarks. The C# twins live in
// bench/Gvx.Benchmarks/CompressioBench.cs under the same names.

import (
	"bytes"
	"compress/flate"
	"io"
	"testing"

	"z.gfire.dev/gvx/pkg/compressio"
)

// stateBenchLen is the data size of the stream benchmarks.
const stateBenchLen = 4 << 20

func compressioBenchWriter(kind string, out io.Writer) io.WriteCloser {
	if kind == "flate" {
		w, err := compressio.NewWriter(out, compressioKey32, 1<<20, flate.BestSpeed)
		if err != nil {
			panic(err)
		}
		return w
	}
	return compressio.NewSimpleWriter(out, compressioKey32, 1<<20)
}

func BenchmarkCompressioWrite(b *testing.B) {
	data := stateData(stateBenchLen, 1)
	for _, kind := range []string{"flate", "simple"} {
		b.Run(kind, func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				w := compressioBenchWriter(kind, io.Discard)
				if _, err := w.Write(data); err != nil {
					b.Fatal(err)
				}
				if err := w.Close(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkCompressioRead(b *testing.B) {
	data := stateData(stateBenchLen, 1)
	for _, kind := range []string{"flate", "simple"} {
		b.Run(kind, func(b *testing.B) {
			var stream bytes.Buffer
			w := compressioBenchWriter(kind, &stream)
			w.Write(data)
			w.Close()
			p := make([]byte, 64<<10)
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				var r io.Reader
				var err error
				src := io.NopCloser(bytes.NewReader(stream.Bytes()))
				if kind == "flate" {
					r, err = compressio.NewReader(src, compressioKey32)
					if err != nil {
						b.Fatal(err)
					}
				} else {
					r = compressio.NewSimpleReader(src, compressioKey32)
				}
				total := 0
				for {
					n, err := r.Read(p)
					total += n
					if err == io.EOF {
						break
					}
					if err != nil {
						b.Fatal(err)
					}
				}
				if total != len(data) {
					b.Fatal("short read")
				}
			}
		})
	}
}
