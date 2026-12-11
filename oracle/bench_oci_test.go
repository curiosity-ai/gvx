package main

// Go side of the OCI layer compiler benchmarks. The C# twin is
// bench/Gvx.Benchmarks/OciBench.cs; both build the same tar layers with the
// same generator, so only the compressed bytes differ between the two sides.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"z.gfire.dev/gvx/pkg/oci"
)

const benchLine = "lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do\n"

// benchFill writes 64-byte lines: every fourth line is pseudo-random, the
// rest repeat a text line, so the data compresses about four to one.
func benchFill(p []byte, seed uint64) {
	x := seed*0x9E3779B97F4A7C15 + 1
	for i := range p {
		if (i>>6)%4 == 0 {
			x = x*6364136223846793005 + 1442695040888963407
			p[i] = byte(x >> 56)
		} else {
			p[i] = benchLine[i&63]
		}
	}
}

// benchLayer builds a ustar layer. "SmallFiles" holds 4000 files of 0 to 2 KiB
// in 40 directories; "LargeFiles" holds four 8 MiB files.
func benchLayer(shape string) []byte {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	mt := time.Unix(1700000000, 0)
	add := func(h *tar.Header, body []byte) {
		h.Format = tar.FormatUSTAR
		h.ModTime = mt
		if err := tw.WriteHeader(h); err != nil {
			panic(err)
		}
		if _, err := tw.Write(body); err != nil {
			panic(err)
		}
	}
	data := make([]byte, 8<<20)
	switch shape {
	case "SmallFiles":
		for d := 0; d < 40; d++ {
			add(&tar.Header{Typeflag: tar.TypeDir, Name: fmt.Sprintf("d%02d/", d), Mode: 0o755}, nil)
			for f := 0; f < 100; f++ {
				i := d*100 + f
				n := (i * 37) % 2048
				benchFill(data[:n], uint64(i))
				add(&tar.Header{Typeflag: tar.TypeReg, Name: fmt.Sprintf("d%02d/f%04d", d, i), Mode: 0o644, Size: int64(n)}, data[:n])
			}
		}
	case "LargeFiles":
		for i := 0; i < 4; i++ {
			benchFill(data, uint64(i))
			add(&tar.Header{Typeflag: tar.TypeReg, Name: fmt.Sprintf("big%d", i), Mode: 0o644, Size: int64(len(data))}, data)
		}
	}
	if err := tw.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func benchCompress(raw []byte, codec string) []byte {
	var buf bytes.Buffer
	switch codec {
	case "raw":
		return raw
	case "gzip":
		zw := gzip.NewWriter(&buf)
		zw.Write(raw)
		zw.Close()
	case "zstd":
		zw, err := zstd.NewWriter(&buf)
		if err != nil {
			panic(err)
		}
		zw.Write(raw)
		zw.Close()
	}
	return buf.Bytes()
}

func BenchmarkOci(b *testing.B) {
	for _, shape := range []string{"SmallFiles", "LargeFiles"} {
		raw := benchLayer(shape)
		for _, codec := range []string{"raw", "gzip", "zstd"} {
			in := benchCompress(raw, codec)
			b.Run("Compile/"+shape+"/"+codec, func(b *testing.B) {
				img := &memImage{}
				b.SetBytes(int64(len(raw)))
				for b.Loop() {
					img.buf = img.buf[:0]
					st, err := oci.CompileTarToEROFS(bytes.NewReader(in), img)
					if err != nil {
						b.Fatal(err)
					}
					sink += uint64(st.TotalBytes)
				}
			})
		}
	}
}
