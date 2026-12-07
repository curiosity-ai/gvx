package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"math/rand/v2"
	"path/filepath"

	"z.gfire.dev/gvx/pkg/secio"
	"z.gfire.dev/gvx/pkg/sentry/kernel/sched"
	"z.gfire.dev/gvx/pkg/sentry/kernel/version"
)

func init() {
	registerGolden("secio", goldenSecio)
	registerGolden("sched", goldenSched)
}

// memWriterAt is a fixed-size io.WriterAt that fails past its end.
type memWriterAt struct{ b []byte }

func (m *memWriterAt) WriteAt(p []byte, off int64) (int, error) {
	if off >= int64(len(m.b)) {
		return 0, io.ErrShortWrite
	}
	n := copy(m.b[off:], p)
	if n < len(p) {
		return n, io.ErrShortWrite
	}
	return n, nil
}

func secioErr(err error) string {
	switch err {
	case nil:
		return "nil"
	case secio.ErrReachedLimit:
		return "limit"
	case io.EOF:
		return "eof"
	case io.ErrUnexpectedEOF:
		return "unexpected"
	case io.ErrShortWrite:
		return "short"
	}
	return fmt.Sprintf("%q", err.Error())
}

// goldenSecio drives SectionReader, SectionWriter, and FullReader over
// 64-byte buffers with random offsets, limits, and request sizes.
func goldenSecio(dir string) error {
	r := rand.New(rand.NewPCG(51, 52))
	src := make([]byte, 64)
	for i := range src {
		src[i] = byte(i)
	}
	return createText(filepath.Join(dir, "vectors.txt"), func(w *bufio.Writer) {
		for i := 0; i < 80; i++ {
			off := int64(r.IntN(80))
			limit := int64(-1)
			var sr *secio.SectionReader
			if r.IntN(3) == 0 {
				sr = secio.NewOffsetReader(bytes.NewReader(src), off)
			} else {
				limit = int64(r.IntN(40))
				sr = secio.NewSectionReader(bytes.NewReader(src), off, limit)
			}
			fmt.Fprintf(w, "sr %d %d", off, limit)
			for j := r.IntN(5) + 1; j > 0; j-- {
				buf := make([]byte, r.IntN(30))
				n, err := sr.Read(buf)
				fmt.Fprintf(w, " %d:%x:%s", len(buf), buf[:n], secioErr(err))
			}
			fmt.Fprintln(w)
		}
		for i := 0; i < 80; i++ {
			dst := &memWriterAt{b: make([]byte, 64)}
			off := int64(r.IntN(80))
			limit := int64(-1)
			var sw *secio.SectionWriter
			if r.IntN(3) == 0 {
				sw = secio.NewOffsetWriter(dst, off)
			} else {
				limit = int64(r.IntN(40))
				sw = secio.NewSectionWriter(dst, off, limit)
			}
			fmt.Fprintf(w, "sw %d %d", off, limit)
			for j := r.IntN(5) + 1; j > 0; j-- {
				n := r.IntN(30)
				res, err := sw.Write(src[:n])
				fmt.Fprintf(w, " %d:%d:%s", n, res, secioErr(err))
			}
			fmt.Fprintf(w, " = %x\n", dst.b)
		}
		for i := 0; i < 40; i++ {
			// Chunked source so ReadFull loops over short reads.
			data := src[:r.IntN(64)]
			fr := secio.FullReader{Reader: &chunkReader{data: data, chunk: r.IntN(7) + 1}}
			fmt.Fprintf(w, "fr %d", len(data))
			for j := r.IntN(5) + 1; j > 0; j-- {
				buf := make([]byte, r.IntN(30))
				n, err := fr.Read(buf)
				fmt.Fprintf(w, " %d:%x:%s", len(buf), buf[:n], secioErr(err))
			}
			fmt.Fprintln(w)
		}
	})
}

// chunkReader returns at most chunk bytes per Read.
type chunkReader struct {
	data  []byte
	chunk int
}

func (c *chunkReader) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	n := min(len(p), c.chunk, len(c.data))
	copy(p, c.data[:n])
	c.data = c.data[n:]
	return n, nil
}

// goldenSched drives CPUSet construction, Set, ClearAbove, and ForEachCPU,
// and records the kernel version strings.
func goldenSched(dir string) error {
	r := rand.New(rand.NewPCG(53, 54))
	return createText(filepath.Join(dir, "vectors.txt"), func(w *bufio.Writer) {
		fmt.Fprintf(w, "version %q %q %q\n", version.LinuxSysname, version.LinuxRelease(), version.LinuxVersion)
		for num := uint(0); num < 140; num += uint(r.IntN(9)) + 1 {
			full := sched.NewFullCPUSet(num)
			fmt.Fprintf(w, "full %d %d %d %x\n", num, sched.CPUSetSize(num), full.NumCPUs(), []byte(full))
			c := sched.NewCPUSet(num)
			fmt.Fprintf(w, "ops %d", num)
			for j := r.IntN(8); j > 0 && num > 0; j-- {
				cpu := uint(r.IntN(int(c.Size() * 8)))
				c.Set(cpu)
				fmt.Fprintf(w, " s%d", cpu)
			}
			cp := c.Copy()
			above := uint(r.IntN(int(c.Size()*8) + 20))
			cp.ClearAbove(above)
			fmt.Fprintf(w, " c%d = %x %x %d %d", above, []byte(c), []byte(cp), c.NumCPUs(), cp.NumCPUs())
			c.ForEachCPU(func(i uint) { fmt.Fprintf(w, " %d", i) })
			fmt.Fprintln(w)
		}
	})
}
