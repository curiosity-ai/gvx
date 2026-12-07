package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"z.gfire.dev/gvx/pkg/buffer"
)

func init() { registerGolden("buffer", goldenBuffer) }

// bufferDataLen is the size of data.bin, the byte pool every write draws from.
const bufferDataLen = 1 << 18

// goldenBuffer drives pkg/buffer through deterministic random operation
// traces and records every observable result. data.bin holds the source
// bytes; operations name slices of it by offset and length.
func goldenBuffer(dir string) error {
	data := patternBytes(bufferDataLen, 12)
	if err := os.WriteFile(filepath.Join(dir, "data.bin"), data, 0o644); err != nil {
		return err
	}
	if err := createText(filepath.Join(dir, "buffer.txt"), func(w *bufio.Writer) { bufferTrace(w, data) }); err != nil {
		return err
	}
	return createText(filepath.Join(dir, "view.txt"), func(w *bufio.Writer) { viewTrace(w, data) })
}

func sha16(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:8])
}

// viewFields reads the unexported read and write indexes, the chunk
// capacity, and the chunk reference count of v.
func viewFields(v *buffer.View) (read, write, capacity, refs int64) {
	e := reflect.ValueOf(v).Elem()
	c := e.FieldByName("chunk").Elem()
	refs = c.FieldByName("chunkRefs").FieldByName("refCount").FieldByName("value").Int()
	return e.FieldByName("read").Int(), e.FieldByName("write").Int(), int64(c.FieldByName("data").Len()), refs
}

// bufferState writes one line:
//
//	= <i> <size> <sha16(Flatten)> <read>:<write>/<cap>/<refs> ...   one entry per view
func bufferState(w *bufio.Writer, i int, b *buffer.Buffer) {
	fmt.Fprintf(w, "= %d %d %s", i, b.Size(), sha16(b.Flatten()))
	l := b.AsViewList()
	for v := l.Front(); v != nil; v = v.Next() {
		r, wr, c, refs := viewFields(v)
		fmt.Fprintf(w, " %d:%d/%d/%d", r, wr, c, refs)
	}
	w.WriteString("\n")
}

// randSize favors small sizes and size-class edges, and sometimes exceeds
// MaxChunkSize so heap chunks appear.
func randSize(r *rand.Rand) int {
	switch k := r.IntN(10); {
	case k < 5:
		return r.IntN(200)
	case k < 8:
		return r.IntN(2000)
	case k < 9:
		return (64 << r.IntN(11)) + r.IntN(3) - 1
	default:
		return r.IntN(buffer.MaxChunkSize + 5000)
	}
}

func dataSlice(r *rand.Rand, data []byte, n int) (int, []byte) {
	off := r.IntN(len(data) - n + 1)
	return off, data[off : off+n]
}

func newFilledView(r *rand.Rand, data []byte) (*buffer.View, int, int, int) {
	c := randSize(r)
	n := randSize(r)
	if r.IntN(3) == 0 && c < len(data) {
		n = r.IntN(c + 1)
	}
	off, src := dataSlice(r, data, n)
	v := buffer.NewView(c)
	v.Write(src)
	return v, c, off, n
}

// bufferTrace runs rounds of operations over four buffers. Each operation
// line is followed by optional result lines ("r ...") and state lines for
// every buffer it touched; every tenth operation dumps all four buffers.
//
//	append <i> <cap> <off> <n>        NewView(cap), Write(data[off:off+n]), Append
//	prepend <i> <cap> <off> <n>       same, Prepend
//	appendsz <i> <n>                  Append(NewViewSize(n))
//	mkdata <i> <off> <n>              Release, MakeWithData
//	mkview <i> <cap> <off> <n>        Release, MakeWithView
//	trim <i> <n>                      TrimFront
//	trunc <i> <n>                     Truncate
//	grow <i> <n> <zero>               GrowTo
//	clone <i> <j>                     b[j].Release(); b[j] = b[i].Clone()
//	deepclone <i> <j>                 b[j].Release(); b[j] = b[i].DeepClone()
//	merge <i> <j>                     b[i].Merge(&b[j])
//	release <i>                       Release
//	pullup <i> <off> <n>              r <ok> <len> <sha16>
//	readat <i> <off> <n>              r <n> <eof> <sha16>
//	subapply <i> <off> <n>            r <size>:<sha16> ...
//	apply <i>                         r <size>:<sha16> ...
//	checksum <i> <off>                r <sum>
//	read <i> <n>                      r <n> <eof> <sha16>   BufferReader.Read
//	readbyte <i>                      r <byte|-1>
//	writefrom <i> <count> <off> <n>   r <n>   WriteFromReader(bytes.Reader of n >= count bytes)
//	readto <i> <count>                r <n> <sha16>
//	writeat <i> <k> <off> <doff> <n>  r <n>   k-th view WriteAt(data[doff:doff+n], off)
func bufferTrace(w *bufio.Writer, data []byte) {
	r := rand.New(rand.NewPCG(12, 13))
	var bufs [4]buffer.Buffer
	pick := func() int { return r.IntN(len(bufs)) }
	pick2 := func() (int, int) {
		i := pick()
		j := (i + 1 + r.IntN(len(bufs)-1)) % len(bufs)
		return i, j
	}
	for round := 0; round < 40; round++ {
		fmt.Fprintf(w, "round %d\n", round)
		for op := 0; op < 120; op++ {
			touched := []int{}
			switch k := r.IntN(23); k {
			case 0, 1, 2:
				i := pick()
				v, c, off, n := newFilledView(r, data)
				if k == 2 {
					b := &bufs[i]
					b.Prepend(v)
					fmt.Fprintf(w, "prepend %d %d %d %d\n", i, c, off, n)
				} else {
					bufs[i].Append(v)
					fmt.Fprintf(w, "append %d %d %d %d\n", i, c, off, n)
				}
				touched = append(touched, i)
			case 3:
				i := pick()
				n := randSize(r)
				bufs[i].Append(buffer.NewViewSize(n))
				fmt.Fprintf(w, "appendsz %d %d\n", i, n)
				touched = append(touched, i)
			case 4:
				i := pick()
				n := randSize(r)
				off, src := dataSlice(r, data, n)
				bufs[i].Release()
				bufs[i] = buffer.MakeWithData(src)
				fmt.Fprintf(w, "mkdata %d %d %d\n", i, off, n)
				touched = append(touched, i)
			case 5:
				i := pick()
				v, c, off, n := newFilledView(r, data)
				bufs[i].Release()
				bufs[i] = buffer.MakeWithView(v)
				fmt.Fprintf(w, "mkview %d %d %d %d\n", i, c, off, n)
				touched = append(touched, i)
			case 6, 7:
				i := pick()
				n := int64(r.IntN(int(bufs[i].Size()) + 10))
				if k == 6 {
					bufs[i].TrimFront(n)
					fmt.Fprintf(w, "trim %d %d\n", i, n)
				} else {
					bufs[i].Truncate(n)
					fmt.Fprintf(w, "trunc %d %d\n", i, n)
				}
				touched = append(touched, i)
			case 8:
				i := pick()
				n := max(0, bufs[i].Size()+int64(r.IntN(3000))-5)
				zero := r.IntN(2) == 0
				bufs[i].GrowTo(n, zero)
				fmt.Fprintf(w, "grow %d %d %t\n", i, n, zero)
				touched = append(touched, i)
			case 9, 10:
				i, j := pick2()
				bufs[j].Release()
				if k == 9 {
					bufs[j] = bufs[i].Clone()
					fmt.Fprintf(w, "clone %d %d\n", i, j)
				} else {
					bufs[j] = bufs[i].DeepClone()
					fmt.Fprintf(w, "deepclone %d %d\n", i, j)
				}
				touched = append(touched, i, j)
			case 11:
				i, j := pick2()
				bufs[i].Merge(&bufs[j])
				fmt.Fprintf(w, "merge %d %d\n", i, j)
				touched = append(touched, i, j)
			case 12:
				if r.IntN(4) != 0 {
					continue
				}
				i := pick()
				bufs[i].Release()
				fmt.Fprintf(w, "release %d\n", i)
				touched = append(touched, i)
			case 13:
				i := pick()
				sz := int(bufs[i].Size())
				off := r.IntN(sz + 3)
				n := r.IntN(max(1, sz-off) + 3)
				if r.IntN(3) == 0 {
					n = r.IntN(80)
				}
				v, ok := bufs[i].PullUp(off, n)
				fmt.Fprintf(w, "pullup %d %d %d\n", i, off, n)
				fmt.Fprintf(w, "r %t %d %s\n", ok, v.Size(), sha16(v.AsSlice()))
				touched = append(touched, i)
			case 14:
				i := pick()
				sz := int(bufs[i].Size())
				off := r.IntN(sz + 3)
				n := r.IntN(sz + 3)
				p := make([]byte, n)
				got, err := bufs[i].ReadAt(p, int64(off))
				fmt.Fprintf(w, "readat %d %d %d\n", i, off, n)
				fmt.Fprintf(w, "r %d %t %s\n", got, err == io.EOF, sha16(p[:got]))
			case 15, 16:
				i := pick()
				sz := int(bufs[i].Size())
				var parts []string
				fn := func(v *buffer.View) { parts = append(parts, fmt.Sprintf("%d:%s", v.Size(), sha16(v.AsSlice()))) }
				if k == 15 {
					off := r.IntN(sz + 3)
					n := r.IntN(sz + 3)
					bufs[i].SubApply(off, n, fn)
					fmt.Fprintf(w, "subapply %d %d %d\n", i, off, n)
				} else {
					bufs[i].Apply(fn)
					fmt.Fprintf(w, "apply %d\n", i)
				}
				fmt.Fprintf(w, "r %s\n", strings.Join(parts, " "))
			case 17:
				i := pick()
				off := r.IntN(int(bufs[i].Size()) + 3)
				fmt.Fprintf(w, "checksum %d %d\n", i, off)
				fmt.Fprintf(w, "r %d\n", bufs[i].Checksum(off))
			case 18:
				i := pick()
				n := r.IntN(int(bufs[i].Size()) + 10)
				p := make([]byte, n)
				br := bufs[i].AsBufferReader()
				got, err := br.Read(p)
				fmt.Fprintf(w, "read %d %d\n", i, n)
				fmt.Fprintf(w, "r %d %t %s\n", got, err == io.EOF, sha16(p[:got]))
				touched = append(touched, i)
			case 19:
				i := pick()
				br := bufs[i].AsBufferReader()
				c, err := br.ReadByte()
				res := int(c)
				if err != nil {
					res = -1
				}
				fmt.Fprintf(w, "readbyte %d\n", i)
				fmt.Fprintf(w, "r %d\n", res)
				touched = append(touched, i)
			case 20:
				i := pick()
				count := int64(randSize(r))
				if r.IntN(5) == 0 {
					count += buffer.MaxChunkSize
				}
				n := int(count) + r.IntN(100)
				off, src := dataSlice(r, data, n)
				got, err := bufs[i].WriteFromReader(bytes.NewReader(src), count)
				if err != nil {
					panic(err)
				}
				fmt.Fprintf(w, "writefrom %d %d %d %d\n", i, count, off, n)
				fmt.Fprintf(w, "r %d\n", got)
				touched = append(touched, i)
			case 21:
				i := pick()
				count := int64(r.IntN(int(bufs[i].Size()) + 10))
				var out bytes.Buffer
				got, err := bufs[i].ReadToWriter(&out, count)
				if err != nil {
					panic(err)
				}
				fmt.Fprintf(w, "readto %d %d\n", i, count)
				fmt.Fprintf(w, "r %d %s\n", got, sha16(out.Bytes()))
				touched = append(touched, i)
			case 22:
				i := pick()
				l := bufs[i].AsViewList()
				nv := l.Len()
				if nv == 0 {
					continue
				}
				kv := r.IntN(nv)
				v := l.Front()
				for range kv {
					v = v.Next()
				}
				off := r.IntN(v.Size() + 1)
				n := r.IntN(v.Size() - off + 20)
				doff, src := dataSlice(r, data, n)
				got, _ := v.WriteAt(src, off)
				fmt.Fprintf(w, "writeat %d %d %d %d %d\n", i, kv, off, doff, n)
				fmt.Fprintf(w, "r %d\n", got)
				touched = append(touched, i)
			}
			if op%10 == 9 {
				touched = []int{0, 1, 2, 3}
			}
			for _, i := range touched {
				bufferState(w, i, &bufs[i])
			}
		}
		for i := range bufs {
			bufs[i].Release()
		}
	}
}

// viewState writes "= <read> <write> <cap> <refs> <sha16>" for v, then
// "c <read> <write> <cap> <refs> <sha16>" for the live clone, if any.
func viewState(w *bufio.Writer, v, c *buffer.View) {
	r, wr, cp, refs := viewFields(v)
	fmt.Fprintf(w, "= %d %d %d %d %s\n", r, wr, cp, refs, sha16(v.AsSlice()))
	if c != nil {
		r, wr, cp, refs := viewFields(c)
		fmt.Fprintf(w, "c %d %d %d %d %s\n", r, wr, cp, refs, sha16(c.AsSlice()))
	}
}

// viewTrace runs operations on one View and an optional clone of it.
//
//	new <cap> | newsize <n> | newdata <off> <n>
//	write <off> <n>                   r <n>
//	writeat <off> <doff> <n>          r <n>
//	read <n>                          r <n> <eof> <sha16>
//	readbyte                          r <byte|-1>
//	readat <off> <n>                  r <n> <sha16>
//	trim <n> | grow <n> | caplen <n> | reset | clone | unclone
//	readfrom <off> <n>                r <n>
//	writeto                           r <n> <sha16>
func viewTrace(w *bufio.Writer, data []byte) {
	r := rand.New(rand.NewPCG(14, 15))
	for round := 0; round < 30; round++ {
		var v, c *buffer.View
		switch r.IntN(3) {
		case 0:
			n := randSize(r)
			v = buffer.NewView(n)
			fmt.Fprintf(w, "new %d\n", n)
		case 1:
			n := randSize(r)
			v = buffer.NewViewSize(n)
			fmt.Fprintf(w, "newsize %d\n", n)
		default:
			n := randSize(r)
			off, src := dataSlice(r, data, n)
			v = buffer.NewViewWithData(src)
			fmt.Fprintf(w, "newdata %d %d\n", off, n)
		}
		viewState(w, v, c)
		for op := 0; op < 60; op++ {
			sz := v.Size()
			switch r.IntN(14) {
			case 0:
				n := r.IntN(3000)
				off, src := dataSlice(r, data, n)
				got, _ := v.Write(src)
				fmt.Fprintf(w, "write %d %d\nr %d\n", off, n, got)
			case 1:
				off := r.IntN(sz + 1)
				n := r.IntN(sz - off + 30)
				doff, src := dataSlice(r, data, n)
				got, _ := v.WriteAt(src, off)
				fmt.Fprintf(w, "writeat %d %d %d\nr %d\n", off, doff, n, got)
			case 2:
				n := r.IntN(sz + 10)
				p := make([]byte, n)
				got, err := v.Read(p)
				fmt.Fprintf(w, "read %d\nr %d %t %s\n", n, got, err == io.EOF, sha16(p[:got]))
			case 3:
				b, err := v.ReadByte()
				res := int(b)
				if err != nil {
					res = -1
				}
				fmt.Fprintf(w, "readbyte\nr %d\n", res)
			case 4:
				off := r.IntN(sz + 1)
				n := r.IntN(sz + 10)
				p := make([]byte, n)
				got, _ := v.ReadAt(p, off)
				fmt.Fprintf(w, "readat %d %d\nr %d %s\n", off, n, got, sha16(p[:got]))
			case 5:
				n := r.IntN(sz + 1)
				v.TrimFront(n)
				fmt.Fprintf(w, "trim %d\n", n)
			case 6:
				n := r.IntN(1000)
				v.Grow(n)
				fmt.Fprintf(w, "grow %d\n", n)
			case 7:
				n := r.IntN(sz + 20)
				v.CapLength(n)
				fmt.Fprintf(w, "caplen %d\n", n)
			case 8:
				if r.IntN(4) != 0 {
					continue
				}
				v.Reset()
				fmt.Fprintf(w, "reset\n")
			case 9, 10:
				if c != nil {
					c.Release()
				}
				c = v.Clone()
				fmt.Fprintf(w, "clone\n")
			case 11:
				if c == nil {
					continue
				}
				c.Release()
				c = nil
				fmt.Fprintf(w, "unclone\n")
			case 12:
				n := r.IntN(2500)
				off, src := dataSlice(r, data, n)
				got, err := v.ReadFrom(bytes.NewReader(src))
				if err != nil {
					panic(err)
				}
				fmt.Fprintf(w, "readfrom %d %d\nr %d\n", off, n, got)
			case 13:
				var out bytes.Buffer
				got, err := v.WriteTo(&out)
				if err != nil {
					panic(err)
				}
				fmt.Fprintf(w, "writeto\nr %d %s\n", got, sha16(out.Bytes()))
			}
			viewState(w, v, c)
		}
		if c != nil {
			c.Release()
		}
		v.Release()
	}
}
