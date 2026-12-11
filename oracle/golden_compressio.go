package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"z.gfire.dev/gvx/pkg/compressio"
)

func init() { registerGolden("compressio", goldenCompressio) }

// stateLine is the repeated text in stateData.
const stateLine = "lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do\n"

// stateData returns n bytes of 64-byte lines: every fourth line is
// pseudo-random, the rest repeat stateLine. The C# tests and benchmarks use
// the same generator (StateData.Fill).
func stateData(n int, seed uint64) []byte {
	b := make([]byte, n)
	x := seed*0x9E3779B97F4A7C15 + 1
	for i := range b {
		if (i>>6)%4 == 0 {
			x = x*6364136223846793005 + 1442695040888963407
			b[i] = byte(x >> 56)
		} else {
			b[i] = stateLine[i&63]
		}
	}
	return b
}

// compressioCase is one stream. kind is "c" for compressio.Writer and "s"
// for compressio.SimpleWriter.
type compressioCase struct {
	name   string
	kind   string
	chunk  uint32
	key    []byte
	level  int
	seed   uint64
	n      int
	writes []int // write sizes, cycled
	reads  []int // read sizes, cycled
}

var compressioKey32 = patternBytes(32, 77)

func ints(s ...int) []int { return s }

func compressioCases() []compressioCase {
	k1 := []byte("k")
	k32 := compressioKey32
	return []compressioCase{
		{"c-empty", "c", 4096, nil, 1, 1, 0, ints(4096), ints(100)},
		{"c-empty-key", "c", 4096, k32, 1, 1, 0, ints(4096), ints(100)},
		{"c-one", "c", 4096, nil, 1, 2, 1, ints(1), ints(100)},
		{"c-chunk1", "c", 1, k1, 1, 3, 700, ints(13), ints(1, 5, 64)},
		{"c-chunk100", "c", 100, nil, 1, 4, 3017, ints(1, 99, 300), ints(7, 300)},
		{"c-512-exact", "c", 512, k32, 1, 5, 4 * 512, ints(512), ints(512)},
		{"c-512-minus", "c", 512, k32, 1, 6, 4*512 - 1, ints(4*512 - 1), ints(511, 513)},
		{"c-4096", "c", 4096, nil, 1, 7, 50000, ints(4096), ints(1000)},
		{"c-4096-key", "c", 4096, k32, 1, 8, 50000, ints(3, 70000), ints(4096, 1, 9000)},
		{"c-4096-k1", "c", 4096, k1, 1, 9, 12345, ints(100), ints(100000)},
		{"c-level0", "c", 4096, k32, 0, 10, 20000, ints(5000), ints(1000)},
		{"c-level-1", "c", 4096, nil, -1, 11, 20000, ints(5000), ints(1000)},
		{"c-level-2", "c", 4096, k32, -2, 12, 20000, ints(5000), ints(1000)},
		{"c-level9", "c", 4096, nil, 9, 13, 20000, ints(5000), ints(1000)},
		{"c-level6", "c", 65536, k32, 6, 14, 200000, ints(65536), ints(65536, 10)},
		{"c-1m", "c", 1 << 20, k32, 1, 15, 300000, ints(1 << 20), ints(1 << 20)},
		{"s-nokey", "s", 4096, nil, 0, 20, 30000, ints(7, 5000), ints(1, 300000, 100)},
		{"s-nokey-big", "s", 4096, nil, 0, 21, 300000, ints(300000), ints(100, 262144, 300000)},
		{"s-chunk16", "s", 16, k1, 0, 22, 500, ints(1, 16, 3, 40), ints(1, 7, 100)},
		{"s-chunk100", "s", 100, k32, 0, 23, 3000, ints(100, 99, 101, 250), ints(33, 1000)},
		{"s-4096", "s", 4096, k32, 0, 24, 30000, ints(4096), ints(4096)},
		{"s-4096-mixed", "s", 4096, k32, 0, 25, 30000, ints(10, 5000, 4086, 4097), ints(1000, 5000)},
		{"s-empty", "s", 4096, k32, 0, 26, 0, ints(1), ints(10)},
		{"s-large", "s", 4096, k32, 0, 27, 1200000, ints(1200000, 50), ints(1<<20, 4096)},
		{"s-1m", "s", 1 << 20, k32, 0, 28, 1100000, ints(1 << 20), ints(1 << 20)},
	}
}

// compressioWrite builds the stream of c.
func compressioWrite(c compressioCase, data []byte) []byte {
	var out bytes.Buffer
	var w io.WriteCloser
	if c.kind == "c" {
		cw, err := compressio.NewWriter(&out, c.key, c.chunk, c.level)
		if err != nil {
			panic(err)
		}
		w = cw
	} else {
		w = compressio.NewSimpleWriter(&out, c.key, c.chunk)
	}
	for off, i := 0, 0; off < len(data); i++ {
		n := min(c.writes[i%len(c.writes)], len(data)-off)
		if m, err := w.Write(data[off : off+n]); err != nil || m != n {
			panic(fmt.Sprintf("%s: write %d of %d: %v", c.name, m, n, err))
		}
		off += n
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	return out.Bytes()
}

// verifier is the Verify method that both readers have.
type verifier interface {
	io.ReadCloser
	Verify() error
}

func compressioReader(kind string, stream []byte, key []byte) (verifier, error) {
	src := io.NopCloser(bytes.NewReader(stream))
	if kind == "c" {
		return compressio.NewReader(src, key)
	}
	return compressio.NewSimpleReader(src, key), nil
}

// readTrace reads r with the cycled read sizes until an error and returns
// the results as tokens: "<n>" for (n, nil), "<n>!" for (n, io.EOF), and
// "<n>?" for (n, other error), plus the data and the last error.
func readTrace(r io.Reader, sizes []int, maxCalls int) (tokens []string, data []byte, err error) {
	for i := 0; i < maxCalls; i++ {
		p := make([]byte, sizes[i%len(sizes)])
		n, rerr := r.Read(p)
		data = append(data, p[:n]...)
		switch {
		case rerr == nil:
			tokens = append(tokens, strconv.Itoa(n))
		case rerr == io.EOF:
			tokens = append(tokens, strconv.Itoa(n)+"!")
			return tokens, data, rerr
		default:
			tokens = append(tokens, strconv.Itoa(n)+"?")
			return tokens, data, rerr
		}
	}
	return tokens, data, nil
}

func errText(err error) string {
	if err == nil {
		return "-"
	}
	return err.Error()
}

func writeStream(dir, name string, b []byte) (string, error) {
	if len(b) < 256<<10 {
		file := name + ".bin"
		return file, os.WriteFile(filepath.Join(dir, file), b, 0o644)
	}
	file := name + ".bin.gz"
	var gz bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&gz, gzip.BestCompression)
	zw.Write(b)
	zw.Close()
	return file, os.WriteFile(filepath.Join(dir, file), gz.Bytes(), 0o644)
}

func keyText(k []byte) string {
	if len(k) == 0 {
		return "-"
	}
	return hex.EncodeToString(k)
}

func joinInts(s []int) string {
	parts := make([]string, len(s))
	for i, v := range s {
		parts[i] = strconv.Itoa(v)
	}
	return strings.Join(parts, ",")
}

// goldenCompressio writes:
//
// streams.txt, one stream per line, tab separated:
//
//	<name> <kind> <chunk> <key> <level> <seed> <len> <writes> <reads> <read tokens> <file>
//
// errors.txt, one damaged stream per line, tab separated:
//
//	<name> <base case> <kind> <key> <ops> <max reads> <reads> <read tokens> <error> <verify error>
//
// See damaged for the ops. Read tokens are "*" when only the error text is
// stable, and "new" when NewReader failed.
//
// writer_errors.txt: <name> <chunk> <level> <len> <error> <hex of output>.
func goldenCompressio(dir string) error {
	streams := map[string][]byte{}
	if err := createText(filepath.Join(dir, "streams.txt"), func(w *bufio.Writer) {
		for _, c := range compressioCases() {
			data := stateData(c.n, c.seed)
			// compress/flate is deterministic, so the worker count must not
			// change the stream.
			prev := runtime.GOMAXPROCS(1)
			s1 := compressioWrite(c, data)
			runtime.GOMAXPROCS(4)
			s2 := compressioWrite(c, data)
			runtime.GOMAXPROCS(prev)
			if !bytes.Equal(s1, s2) {
				panic(c.name + ": stream depends on GOMAXPROCS")
			}
			streams[c.name] = s1
			r, err := compressioReader(c.kind, s1, c.key)
			if err != nil {
				panic(err)
			}
			tokens, got, rerr := readTrace(r, c.reads, 1<<20)
			if rerr != io.EOF || !bytes.Equal(got, data) {
				panic(fmt.Sprintf("%s: read back failed: %v", c.name, rerr))
			}
			if err := r.Verify(); err != nil {
				panic(err)
			}
			file, err := writeStream(dir, c.name, s1)
			if err != nil {
				panic(err)
			}
			fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%d\t%d\t%d\t%s\t%s\t%s\t%s\n", c.name, c.kind, c.chunk, keyText(c.key), c.level, c.seed, c.n,
				joinInts(c.writes), joinInts(c.reads), strings.Join(tokens, ","), file)
		}
	}); err != nil {
		return err
	}
	if err := createText(filepath.Join(dir, "errors.txt"), func(w *bufio.Writer) {
		for _, e := range compressioDamaged(streams) {
			var tokens []string
			var rerr, verr error
			stream := applyOps(streams[e.base], e.ops)
			r, err := compressioReader(e.kind, stream, e.key)
			if err != nil {
				rerr = err
				tokens = []string{"new"}
			} else {
				tokens, _, rerr = readTrace(r, e.reads, e.maxCalls)
				verr = r.Verify()
				// Without hashes, the error may surface earlier or later
				// depending on read-ahead; only the error text is stable.
				if !e.stable {
					tokens = []string{"*"}
				}
			}
			ops := strings.Join(e.ops, ",")
			if ops == "" {
				ops = "-"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\t%s\n", e.name, e.base, e.kind, keyText(e.key), ops,
				e.maxCalls, joinInts(e.reads), strings.Join(tokens, ","), errText(rerr), errText(verr))
		}
	}); err != nil {
		return err
	}
	return createText(filepath.Join(dir, "writer_errors.txt"), func(w *bufio.Writer) {
		for _, level := range []int{-3, 10} {
			var out bytes.Buffer
			cw, err := compressio.NewWriter(&out, nil, 512, level)
			if err != nil {
				panic(err)
			}
			data := stateData(3000, 40)
			_, werr := cw.Write(data)
			cerr := cw.Close()
			if werr == nil {
				werr = cerr
			}
			fmt.Fprintf(w, "level%d\t512\t%d\t3000\t%s\t%x\n", level, level, errText(werr), out.Bytes())
		}
		// Write and Close after Close.
		var out bytes.Buffer
		cw, _ := compressio.NewWriter(&out, nil, 512, 1)
		cw.Close()
		_, werr := cw.Write([]byte("x"))
		fmt.Fprintf(w, "write-after-close\t512\t1\t1\t%s\t%x\n", errText(werr), out.Bytes())
		fmt.Fprintf(w, "close-after-close\t512\t1\t0\t%s\t%x\n", errText(cw.Close()), out.Bytes())
		sw := compressio.NewSimpleWriter(&out, compressioKey32, 512)
		sw.Close()
		_, werr = sw.Write([]byte("x"))
		fmt.Fprintf(w, "simple-write-after-close\t512\t0\t1\t%s\t-\n", errText(werr))
		fmt.Fprintf(w, "simple-close-after-close\t512\t0\t0\t%s\t-\n", errText(sw.Close()))
	})
}

// damaged is a stream built from the stream of case base by edit ops:
//
//	f<off>:<mask>   xor the byte at off with mask
//	c<n>            cut the stream to n bytes
//	a<hex>          append bytes
//	s<a>:<b>:<c>    swap the ranges [a,b) and [b,c)
type damaged struct {
	name     string
	base     string
	kind     string
	key      []byte
	ops      []string
	reads    []int
	maxCalls int
	stable   bool
}

func applyOps(s []byte, ops []string) []byte {
	s = bytes.Clone(s)
	for _, op := range ops {
		var a, b, c int
		switch op[0] {
		case 'f':
			fmt.Sscanf(op[1:], "%d:%d", &a, &b)
			s[a] ^= byte(b)
		case 'c':
			fmt.Sscanf(op[1:], "%d", &a)
			s = s[:a]
		case 'a':
			x, err := hex.DecodeString(op[1:])
			if err != nil {
				panic(err)
			}
			s = append(s, x...)
		case 's':
			fmt.Sscanf(op[1:], "%d:%d:%d", &a, &b, &c)
			t := append(append(append([]byte{}, s[:a]...), s[b:c]...), s[a:b]...)
			s = append(t, s[c:]...)
		default:
			panic("bad op " + op)
		}
	}
	return s
}

func fl(off, mask int) string { return fmt.Sprintf("f%d:%d", off, mask) }
func cut(n int) string        { return fmt.Sprintf("c%d", n) }
func app(b ...byte) string    { return "a" + hex.EncodeToString(b) }

func compressioDamaged(streams map[string][]byte) []damaged {
	k32 := compressioKey32
	var out []damaged
	add := func(name, base, kind string, key []byte, stable bool, reads int, ops ...string) {
		out = append(out, damaged{name, base, kind, key, ops, []int{reads}, 1 << 16, stable})
	}
	// Keyed compressio stream: 13 chunks of 4096 bytes.
	ck := streams["c-4096-key"]
	co := compressioChunks(ck, true)
	cl := func(i int) int { return co[i+1] - co[i] - 32 - 4 } // compressed length of chunk i
	add("c-hash-flip", "c-4096-key", "c", k32, true, 1000, fl(co[3]+4+cl(3)+5, 1))
	add("c-data-flip", "c-4096-key", "c", k32, true, 1000, fl(co[2]+4+cl(2)/2, 0x10))
	// A wrong length misframes the rest of the stream, so read-ahead may
	// find a source error before the hash error.
	add("c-len-flip", "c-4096-key", "c", k32, false, 1000, fl(co[1]+3, 1))
	add("c-first-hash-flip", "c-4096-key", "c", k32, true, 1000, fl(4+31, 0x80))
	add("c-chunk-size-flip", "c-4096-key", "c", k32, true, 1000, fl(3, 1))
	add("c-wrong-key", "c-4096-key", "c", []byte("other"), true, 1000)
	add("c-swapped", "c-4096-key", "c", k32, true, 1000, fmt.Sprintf("s%d:%d:%d", co[1], co[2], co[3]))
	add("c-cut-boundary", "c-4096-key", "c", k32, true, 1000, cut(co[5]))
	for _, n := range []int{0, 2, 4, 20, co[0] + 2, co[4] + 10, co[4] + 4 + cl(4) + 7, len(ck) - 1} {
		add(fmt.Sprintf("c-cut-%d", n), "c-4096-key", "c", k32, n < co[0], 1000, cut(n))
	}
	add("c-trailing-2", "c-4096-key", "c", k32, false, 1000, app(0, 0))
	add("c-trailing-zero-chunk", "c-4096-key", "c", k32, true, 1000, app(make([]byte, 4+32)...))
	// Unkeyed compressio stream.
	cu := streams["c-4096"]
	uo := compressioChunks(cu, false)
	add("c-bad-block", "c-4096", "c", nil, true, 1000, fl(uo[2]+4, int(cu[uo[2]+4]^0xff))) // reserved block type
	add("c-zero-len", "c-4096", "c", nil, true, 1000, app(0, 0, 0, 0))
	add("c-short-chunk", "c-4096", "c", nil, true, 1000, cut(uo[3]), app(0, 0, 0, 2, cu[uo[3]+4], cu[uo[3]+5]))
	add("c-cut-data", "c-4096", "c", nil, false, 1000, cut(uo[3]+9))
	// Keyed simple stream: chunks of 4096 bytes.
	sk := streams["s-4096"]
	so := simpleChunks(sk)
	add("s-hash-flip", "s-4096", "s", k32, true, 1000, fl(so[2]+4+4096+3, 4))
	add("s-data-flip", "s-4096", "s", k32, true, 1000, fl(so[1]+100, 4))
	add("s-len-flip", "s-4096", "s", k32, true, 1000, fl(so[1]+2, 0x10))
	add("s-wrong-key", "s-4096", "s", []byte("other"), true, 1000)
	add("s-cut-boundary", "s-4096", "s", k32, true, 1000, cut(so[3]))
	for _, n := range []int{1, so[1] + 2, so[1] + 4 + 10, so[2] + 4 + 4096 + 31, len(sk) - 1} {
		add(fmt.Sprintf("s-cut-%d", n), "s-4096", "s", k32, true, 1000, cut(n))
	}
	add("s-trailing", "s-4096", "s", k32, true, 1000, app(1, 2, 3))
	add("s-zero-chunk", "s-4096", "s", k32, true, 1000, cut(so[2]), app(0, 0, 0, 0))
	// Large chunk: data comes before its hash.
	sl := streams["s-large"]
	lo := simpleChunks(sl)
	add("s-large-hash-flip", "s-large", "s", k32, true, 1<<18, fl(lo[1]-1, 1))
	add("s-large-data-flip", "s-large", "s", k32, true, 1<<18, fl(50000, 1))
	add("s-large-cut", "s-large", "s", k32, true, 1<<18, cut(700000))
	add("s-large-cut-hash", "s-large", "s", k32, true, 1<<18, cut(lo[1]-5))
	// Early stops: Verify after reading part of a stream.
	stop := func(name, base, kind string, key []byte, calls, reads int) {
		out = append(out, damaged{name, base, kind, key, nil, []int{reads}, calls, true})
	}
	stop("s-stop-mid-chunk", "s-4096", "s", k32, 1, 1000)
	stop("s-stop-boundary", "s-4096", "s", k32, 1, 4096)
	stop("s-stop-large", "s-large", "s", k32, 2, 1000)
	stop("s-stop-none", "s-4096", "s", k32, 0, 1000)
	stop("c-stop-mid", "c-4096-key", "c", k32, 3, 1000)
	stop("c-stop-boundary", "c-4096-key", "c", k32, 1, 4096)
	stop("c-stop-none", "c-4096-key", "c", k32, 0, 1000)
	stop("c-stop-unkeyed", "c-4096", "c", nil, 1, 1000)
	return out
}

// simpleChunks returns the offsets of the size fields of a keyed simple
// stream, plus the end offset.
func simpleChunks(s []byte) []int {
	var offs []int
	off := 0
	for off < len(s) {
		offs = append(offs, off)
		l := int(uint32(s[off])<<24 | uint32(s[off+1])<<16 | uint32(s[off+2])<<8 | uint32(s[off+3]))
		off += 4 + l + 32
	}
	return append(offs, off)
}

// compressioChunks returns the offsets of the chunk length fields of a
// compressio stream.
func compressioChunks(s []byte, keyed bool) []int {
	off := 4
	if keyed {
		off += 32
	}
	var offs []int
	for off < len(s) {
		offs = append(offs, off)
		l := int(uint32(s[off])<<24 | uint32(s[off+1])<<16 | uint32(s[off+2])<<8 | uint32(s[off+3]))
		off += 4 + l
		if keyed {
			off += 32
		}
	}
	return offs
}
