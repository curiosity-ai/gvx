package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"math/rand/v2"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/bitmap"
	"z.gfire.dev/gvx/pkg/erofs"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/oci"
	"z.gfire.dev/gvx/pkg/tcpip/checksum"
)

// goldenStep writes the golden files of one package into its own directory.
type goldenStep struct {
	name string
	fn   func(dir string) error
}

var goldenSteps []goldenStep

// registerGolden adds a step. Each package's golden_<pkg>.go calls it from
// init, so parallel ports never edit a shared list.
func registerGolden(name string, fn func(dir string) error) {
	goldenSteps = append(goldenSteps, goldenStep{name, fn})
}

func init() {
	registerGolden("checksum", goldenChecksum)
	registerGolden("bitmap", goldenBitmap)
	registerGolden("hostarch", goldenHostarch)
	registerGolden("erofs", goldenErofs)
}

// writeGolden writes every golden file into dir. Outputs are deterministic:
// rerunning on the same .references tree yields identical bytes.
func writeGolden(dir string) error {
	sort.Slice(goldenSteps, func(i, j int) bool { return goldenSteps[i].name < goldenSteps[j].name })
	// GVX_GOLDEN_ONLY=a,b limits a run to some steps while porting.
	only := os.Getenv("GVX_GOLDEN_ONLY")
	for _, s := range goldenSteps {
		if only != "" && !strings.Contains(","+only+",", ","+s.name+",") {
			continue
		}
		d := filepath.Join(dir, s.name)
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
		if err := s.fn(d); err != nil {
			return fmt.Errorf("%s: %w", s.name, err)
		}
	}
	return nil
}

// patternBytes returns n deterministic bytes derived from seed.
func patternBytes(n int, seed uint64) []byte {
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

func createText(p string, fn func(w *bufio.Writer)) error {
	f, err := os.Create(p)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	fn(w)
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// goldenChecksum writes input.bin and vectors.txt.
//
//	c <off> <len> <initial> <result>          checksum.Checksum
//	k <off> <len> <split,...> <result>        checksum.Checksumer over splits
//	m <a> <b> <result>                        checksum.Combine
func goldenChecksum(dir string) error {
	input := patternBytes(70000, 1)
	// Force runs of 0xff bytes so the end-around carry paths run.
	for i := 1000; i < 3000; i++ {
		input[i] = 0xff
	}
	if err := os.WriteFile(filepath.Join(dir, "input.bin"), input, 0o644); err != nil {
		return err
	}
	r := rand.New(rand.NewPCG(2, 3))
	return createText(filepath.Join(dir, "vectors.txt"), func(w *bufio.Writer) {
		lens := []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 1023, 1500, 4096, 9000, 65535, 65536}
		for off := 0; off < 9; off++ {
			for _, n := range lens {
				for _, init := range []uint16{0, 1, 0xffff, 0x1234} {
					fmt.Fprintf(w, "c %d %d %d %d\n", off, n, init, checksum.Checksum(input[off:off+n], init))
				}
			}
		}
		for off := 1000; off < 1010; off++ {
			for _, n := range []int{1, 7, 64, 1999} {
				fmt.Fprintf(w, "c %d %d %d %d\n", off, n, 0xffff, checksum.Checksum(input[off:off+n], 0xffff))
			}
		}
		for i := 0; i < 400; i++ {
			off := r.IntN(1000)
			nsplit := 1 + r.IntN(6)
			var splits []string
			var c checksum.Checksumer
			total := 0
			for j := 0; j < nsplit; j++ {
				n := r.IntN(300)
				if r.IntN(4) == 0 {
					n = r.IntN(4)
				}
				c.Add(input[off+total : off+total+n])
				splits = append(splits, fmt.Sprint(n))
				total += n
			}
			fmt.Fprintf(w, "k %d %d %s %d\n", off, total, strings.Join(splits, ","), c.Checksum())
		}
		for i := 0; i < 200; i++ {
			a, b := uint16(r.Uint32()), uint16(r.Uint32())
			if i < 4 {
				a, b = 0xffff, uint16(i)
			}
			fmt.Fprintf(w, "m %d %d %d\n", a, b, checksum.Combine(a, b))
		}
	})
}

// goldenBitmap writes a deterministic operation trace. Every operation line
// is followed by a state line:
//
//	= <numOnes> <min> <max> <size> <firstZero(q)|-1> <firstOne(q)|-1> <q> <sha256(ToSlice)>
//	e <start> <end> <limit> <indexes...>      ForEach stopping after limit hits
func goldenBitmap(dir string) error {
	r := rand.New(rand.NewPCG(4, 5))
	return createText(filepath.Join(dir, "trace.txt"), func(w *bufio.Writer) {
		for round := 0; round < 40; round++ {
			size := uint32(1 + r.IntN(1000))
			if round%5 == 0 {
				size = uint32(64 * (1 + r.IntN(8)))
			}
			b := bitmap.New(size)
			fmt.Fprintf(w, "new %d\n", size)
			state(w, &b, r)
			for op := 0; op < 120; op++ {
				sz := uint32(b.Size())
				switch k := r.IntN(10); {
				case k < 3:
					i := uint32(r.IntN(int(sz) + 70))
					b.Add(i)
					fmt.Fprintf(w, "add %d\n", i)
				case k < 5:
					i := uint32(r.IntN(int(sz)))
					b.Remove(i)
					fmt.Fprintf(w, "remove %d\n", i)
				case k < 8:
					begin, end := randRange(r, sz)
					if k == 5 {
						b.ClearRange(begin, end)
						fmt.Fprintf(w, "clear %d %d\n", begin, end)
					} else {
						b.FlipRange(begin, end)
						fmt.Fprintf(w, "flip %d %d\n", begin, end)
					}
				case k == 8:
					n := uint32(r.IntN(200))
					if err := b.Grow(n); err != nil {
						panic(err)
					}
					fmt.Fprintf(w, "grow %d\n", n)
				default:
					if r.IntN(6) == 0 {
						b.Reset()
						fmt.Fprintf(w, "reset\n")
					} else {
						c := b.Clone()
						b = c
						fmt.Fprintf(w, "clone\n")
					}
				}
				state(w, &b, r)
				if op%7 == 0 {
					start, end := randRange(r, sz)
					limit := r.IntN(20)
					var got []string
					b.ForEach(start, end, func(i uint32) bool {
						got = append(got, fmt.Sprint(i))
						return len(got) < limit
					})
					fmt.Fprintf(w, "e %d %d %d %s\n", start, end, limit, strings.Join(got, " "))
				}
			}
		}
	})
}

// randRange returns begin < end < size, biased to 64-bit word edges so the
// Go shift-by-64 semantics in flipRange and clearRange are exercised.
// end == size panics upstream (countOnesForBlocks reads block end/64), so the
// trace never uses it; see docs/port/divergences.md.
func randRange(r *rand.Rand, size uint32) (uint32, uint32) {
	begin := uint32(r.IntN(int(size - 1)))
	end := begin + 1 + uint32(r.IntN(int(size-1-begin)))
	if r.IntN(3) == 0 {
		if e := (end + 63) &^ 63; e < size && e > begin {
			end = e
		}
	}
	if r.IntN(4) == 0 {
		begin &^= 63
	}
	return begin, end
}

func state(w *bufio.Writer, b *bitmap.Bitmap, r *rand.Rand) {
	q := uint32(r.IntN(b.Size() + 10))
	fz, err := b.FirstZero(q)
	fzs := fmt.Sprint(fz)
	if err != nil {
		fzs = "-1"
	}
	fo, err := b.FirstOne(q)
	fos := fmt.Sprint(fo)
	if err != nil {
		fos = "-1"
	}
	h := sha256.New()
	for _, v := range b.ToSlice() {
		fmt.Fprintf(h, "%d,", v)
	}
	fmt.Fprintf(w, "= %d %d %d %d %s %s %d %s\n", b.GetNumOnes(), b.Minimum(), b.Maximum(), b.Size(), fzs, fos, q, hex.EncodeToString(h.Sum(nil))[:16])
}

// goldenHostarch writes page arithmetic vectors for amd64 (4 KiB pages).
//
//	p <x> <roundDown> <roundUp> <ok> <offset> <aligned> <pagesUp> <pagesOk> <hugeDown> <hugeUp> <hugeOk>
//	a <start> <length> <end> <ok>
//	r <s1> <e1> <s2> <e2> <overlaps> <superset> <istart> <iend> <canSplit(s2)>
//	t <r><w><x> <string> <effective> <prot>
func goldenHostarch(dir string) error {
	r := rand.New(rand.NewPCG(6, 7))
	interesting := []uint64{0, 1, 4095, 4096, 4097, 1<<21 - 1, 1 << 21, 1<<21 + 1, 1<<63 - 1, 1 << 63, ^uint64(0) - 4096, ^uint64(0) - 4095, ^uint64(0) - 1, ^uint64(0)}
	for i := 0; i < 100; i++ {
		interesting = append(interesting, r.Uint64(), r.Uint64()>>r.IntN(64))
	}
	return createText(filepath.Join(dir, "vectors.txt"), func(w *bufio.Writer) {
		for _, x := range interesting {
			up, ok := hostarch.PageRoundUp(x)
			pg, pok := hostarch.ToPagesRoundUp(x)
			hup, hok := hostarch.HugePageRoundUp(x)
			fmt.Fprintf(w, "p %d %d %d %t %d %t %d %t %d %d %t\n", x, hostarch.PageRoundDown(x), up, ok, hostarch.PageOffset(x), hostarch.IsPageAligned(x), pg, pok, hostarch.HugePageRoundDown(x), hup, hok)
		}
		for i, s := range interesting {
			l := interesting[(i*7+3)%len(interesting)]
			end, ok := hostarch.Addr(s).AddLength(l)
			fmt.Fprintf(w, "a %d %d %d %t\n", s, l, end, ok)
		}
		for i := 0; i < 300; i++ {
			v := [4]uint64{r.Uint64() % 100, r.Uint64() % 100, r.Uint64() % 100, r.Uint64() % 100}
			r1 := hostarch.AddrRange{Start: hostarch.Addr(min(v[0], v[1])), End: hostarch.Addr(max(v[0], v[1]))}
			r2 := hostarch.AddrRange{Start: hostarch.Addr(min(v[2], v[3])), End: hostarch.Addr(max(v[2], v[3]))}
			is := r1.Intersect(r2)
			fmt.Fprintf(w, "r %d %d %d %d %t %t %d %d %t\n", r1.Start, r1.End, r2.Start, r2.End, r1.Overlaps(r2), r1.IsSupersetOf(r2), is.Start, is.End, r1.CanSplitAt(r2.Start))
		}
		for i := 0; i < 300; i++ {
			var ars []hostarch.AddrRange
			for j := r.IntN(5); j > 0; j-- {
				s := hostarch.Addr(r.Uint64() % 1000)
				ars = append(ars, hostarch.AddrRange{Start: s, End: s + hostarch.Addr(r.Uint64()%50*uint64(r.IntN(2)))})
			}
			var seq hostarch.AddrRangeSeq
			if len(ars) == 1 && i%2 == 0 {
				seq = hostarch.AddrRangeSeqOf(ars[0])
			} else {
				seq = hostarch.AddrRangeSeqFromSlice(ars)
			}
			fmt.Fprintf(w, "q %d", len(ars))
			for _, ar := range ars {
				fmt.Fprintf(w, " %d %d", ar.Start, ar.End)
			}
			fmt.Fprintf(w, " : %d %d %s", seq.NumRanges(), seq.NumBytes(), strings.ReplaceAll(seq.String(), " ", "_"))
			for j := r.IntN(6); j >= 0; j-- {
				n := int64(r.IntN(int(seq.NumBytes()) + 5))
				if r.IntN(2) == 0 {
					seq = seq.DropFirst64(n)
					fmt.Fprintf(w, " d%d", n)
				} else {
					seq = seq.TakeFirst64(n)
					fmt.Fprintf(w, " t%d", n)
				}
				fmt.Fprintf(w, "=%d/%d/%s", seq.NumRanges(), seq.NumBytes(), strings.ReplaceAll(seq.String(), " ", "_"))
			}
			fmt.Fprintln(w)
		}
		for bits := 0; bits < 8; bits++ {
			a := hostarch.AccessType{Read: bits&1 != 0, Write: bits&2 != 0, Execute: bits&4 != 0}
			fmt.Fprintf(w, "t %d %s %s %d\n", bits, a, a.Effective(), a.Prot())
		}
	})
}

type tarEntry struct {
	hdr  tar.Header
	data []byte
}

var epoch = time.Unix(1700000000, 0)

func fileEntry(name string, data []byte) tarEntry {
	return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(data)), ModTime: epoch}, data: data}
}

func buildTar(entries []tarEntry) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		h := e.hdr
		h.Format = tar.FormatPAX
		if err := tw.WriteHeader(&h); err != nil {
			return nil, err
		}
		if _, err := tw.Write(e.data); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// erofsEntries mirrors TestCompileRoundTripsEveryEntryType and adds holes,
// a deep tree, and large directories for the binary search in Lookup.
func erofsEntries() []tarEntry {
	const bs = 4096
	long := strings.Repeat("l", 3000)
	longName := strings.Repeat("n", 255)
	e := []tarEntry{
		{hdr: tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: epoch}},
		{hdr: tar.Header{Name: "etc/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: epoch}},
		{hdr: tar.Header{Name: "usr/include/linux/netfilter/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: epoch}},
		fileEntry("etc/empty", nil),
		fileEntry("etc/one", []byte("x")),
		fileEntry("etc/exact", patternBytes(bs, 2)),
		fileEntry("etc/just-over", patternBytes(bs+1, 3)),
		fileEntry("etc/big", patternBytes(3*bs+123, 1)),
		fileEntry("etc/near-full-tail", patternBytes(bs-80, 4)),
		fileEntry("usr/include/linux/netfilter/xt_CONNMARK.h", []byte("upper")),
		fileEntry("usr/include/linux/netfilter/xt_connmark.h", []byte("lower")),
		fileEntry("etc/"+longName, []byte("long name")),
		fileEntry("etc/é世界", []byte("unicode")),
		{hdr: tar.Header{Name: "etc/short-link", Typeflag: tar.TypeSymlink, Linkname: "one", Mode: 0o777, ModTime: epoch}},
		{hdr: tar.Header{Name: "etc/long-link", Typeflag: tar.TypeSymlink, Linkname: long, Mode: 0o777, ModTime: epoch}},
		{hdr: tar.Header{Name: "etc/hard-one", Typeflag: tar.TypeLink, Linkname: "etc/one", ModTime: epoch}},
		{hdr: tar.Header{Name: "etc/null", Typeflag: tar.TypeChar, Mode: 0o666, Devmajor: 1, Devminor: 3, ModTime: epoch}},
		{hdr: tar.Header{Name: "etc/loop0", Typeflag: tar.TypeBlock, Mode: 0o660, Devmajor: 7, Devminor: 0, ModTime: epoch}},
		{hdr: tar.Header{Name: "etc/bigdev", Typeflag: tar.TypeChar, Mode: 0o600, Devmajor: 4095, Devminor: 1048575, ModTime: epoch}},
		{hdr: tar.Header{Name: "etc/fifo", Typeflag: tar.TypeFifo, Mode: 0o600, ModTime: epoch}},
		{hdr: tar.Header{Name: "etc/setuid", Typeflag: tar.TypeReg, Mode: 0o4755, Uid: 1000, Gid: 2000, Size: 2, ModTime: epoch}, data: []byte("su")},
		{hdr: tar.Header{Name: "etc/bigids", Typeflag: tar.TypeReg, Mode: 0o644, Uid: 100000, Gid: 200000, Size: 1, ModTime: time.Unix(1700000000, 123456789)}, data: []byte("i")},
		{hdr: tar.Header{Name: "etc/ping", Typeflag: tar.TypeReg, Mode: 0o755, Size: 1, ModTime: epoch,
			PAXRecords: map[string]string{
				"SCHILY.xattr.security.capability": "\x01\x00\x00\x02",
				"SCHILY.xattr.user.comment":        "hi",
				"SCHILY.xattr.trusted.overlay.x":   strings.Repeat("v", 300),
			}}, data: []byte("p")},
	}
	for _, name := range []string{"!bang", "#hash", "+plus", "-minus", " space"} {
		e = append(e, fileEntry("etc/"+name, []byte(name)))
	}
	for i := range 1500 {
		e = append(e, fileEntry(fmt.Sprintf("etc/many/file-%04d", i), []byte("v")))
	}
	for i := range 40 {
		e = append(e, fileEntry(fmt.Sprintf("deep/%s/leaf", strings.Repeat("d/", i%12)+fmt.Sprint(i)), patternBytes(i*37, uint64(100+i))))
	}
	sparse := make([]byte, 1<<20)
	copy(sparse[3*bs:], patternBytes(bs, 7))
	copy(sparse[len(sparse)-100:], patternBytes(100, 8))
	e = append(e, fileEntry("sparse", sparse), fileEntry("zeros", make([]byte, 256<<10)), fileEntry("large", patternBytes(40<<10+777, 11)))
	return e
}

// goldenErofs compiles erofsEntries with the real Go compiler, then walks the
// image with pkg/erofs and records everything the reader exposes.
func goldenErofs(dir string) error {
	tarBytes, err := buildTar(erofsEntries())
	if err != nil {
		return err
	}
	imgPath := filepath.Join(dir, "test.img")
	f, err := os.Create(imgPath)
	if err != nil {
		return err
	}
	if _, err := oci.CompileTarToEROFS(bytes.NewReader(tarBytes), f); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := goldenSuperBlocks(dir, imgPath); err != nil {
		return err
	}
	f, err = os.Open(imgPath)
	if err != nil {
		return err
	}
	img, err := erofs.OpenImage(f)
	if err != nil {
		return err
	}
	defer img.Close()
	return createText(filepath.Join(dir, "dump.txt"), func(w *bufio.Writer) {
		sb := img.SuperBlock()
		fmt.Fprintf(w, "S %d %d %d %d %d\n", sb.BlockSizeBits, sb.RootNid, sb.Inodes, sb.Blocks, sb.MetaBlockAddr)
		dumpTree(w, img, img.RootNid(), "/")
		// Negative lookups and type errors.
		root, _ := img.Inode(img.RootNid())
		etcNid, _ := root.Lookup("etc")
		etc, _ := img.Inode(etcNid)
		for _, name := range []string{"", "a", "zzzz", "!", "many0", "one\x00", "ONE", strings.Repeat("n", 256)} {
			_, err := etc.Lookup(name)
			fmt.Fprintf(w, "L /etc %q %s\n", name, errName(err))
		}
		oneNid, _ := etc.Lookup("one")
		one, _ := img.Inode(oneNid)
		_, err := one.Lookup("x")
		fmt.Fprintf(w, "L /etc/one %q %s\n", "x", errName(err))
		_, err = one.Readlink()
		fmt.Fprintf(w, "R /etc/one %s\n", errName(err))
		for _, nid := range []uint64{1, 3, 1 << 40} {
			_, err := img.Inode(nid)
			fmt.Fprintf(w, "I %d %s\n", nid, errName(err))
		}
	})
}

func errName(err error) string {
	switch err {
	case nil:
		return "ok"
	case linuxerr.ENOENT:
		return "ENOENT"
	case linuxerr.ENOTDIR:
		return "ENOTDIR"
	case linuxerr.EINVAL:
		return "EINVAL"
	case linuxerr.EFAULT:
		return "EFAULT"
	case linuxerr.EUCLEAN:
		return "EUCLEAN"
	case linuxerr.ENOTSUP:
		return "EOPNOTSUPP"
	}
	return "other:" + err.Error()
}

// dumpTree emits, per path in sorted order:
//
//	N <path> <nid> <mode> <uid> <gid> <nlink> <size> <mtime> <mtimeNsec> <layout> <dataLayout>
//	X <path> <name> <hex value>
//	D <path> <name> <type> <nid>                 one per IterDirents entry, in order
//	K <path> <target hex>                        symlink target
//	V <path> <major> <minor>                     device numbers
//	E <path> <off> <len> <imageOff> <mapped> <inline>   extents from MapBlocks
//	C <path> <sha256>                            file content
func dumpTree(w *bufio.Writer, img *erofs.Image, nid uint64, p string) {
	ino, err := img.Inode(nid)
	if err != nil {
		fmt.Fprintf(w, "!inode %s %v\n", p, err)
		return
	}
	fmt.Fprintf(w, "N %s %d %o %d %d %d %d %d %d %d %d\n", p, nid, ino.Mode(), ino.UID(), ino.GID(), ino.Nlink(), ino.Size(), ino.Mtime(), ino.MtimeNsec(), ino.Layout(), ino.DataLayout())
	names, err := ino.ListXattrs()
	if err != nil {
		fmt.Fprintf(w, "!xattr %s %v\n", p, err)
	}
	for _, n := range names {
		v, err := ino.GetXattr(n)
		if err != nil {
			fmt.Fprintf(w, "!getxattr %s %v\n", p, err)
		}
		fmt.Fprintf(w, "X %s %s %s\n", p, n, hex.EncodeToString(v))
	}
	switch {
	case ino.IsDir():
		type child struct {
			name string
			nid  uint64
		}
		var kids []child
		err := ino.IterDirents(func(name string, typ uint8, cnid uint64) error {
			fmt.Fprintf(w, "D %s %s %d %d\n", p, hex.EncodeToString([]byte(name)), typ, cnid)
			if name != "." && name != ".." {
				kids = append(kids, child{name, cnid})
			}
			return nil
		})
		if err != nil {
			fmt.Fprintf(w, "!iter %s %v\n", p, err)
		}
		sort.Slice(kids, func(i, j int) bool { return kids[i].name < kids[j].name })
		for _, k := range kids {
			got, err := ino.Lookup(k.name)
			if err != nil || got != k.nid {
				fmt.Fprintf(w, "!lookup %s %s %d %v\n", p, k.name, got, err)
			}
			dumpTree(w, img, k.nid, path.Join(p, k.name))
		}
	case ino.IsSymlink():
		t, err := ino.Readlink()
		if err != nil {
			fmt.Fprintf(w, "!readlink %s %v\n", p, err)
		}
		fmt.Fprintf(w, "K %s %s\n", p, hex.EncodeToString([]byte(t)))
	case ino.IsCharDev() || ino.IsBlockDev():
		maj, min := ino.Rdev()
		fmt.Fprintf(w, "V %s %d %d\n", p, maj, min)
	case ino.IsRegular():
		h := sha256.New()
		for off := uint64(0); off < ino.Size(); {
			e, err := ino.MapBlocks(off)
			if err != nil {
				fmt.Fprintf(w, "!map %s %d %v\n", p, off, err)
				break
			}
			fmt.Fprintf(w, "E %s %d %d %d %t %t\n", p, e.Off, e.Length, e.ImageOff, e.Mapped, e.Inline)
			end := min(e.Off+e.Length, ino.Size())
			if e.Mapped {
				b, err := img.BytesAt(e.ImageOff+(off-e.Off), end-off)
				if err != nil {
					fmt.Fprintf(w, "!bytes %s %v\n", p, err)
					break
				}
				h.Write(b)
			} else {
				h.Write(make([]byte, end-off))
			}
			off = end
		}
		fmt.Fprintf(w, "C %s %s\n", p, hex.EncodeToString(h.Sum(nil)))
	}
}

// goldenSuperBlocks derives first-block variants of the compiled image and
// records whether the Go reader accepts each one:
//
//	B <file> ok|<error text>
func goldenSuperBlocks(dir, imgPath string) error {
	full, err := os.ReadFile(imgPath)
	if err != nil {
		return err
	}
	const bs = 4096
	const off = erofs.SuperBlockOffset
	base := append([]byte(nil), full[:bs]...)
	le := binary.LittleEndian
	withCsum := func(b []byte) []byte {
		b = append([]byte(nil), b...)
		le.PutUint32(b[off+8:], le.Uint32(b[off+8:])|erofs.FeatureCompatSuperBlockChecksum)
		le.PutUint32(b[off+4:], 0)
		tab := crc32.MakeTable(crc32.Castagnoli)
		// The kernel seeds with ~0 and stores the raw register (no final xor).
		le.PutUint32(b[off+4:], ^crc32.Checksum(b[off:bs], tab))
		return b
	}
	variants := []struct {
		name string
		data []byte
	}{
		{"plain", base},
		{"csum-good", withCsum(base)},
		{"csum-bad", func() []byte { b := withCsum(base); b[bs-1] ^= 1; return b }()},
		{"csum-badfield", func() []byte { b := withCsum(base); b[off+4] ^= 0x80; return b }()},
		{"bad-magic", func() []byte { b := append([]byte(nil), base...); b[off] ^= 1; return b }()},
		{"bad-bits-low", func() []byte { b := append([]byte(nil), base...); b[off+12] = 9; return b }()},
		{"bad-bits-high", func() []byte { b := append([]byte(nil), base...); b[off+12] = 17; return b }()},
		{"bad-incompat", func() []byte { b := append([]byte(nil), base...); le.PutUint32(b[off+80:], 0x2); return b }()},
		{"truncated", base[:off+100]},
	}
	return createText(filepath.Join(dir, "superblock.txt"), func(w *bufio.Writer) {
		for _, v := range variants {
			p := filepath.Join(dir, "sb-"+v.name+".bin")
			if err := os.WriteFile(p, v.data, 0o644); err != nil {
				panic(err)
			}
			f, err := os.Open(p)
			if err != nil {
				panic(err)
			}
			img, err := erofs.OpenImage(f)
			if err != nil {
				f.Close()
				fmt.Fprintf(w, "B %s %s\n", v.name, err)
				continue
			}
			img.Close()
			fmt.Fprintf(w, "B %s ok\n", v.name)
		}
	})
}
