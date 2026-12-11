package main

// Golden data for the pkg/oci layer compiler. Every case compiles one input
// with the real Go compiler and records the stats or the error:
//
//	case <name> <block size> <limits>
//	ok <sha256> <block size> <total bytes> <total blocks> <inodes> <opaque> <whiteouts>
//	err <limit 0|1> <hex of the error text>
//
// <limits> is "-" for zero CompileOptions.Limits, or "D:" followed by
// key=value overrides of DefaultLimits (L layer, E entry, N entries,
// Z zstd window, J json). <opaque> and <whiteouts> are comma-separated hex
// paths, or "-". The compiler input of case <name> is in/<name>.gz, stored
// gzip-compressed so the golden data stays small; the C# test gunzips it.

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"

	"z.gfire.dev/gvx/pkg/oci"
)

func init() { registerGolden("oci", goldenOCI) }

type ociCase struct {
	name   string
	input  []byte
	bs     int
	limits string
}

// memImage is an in-memory oci.ImageFile.
type memImage struct{ buf []byte }

func (m *memImage) WriteAt(p []byte, off int64) (int, error) {
	if end := int(off) + len(p); end > len(m.buf) {
		m.buf = append(m.buf, make([]byte, end-len(m.buf))...)
	}
	copy(m.buf[off:], p)
	return len(p), nil
}

func (m *memImage) ReadAt(p []byte, off int64) (int, error) {
	if int(off) >= len(m.buf) {
		return 0, errEOF
	}
	n := copy(p, m.buf[off:])
	if n < len(p) {
		return n, errEOF
	}
	return n, nil
}

var errEOF = io.EOF

func parseLimits(spec string) (oci.Limits, error) {
	if spec == "-" {
		return oci.Limits{}, nil
	}
	lim := oci.DefaultLimits()
	body, ok := strings.CutPrefix(spec, "D:")
	if !ok {
		return lim, fmt.Errorf("bad limits %q", spec)
	}
	for _, kv := range strings.Split(body, ",") {
		k, v, _ := strings.Cut(kv, "=")
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return lim, err
		}
		switch k {
		case "L":
			lim.MaxLayerBytes = n
		case "E":
			lim.MaxEntryBytes = n
		case "N":
			lim.MaxEntries = n
		case "Z":
			lim.MaxZstdWindowBytes = uint64(n)
		case "J":
			lim.MaxJSONBytes = n
		default:
			return lim, fmt.Errorf("bad limit key %q", k)
		}
	}
	return lim, nil
}

func hexList(xs []string) string {
	if len(xs) == 0 {
		return "-"
	}
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = hex.EncodeToString([]byte(x))
	}
	return strings.Join(out, ",")
}

func gzipStore(b []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(b); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func goldenOCI(dir string) error {
	cases, err := ociCases()
	if err != nil {
		return err
	}
	in := filepath.Join(dir, "in")
	if err := os.MkdirAll(in, 0o755); err != nil {
		return err
	}
	seen := make(map[string]bool)
	var lines []string
	for _, c := range cases {
		if seen[c.name] {
			return fmt.Errorf("duplicate case %q", c.name)
		}
		seen[c.name] = true
		stored, err := gzipStore(c.input)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(in, c.name+".gz"), stored, 0o644); err != nil {
			return err
		}
		lim, err := parseLimits(c.limits)
		if err != nil {
			return err
		}
		lines = append(lines, fmt.Sprintf("case %s %d %s", c.name, c.bs, c.limits))
		stats, err := oci.CompileTarToEROFSWithOptions(bytes.NewReader(c.input), &memImage{}, oci.CompileOptions{Limits: lim, BlockSize: c.bs})
		if err != nil {
			limit := 0
			if errors.Is(err, oci.ErrLimitExceeded) {
				limit = 1
			}
			lines = append(lines, fmt.Sprintf("err %d %s", limit, hex.EncodeToString([]byte(err.Error()))))
			continue
		}
		lines = append(lines, fmt.Sprintf("ok %s %d %d %d %d %s %s", stats.SHA256Hex, stats.BlockSize, stats.TotalBytes, stats.TotalBlocks, stats.InodeCount, hexList(stats.OpaqueDirs), hexList(stats.Whiteouts)))
	}
	return createText(filepath.Join(dir, "cases.txt"), func(w *bufio.Writer) {
		for _, l := range lines {
			fmt.Fprintln(w, l)
		}
	})
}

// Helpers mirroring .references/pkg/oci/helpers_test.go.

func dirEnt(name string) tarEntry {
	return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeDir, Mode: 0o755, ModTime: epoch}}
}

func fileEnt(name, data string) tarEntry { return fileEntry(name, []byte(data)) }

func symlinkEnt(name, target string) tarEntry {
	return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: target, Mode: 0o777, ModTime: epoch}}
}

func linkEnt(name, target string) tarEntry {
	return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeLink, Linkname: target, Mode: 0o644, ModTime: epoch}}
}

func deviceEnt(name string, typeflag byte, major, minor int64) tarEntry {
	return tarEntry{hdr: tar.Header{Name: name, Typeflag: typeflag, Devmajor: major, Devminor: minor, Mode: 0o600, ModTime: epoch}}
}

// buildTarFmt writes entries keeping an explicit header Format; others use PAX.
func buildTarFmt(entries ...tarEntry) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		h := e.hdr
		if h.Format == tar.FormatUnknown {
			h.Format = tar.FormatPAX
		}
		if err := tw.WriteHeader(&h); err != nil {
			return nil, fmt.Errorf("write %q: %w", h.Name, err)
		}
		if len(e.data) > 0 {
			if _, err := tw.Write(e.data); err != nil {
				return nil, err
			}
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func gzipOf(raw []byte) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write(raw)
	zw.Close()
	return buf.Bytes()
}

func zstdOf(raw []byte, opts ...zstd.EOption) []byte {
	enc, err := zstd.NewWriter(nil, append([]zstd.EOption{zstd.WithEncoderConcurrency(1)}, opts...)...)
	if err != nil {
		panic(err)
	}
	defer enc.Close()
	return enc.EncodeAll(raw, nil)
}

func zstdStreamOf(raw []byte, window int) []byte {
	var buf bytes.Buffer
	enc, err := zstd.NewWriter(&buf, zstd.WithWindowSize(window), zstd.WithEncoderConcurrency(1))
	if err != nil {
		panic(err)
	}
	enc.Write(raw)
	enc.Close()
	return buf.Bytes()
}

// repeated returns n bytes that repeat a 16 KiB random block, so that they
// are dense but compress well for storage.
func repeated(n int, seed uint64) []byte {
	unit := patternBytes(16<<10, seed)
	b := make([]byte, n)
	for i := 0; i < n; i += len(unit) {
		copy(b[i:], unit)
	}
	return b
}

func paxRecordsOrdered(kv ...string) []byte {
	var out []byte
	for i := 0; i+1 < len(kv); i += 2 {
		body := " " + kv[i] + "=" + kv[i+1] + "\n"
		n := len(body) + 1
		for len(fmt.Sprint(n))+len(body) != n {
			n = len(fmt.Sprint(n)) + len(body)
		}
		out = append(out, fmt.Sprint(n)...)
		out = append(out, body...)
	}
	return out
}

func padBlock(b []byte) []byte {
	return append(append([]byte(nil), b...), make([]byte, (512-len(b)%512)%512)...)
}

func setChecksum(h []byte) {
	copy(h[148:156], "        ")
	sum := 0
	for _, b := range h {
		sum += int(b)
	}
	copy(h[148:156], fmt.Sprintf("%06o\x00 ", sum))
}

// ustarHdr returns one 512-byte ustar header block.
func ustarHdr(name string, typeflag byte, size int64) []byte {
	h := make([]byte, 512)
	copy(h[0:100], name)
	copy(h[100:108], "0000644\x00")
	copy(h[108:116], "0000000\x00")
	copy(h[116:124], "0000000\x00")
	copy(h[124:136], fmt.Sprintf("%011o\x00", size))
	copy(h[136:148], fmt.Sprintf("%011o\x00", epoch.Unix()))
	h[156] = typeflag
	copy(h[257:263], "ustar\x00")
	copy(h[263:265], "00")
	setChecksum(h)
	return h
}

func paxSparse(name string, realSize int64, runs [][2]int64, data []byte) []byte {
	sparseMap := fmt.Sprintf("%d\n", len(runs))
	for _, r := range runs {
		sparseMap += fmt.Sprintf("%d\n%d\n", r[0], r[1])
	}
	section := append(padBlock([]byte(sparseMap)), data...)
	paxData := paxRecordsOrdered("GNU.sparse.major", "1", "GNU.sparse.minor", "0",
		"GNU.sparse.name", name, "GNU.sparse.realsize", fmt.Sprint(realSize))
	var raw []byte
	raw = append(raw, ustarHdr("PaxHeaders/"+name, tar.TypeXHeader, int64(len(paxData)))...)
	raw = append(raw, padBlock(paxData)...)
	raw = append(raw, ustarHdr("GNUSparseFile.0/"+name, tar.TypeReg, int64(len(section)))...)
	raw = append(raw, padBlock(section)...)
	return append(raw, make([]byte, 1024)...)
}

// paxSparse01 builds a PAX 0.1 sparse entry, whose map is a record.
func paxSparse01(name string, realSize int64, runs [][2]int64, data []byte) []byte {
	var m []string
	for _, r := range runs {
		m = append(m, fmt.Sprint(r[0]), fmt.Sprint(r[1]))
	}
	paxData := paxRecordsOrdered("GNU.sparse.major", "0", "GNU.sparse.minor", "1",
		"GNU.sparse.name", name, "GNU.sparse.size", fmt.Sprint(realSize),
		"GNU.sparse.numblocks", fmt.Sprint(len(runs)), "GNU.sparse.map", strings.Join(m, ","))
	var raw []byte
	raw = append(raw, ustarHdr("PaxHeaders/"+name, tar.TypeXHeader, int64(len(paxData)))...)
	raw = append(raw, padBlock(paxData)...)
	raw = append(raw, ustarHdr("GNUSparseFile.0/"+name, tar.TypeReg, int64(len(data)))...)
	raw = append(raw, padBlock(data)...)
	return append(raw, make([]byte, 1024)...)
}

// gnuSparse builds an old GNU sparse entry. More than four runs spill into
// extension blocks.
func gnuSparse(name string, realSize int64, runs [][2]int64, data []byte) []byte {
	h := ustarHdr(name, tar.TypeGNUSparse, int64(len(data)))
	copy(h[257:265], "ustar  \x00")
	put := func(b []byte, rs [][2]int64) {
		for i, r := range rs {
			copy(b[i*24:], fmt.Sprintf("%011o\x00", r[0]))
			copy(b[i*24+12:], fmt.Sprintf("%011o\x00", r[1]))
		}
	}
	first := runs[:min(4, len(runs))]
	put(h[386:], first)
	rest := runs[len(first):]
	if len(rest) > 0 {
		h[482] = 1
	}
	copy(h[483:495], fmt.Sprintf("%011o\x00", realSize))
	setChecksum(h)
	raw := append([]byte(nil), h...)
	for len(rest) > 0 {
		blk := make([]byte, 512)
		chunk := rest[:min(21, len(rest))]
		put(blk, chunk)
		rest = rest[len(chunk):]
		if len(rest) > 0 {
			blk[504] = 1
		}
		raw = append(raw, blk...)
	}
	raw = append(raw, padBlock(data)...)
	return append(raw, make([]byte, 1024)...)
}

func bigXattrs(n, size int) map[string]string {
	records := make(map[string]string, n)
	for i := range n {
		records[fmt.Sprintf("SCHILY.xattr.user.big%d", i)] = strings.Repeat("v", size)
	}
	return records
}

func ociCases() ([]ociCase, error) {
	var cs []ociCase
	var firstErr error
	add := func(name string, bs int, limits string, input []byte) {
		cs = append(cs, ociCase{name: name, input: input, bs: bs, limits: limits})
	}
	tarOf := func(entries ...tarEntry) []byte {
		b, err := buildTarFmt(entries...)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		return b
	}

	// TestCompileRoundTripsEveryEntryType.
	const bs4 = 4096
	every := []tarEntry{
		dirEnt("./"), dirEnt("etc/"), dirEnt("usr/include/linux/netfilter/"),
		fileEnt("etc/empty", ""), fileEnt("etc/one", "x"),
		fileEntry("etc/exact", patternBytes(bs4, 2)),
		fileEntry("etc/just-over", patternBytes(bs4+1, 3)),
		fileEntry("etc/big", patternBytes(3*bs4+123, 1)),
		fileEntry("etc/near-full-tail", patternBytes(bs4-80, 4)),
		fileEnt("usr/include/linux/netfilter/xt_CONNMARK.h", "upper"),
		fileEnt("usr/include/linux/netfilter/xt_connmark.h", "lower"),
		fileEnt("etc/CON", "reserved"), fileEnt("etc/AUX", "reserved"),
		fileEnt("etc/a:b", "colon"), fileEnt("etc/back\\slash", "backslash"),
		fileEnt("etc/"+strings.Repeat("n", 255), "long name"),
		fileEnt("etc/é世界", "unicode"),
		symlinkEnt("etc/short-link", "one"), symlinkEnt("etc/long-link", strings.Repeat("l", 3000)),
		linkEnt("etc/hard-one", "etc/one"), linkEnt("etc/hard-one-b", "./etc/one"),
		deviceEnt("etc/null", tar.TypeChar, 1, 3), deviceEnt("etc/loop0", tar.TypeBlock, 7, 0),
		deviceEnt("etc/bigdev", tar.TypeChar, 4095, 1048575),
		{hdr: tar.Header{Name: "etc/fifo", Typeflag: tar.TypeFifo, Mode: 0o600, ModTime: epoch}},
		{hdr: tar.Header{Name: "etc/setuid", Typeflag: tar.TypeReg, Mode: 0o4755, Uid: 1000, Gid: 2000, Size: 2, ModTime: epoch}, data: []byte("su")},
		{hdr: tar.Header{Name: "etc/mode-zero", Typeflag: tar.TypeReg, Mode: 0, Size: 1, ModTime: epoch}, data: []byte("0")},
		{hdr: tar.Header{Name: "etc/ping", Typeflag: tar.TypeReg, Mode: 0o755, Size: 1, ModTime: epoch,
			PAXRecords: map[string]string{
				"SCHILY.xattr.security.capability":     "\x01\x00\x00\x02",
				"SCHILY.xattr.user.comment":            "hi",
				"SCHILY.xattr.system.posix_acl_access": "acl",
				"SCHILY.xattr.trusted.overlay.opaque":  "y",
				"SCHILY.xattr.other.name":              "o",
			}}, data: []byte("p")},
	}
	for _, name := range []string{"!bang", "#hash", "+plus", "-minus", " space"} {
		every = append(every, fileEnt("etc/"+name, name))
	}
	for i := range 1500 {
		every = append(every, fileEnt(fmt.Sprintf("etc/many/file-%04d", i), "v"))
	}
	add("every-entry-type", 4096, "-", tarOf(every...))

	// TestCompileKeepsObservableTreeIndependentOfEntryOrder.
	add("order-a", 4096, "-", tarOf(dirEnt("d/"), fileEnt("d/!first", "1"), fileEnt("d/.wh..wh..opq", ""), fileEnt("d/.wh.gone", ""), fileEnt("d/zzz", "z")))
	add("order-b", 4096, "-", tarOf(dirEnt("d/"), fileEnt("d/.wh.gone", ""), fileEnt("d/zzz", "z"), fileEnt("d/.wh..wh..opq", ""), fileEnt("d/!first", "1")))

	// TestCompileConvertsWhiteoutsAndOpaqueDirs, plus whiteouts of "." and "..".
	add("whiteouts", 4096, "-", tarOf(
		dirEnt("opq/"), fileEnt("opq/.wh..wh..opq", ""), fileEnt("opq/new", "n"), fileEnt("opq/aaa-first", "a"),
		fileEnt("plain/.wh.removed", ""), fileEnt("plain/.wh..wh.plnk", ""),
		fileEnt("both/keep", "k"), fileEnt("both/.wh.keep", ""),
		fileEnt(".wh.top", ""), fileEnt("deep/a/b/.wh.x", ""), fileEnt("deep/a/b/.wh..wh..opq", ""),
		tarEntry{hdr: tar.Header{Name: "opq2/", Typeflag: tar.TypeDir, Mode: 0o700, ModTime: epoch, PAXRecords: map[string]string{
			"SCHILY.xattr.trusted.overlay.opaque": "y", "SCHILY.xattr.user.k": "v"}}},
		tarEntry{hdr: tar.Header{Name: "notopq/", Typeflag: tar.TypeDir, Mode: 0o700, ModTime: epoch, PAXRecords: map[string]string{
			"SCHILY.xattr.trusted.overlay.opaque": "n"}}},
	))
	add("whiteout-dots", 4096, "-", tarOf(dirEnt("w/"), fileEnt("w/.wh..", ""), fileEnt("w/.wh...", ""), fileEnt("w/f", "f")))
	add("whiteout-empty", 4096, "-", tarOf(fileEnt("w/.wh.", "")))

	// TestCompileStoresLargeSparseFilesAsHoles.
	{
		const size = 5 << 20
		data := make([]byte, size)
		copy(data[3*bs4:], patternBytes(bs4, 7))
		copy(data[size-100:], patternBytes(100, 8))
		mixed := make([]byte, 40*bs4+17)
		copy(mixed[bs4:], patternBytes(3*bs4, 9))
		copy(mixed[30*bs4:], patternBytes(bs4, 10))
		add("sparse-holes", 4096, "-", tarOf(fileEntry("sparse", data), fileEntry("zeros", make([]byte, 1<<20)), fileEntry("mixed", mixed),
			fileEntry("short-zeros", make([]byte, 5*bs4+3))))
	}
	// TestCompileLargeFileKeepsContent.
	add("large-file", 4096, "-", tarOf(fileEntry("big", repeated(9<<20+777, 11))))

	// TestCompileRejectsBadHardlinks.
	add("hardlink-missing", 4096, "-", tarOf(linkEnt("link", "nowhere")))
	add("hardlink-directory", 4096, "-", tarOf(dirEnt("d/"), linkEnt("link", "d")))
	add("hardlink-escape", 4096, "-", tarOf(linkEnt("link", "../x")))

	// TestCompileRejectsUnsafeNames.
	add("name-parent-escape", 4096, "-", tarOf(fileEnt("../evil", "x")))
	add("name-deep-escape", 4096, "-", tarOf(fileEnt("a/../../evil", "x")))
	add("name-long-component", 4096, "-", tarOf(fileEnt(strings.Repeat("x", 256), "x")))
	add("name-safe-forms", 4096, "-", tarOf(fileEnt("/abs/file", "a"), fileEnt("./rel/file", "r"), fileEnt("x/../y", "y")))
	add("name-nul", 4096, "-", tarOf(tarEntry{hdr: tar.Header{Name: "a", Typeflag: tar.TypeReg, Mode: 0o644, ModTime: epoch,
		PAXRecords: map[string]string{"path": "bad\x01name"}}}))
	add("name-root-file", 4096, "-", tarOf(fileEnt(".", "")))
	add("below-non-directory", 4096, "-", tarOf(fileEnt("f", "x"), fileEnt("f/g", "y")))
	add("name-unicode-error", 4096, "-", tarOf(fileEnt("é世/../../\x7f ", "x")))

	// TestCompileRejectsUnencodableInput.
	add("device-major", 4096, "-", tarOf(deviceEnt("d", tar.TypeChar, 4096, 0)))
	add("device-minor", 4096, "-", tarOf(deviceEnt("d", tar.TypeChar, 1, 1<<20)))
	add("symlink-empty", 4096, "-", tarOf(symlinkEnt("l", "")))
	add("symlink-huge", 4096, "-", tarOf(symlinkEnt("l", strings.Repeat("t", 4096))))
	add("uid-negative", 4096, "-", tarOf(tarEntry{hdr: tar.Header{Name: "f", Typeflag: tar.TypeReg, Uid: -1, Mode: 0o644}}))
	add("uid-large", 4096, "-", tarOf(tarEntry{hdr: tar.Header{Name: "f", Typeflag: tar.TypeReg, Uid: 1 << 33, Gid: 7, Mode: 0o644}}))
	add("uid-max", 4096, "-", tarOf(tarEntry{hdr: tar.Header{Name: "f", Typeflag: tar.TypeReg, Uid: 1<<32 - 1, Gid: 1<<32 - 1, Mode: 0o644, ModTime: epoch}}))
	add("xattr-too-big", 4096, "-", tarOf(tarEntry{hdr: tar.Header{Name: "f", Typeflag: tar.TypeReg, Mode: 0o644, PAXRecords: bigXattrs(5, 60000)}}))
	add("xattr-value-too-big", 4096, "-", tarOf(tarEntry{hdr: tar.Header{Name: "f", Typeflag: tar.TypeReg, Mode: 0o644, PAXRecords: bigXattrs(1, 70000)}}))
	add("xattr-name-too-long", 4096, "-", tarOf(tarEntry{hdr: tar.Header{Name: "f", Typeflag: tar.TypeReg, Mode: 0o644, PAXRecords: map[string]string{
		"SCHILY.xattr.user." + strings.Repeat("k", 256): "v"}}}))
	add("xattr-many", 4096, "-", tarOf(tarEntry{hdr: tar.Header{Name: "f", Typeflag: tar.TypeReg, Mode: 0o644, PAXRecords: bigXattrs(3, 2000)}}))
	add("unsupported-type", 4096, "-", tarOf(tarEntry{hdr: tar.Header{Name: "f", Typeflag: 'X', Mode: 0o644, Format: tar.FormatGNU}}))

	// TestCompileRejectsCorruptStreams.
	{
		raw := tarOf(fileEnt("a", strings.Repeat("a", 10000)), fileEnt("b", "b"))
		add("truncated-in-data", 4096, "-", raw[:1000])
		add("truncated-in-header", 4096, "-", raw[:512+10000+512+100])
		add("truncated-at-header", 4096, "-", raw[:len(raw)-1024])
		add("truncated-in-padding", 4096, "-", raw[:512+10000+100])
		add("garbage", 4096, "-", bytes.Repeat([]byte{0xAB}, 2048))
		add("truncated-gzip", 4096, "-", gzipOf(raw)[:100])
		add("truncated-zstd", 4096, "-", zstdOf(raw)[:40])
		add("bad-gzip-body", 4096, "-", append([]byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3}, bytes.Repeat([]byte{0xFF}, 64)...))
		add("xz", 4096, "-", []byte{0xfd, '7', 'z', 'X', 'Z', 0x00, 0, 0, 0, 0})
		add("bzip2", 4096, "-", []byte("BZh91AY&SY\x00\x00"))
		add("empty-input", 4096, "-", nil)
		add("short-input", 4096, "-", []byte{1, 2, 3})
		g := gzipOf(raw)
		badCRC := append([]byte(nil), g...)
		badCRC[len(badCRC)-6] ^= 1
		add("gzip-bad-crc", 4096, "-", badCRC)
		add("gzip-truncated-trailer", 4096, "-", g[:len(g)-3])
		add("gzip-multistream", 4096, "-", append(gzipOf(raw[:5120]), gzipOf(raw[5120:])...))
		add("gzip-trailing-garbage", 4096, "-", append(append([]byte(nil), g...), 1, 2, 3))
		add("gzip-bad-method", 4096, "-", []byte{0x1f, 0x8b, 9, 0, 0, 0, 0, 0, 0, 3, 1, 2})
		add("gzip-header-only", 4096, "-", []byte{0x1f, 0x8b})
		// A member with FEXTRA, FNAME, FCOMMENT, and FHCRC.
		{
			var buf bytes.Buffer
			zw := gzip.NewWriter(&buf)
			zw.Name = "layer.tar"
			zw.Comment = "cé"
			zw.Extra = []byte{'a', 'b', 2, 0, 'x', 'y'}
			zw.Write(raw)
			zw.Close()
			b := buf.Bytes()
			add("gzip-header-fields", 4096, "-", b)
		}
		// Hand-built header with FHCRC set.
		{
			hdr := []byte{0x1f, 0x8b, 8, 2, 0, 0, 0, 0, 0, 3}
			sum := crc32.ChecksumIEEE(hdr)
			body := gzipOf(raw)[10:]
			good := append(append(append([]byte(nil), hdr...), byte(sum), byte(sum>>8)), body...)
			add("gzip-hcrc-good", 4096, "-", good)
			bad := append(append(append([]byte(nil), hdr...), byte(sum)^1, byte(sum>>8)), body...)
			add("gzip-hcrc-bad", 4096, "-", bad)
		}
		// Stored (uncompressed) deflate blocks.
		{
			var buf bytes.Buffer
			zw, _ := gzip.NewWriterLevel(&buf, gzip.NoCompression)
			zw.Write(raw)
			zw.Close()
			add("gzip-stored", 4096, "-", buf.Bytes())
		}
		// Huffman-only and fixed-code deflate.
		{
			var buf bytes.Buffer
			zw, _ := gzip.NewWriterLevel(&buf, gzip.HuffmanOnly)
			zw.Write(raw)
			zw.Close()
			add("gzip-huffman-only", 4096, "-", buf.Bytes())
		}
		// Corrupt bytes at several offsets of a real gzip stream.
		for _, off := range []int{12, 40, 100, 300} {
			b := append([]byte(nil), g...)
			if off < len(b)-8 {
				b[off] ^= 0x55
				add(fmt.Sprintf("gzip-flip-%d", off), 4096, "-", b)
			}
		}
		z := zstdOf(raw)
		add("zstd-multiframe", 4096, "-", append(zstdOf(raw[:5120]), zstdOf(raw[5120:])...))
		add("zstd-skippable", 4096, "-", append([]byte{0x50, 0x2a, 0x4d, 0x18, 3, 0, 0, 0, 9, 9, 9}, z...))
		add("zstd-trailing-garbage", 4096, "-", append(append([]byte(nil), z...), 1, 2, 3, 4, 5, 6, 7, 8))
		add("zstd-magic-only", 4096, "-", z[:4])
	}

	// TestCompileDecompressesGzipAndZstd.
	{
		raw := tarOf(dirEnt("d/"), fileEnt("d/f", strings.Repeat("payload", 1000)))
		add("plain", 4096, "-", raw)
		add("plain-gzip", 4096, "-", gzipOf(raw))
		add("plain-zstd", 4096, "-", zstdOf(raw))
	}

	// TestCompileEnforcesBudgetsOnDecompressionBombs.
	{
		bomb := tarOf(fileEntry("zeros", make([]byte, 48<<20)), fileEntry("tail", patternBytes(256<<10, 1)))
		lim := "D:L=4194304,E=67108864"
		add("bomb-gzip", 4096, lim, gzipOf(bomb))
		zbomb := tarOf(fileEntry("zeros", make([]byte, 48<<20)), fileEntry("tail", repeated(256<<10, 1)))
		add("bomb-zstd", 4096, lim, zstdOf(zbomb))
		add("budget-entry", 4096, "D:L=1073741824,E=2097152", tarOf(fileEntry("big", make([]byte, 3<<20))))
		add("budget-count", 4096, "D:L=1073741824,E=2097152,N=2", tarOf(fileEnt("a", ""), fileEnt("b", ""), fileEnt("c", "")))
		add("budget-layer-exact", 4096, fmt.Sprintf("D:L=%d", 3*512+1024), tarOf(fileEnt("a", "x")))
		add("budget-layer-one-less", 4096, fmt.Sprintf("D:L=%d", 3*512+1023), tarOf(fileEnt("a", "x")))
		add("budget-layer-header", 4096, "D:L=700", tarOf(fileEnt("a", strings.Repeat("x", 100)), fileEnt("b", "y")))
	}

	// TestZstdWindowIsBounded.
	{
		raw := tarOf(fileEnt("f", strings.Repeat("w", 1<<20)))
		add("zstd-window-bounded", 4096, "D:Z=1024", zstdStreamOf(raw, 1<<20))
		add("zstd-window-ok", 4096, "D:Z=1048576", zstdStreamOf(raw, 1<<20))
		add("zstd-window-odd", 4096, "D:Z=1000000", zstdStreamOf(raw, 1<<20))
		add("zstd-single-segment-over", 4096, "D:Z=65536", zstdOf(raw, zstd.WithSingleSegment(true)))
	}

	// TestCompileKeepsPAXAndLongNames.
	{
		name := strings.Repeat("d", 200) + "/" + strings.Repeat("f", 200)
		e := fileEnt(name, "pax")
		e.hdr.PAXRecords = map[string]string{"comment": "extra"}
		gnu := tarEntry{hdr: tar.Header{Name: "gnu", Typeflag: tar.TypeReg, Mode: 0o600, Size: 3, Format: tar.FormatGNU, ModTime: epoch}, data: []byte("gnu")}
		gnuLong := tarEntry{hdr: tar.Header{Name: strings.Repeat("g", 150) + "/file", Linkname: "", Typeflag: tar.TypeReg, Mode: 0o600, Size: 2, Format: tar.FormatGNU, ModTime: epoch}, data: []byte("gl")}
		gnuLink := tarEntry{hdr: tar.Header{Name: "glink", Linkname: strings.Repeat("t", 150), Typeflag: tar.TypeSymlink, Mode: 0o777, Format: tar.FormatGNU, ModTime: epoch}}
		ustarLong := tarEntry{hdr: tar.Header{Name: strings.Repeat("p", 120) + "/" + strings.Repeat("q", 90), Typeflag: tar.TypeReg, Mode: 0o600, Size: 1, Format: tar.FormatUSTAR, ModTime: epoch}, data: []byte("u")}
		add("pax-and-long-names", 4096, "-", tarOf(e, gnu, gnuLong, gnuLink, ustarLong))
	}
	// PAX times, base-256 numbers, and big ids.
	add("pax-times-and-ids", 4096, "-", tarOf(
		tarEntry{hdr: tar.Header{Name: "frac", Typeflag: tar.TypeReg, Mode: 0o644, ModTime: time.Unix(1700000000, 123456789), Format: tar.FormatPAX}},
		tarEntry{hdr: tar.Header{Name: "neg", Typeflag: tar.TypeReg, Mode: 0o644, ModTime: time.Unix(-5, 250000000), Format: tar.FormatPAX}},
		tarEntry{hdr: tar.Header{Name: "zero", Typeflag: tar.TypeReg, Mode: 0o644, Format: tar.FormatPAX}},
		tarEntry{hdr: tar.Header{Name: "gnu-big", Typeflag: tar.TypeReg, Mode: 0o644, Uid: 1 << 30, Gid: 1<<32 - 2, ModTime: time.Unix(1<<34, 0), Format: tar.FormatGNU}},
		tarEntry{hdr: tar.Header{Name: "pax-big", Typeflag: tar.TypeReg, Mode: 0o644, Uid: 3_000_000_000, Gid: 5, ModTime: epoch, Format: tar.FormatPAX}},
		tarEntry{hdr: tar.Header{Name: "gnu-neg-time", Typeflag: tar.TypeReg, Mode: 0o644, ModTime: time.Unix(-100, 0), Format: tar.FormatGNU}},
		tarEntry{hdr: tar.Header{Name: "mode-high", Typeflag: tar.TypeReg, Mode: 0o177777, ModTime: epoch}},
	))
	add("global-header", 4096, "-", tarOf(
		tarEntry{hdr: tar.Header{Typeflag: tar.TypeXGlobalHeader, Name: "global", PAXRecords: map[string]string{"comment": "g"}, Format: tar.FormatPAX}},
		fileEnt("f", "x")))

	// TestCompileLaterEntriesReplaceEarlierOnes.
	add("replacement", 4096, "-", tarOf(fileEnt("f", "old"), fileEnt("f", "new"), dirEnt("d/"), fileEnt("d/x", "x"), fileEnt("d", "now a file"),
		fileEnt("e", "file"), dirEnt("e/"), fileEnt("e/y", "y"), dirEnt("d2/"), dirEnt("d2/")))

	// TestCompileEmptyLayer.
	add("empty-layer", 4096, "-", tarOf())
	add("root-only", 4096, "-", tarOf(tarEntry{hdr: tar.Header{Name: "/", Typeflag: tar.TypeDir, Mode: 0o711, Uid: 5, Gid: 6, ModTime: epoch}}))

	// TestCompileExpandsGNUSparseFiles and TestCompileChargesSparseHolesToByteBudgets.
	{
		const realSize = 8 << 20
		runs := [][2]int64{{0, 4}, {6 << 20, 5000}, {realSize - 4, 4}}
		data := append(append([]byte("head"), patternBytes(5000, 31)...), []byte("tail")...)
		add("pax-sparse-1.0", 4096, "-", paxSparse("disk.img", realSize, runs, data))
		add("pax-sparse-0.1", 4096, "-", paxSparse01("disk.img", realSize, runs, data))
		add("gnu-sparse", 4096, "-", gnuSparse("disk.img", realSize, runs, data))
		var many [][2]int64
		var mdata []byte
		for i := range 30 {
			many = append(many, [2]int64{int64(i) * 100000, 10})
			mdata = append(mdata, patternBytes(10, uint64(200+i))...)
		}
		add("gnu-sparse-extended", 4096, "-", gnuSparse("ext.img", 3_000_000, many, mdata))
		add("pax-sparse-hole-small", 4096, "-", paxSparse("hole", 1<<20, nil, nil))
		add("gnu-sparse-hole-small", 4096, "-", gnuSparse("hole", 1<<20, [][2]int64{{1 << 20, 0}}, nil))
		add("pax-sparse-hole-budget", 4096, "D:L=1048576,E=67108864", paxSparse("hole", 32<<20, nil, nil))
		add("gnu-sparse-hole-budget", 4096, "D:L=1048576,E=67108864", gnuSparse("hole", 32<<20, [][2]int64{{32 << 20, 0}}, nil))
		add("dense-under-budget", 4096, "D:L=1048576", tarOf(fileEntry("dense", repeated(600<<10, 5))))
		add("pax-sparse-missing-data", 4096, "-", paxSparse("m", 1<<20, [][2]int64{{0, 9000}}, patternBytes(100, 3)))
		add("pax-sparse-bad-map", 4096, "-", paxSparse("m", 100, [][2]int64{{50, 100}}, patternBytes(100, 3)))
		add("pax-sparse-unref-data", 4096, "-", paxSparse01("u", 1<<20, [][2]int64{{0, 10}}, patternBytes(600, 3)))
	}

	// TestCompileBoundsTarPathLength.
	{
		component := strings.Repeat("n", 255)
		longest := strings.Repeat(component+"/", 15) + component
		add("path-longest", 4096, "-", tarOf(fileEnt(longest, "x")))
		deep := strings.Repeat("a/", 2047) + "aa"
		add("path-deep-file", 4096, "-", tarOf(fileEnt(deep, "x")))
		add("path-deep-dir", 4096, "-", tarOf(dirEnt(deep+"/")))
		add("path-deep-symlink", 4096, "-", tarOf(symlinkEnt(deep, "target")))
	}

	// TestCompileCountsImplicitDirectoriesAsEntries.
	add("implicit-fits-8", 4096, "D:N=8", tarOf(fileEnt("1/2/3/4/5/6/7/f", "x")))
	add("implicit-fits-7", 4096, "D:N=8", tarOf(fileEnt("1/2/3/4/5/6/f", "x"), dirEnt("1/2/3/")))
	add("implicit-over-9", 4096, "D:N=8", tarOf(fileEnt("1/2/3/4/5/6/7/8/f", "x")))
	add("implicit-over-10", 4096, "D:N=8", tarOf(fileEnt("a/1/2/f", "x"), fileEnt("b/1/2/f", "x"), fileEnt("c/f", "x")))

	// TestCompileRoundTripsForEveryBlockSize.
	for _, bs := range []int{4096, 16384, 65536} {
		bigFile := patternBytes(5*bs+123, 41)
		sparse := make([]byte, 40*bs+17)
		copy(sparse[3*bs:], patternBytes(100, 42))
		copy(sparse[len(sparse)-9:], "the-end!!")
		entries := []tarEntry{
			dirEnt("etc/"), dirEnt("dev/"), dirEnt("opq/"),
			fileEnt("etc/empty", ""), fileEnt("etc/one", "x"),
			fileEntry("etc/exact", patternBytes(bs, 43)),
			fileEntry("etc/plus1", patternBytes(bs+1, 44)),
			fileEntry("etc/minus1", patternBytes(bs-1, 45)),
			fileEntry("etc/big", bigFile), fileEntry("etc/sparse", sparse),
			fileEntry("etc/whole-hole", make([]byte, 40*bs)),
			symlinkEnt("etc/short", "one"), symlinkEnt("etc/long", strings.Repeat("t", 3000)),
			symlinkEnt("etc/max", strings.Repeat("m", 4095)),
			linkEnt("etc/hard", "etc/one"),
			deviceEnt("dev/null", tar.TypeChar, 1, 3), deviceEnt("dev/loop0", tar.TypeBlock, 7, 0),
			{hdr: tar.Header{Name: "dev/fifo", Typeflag: tar.TypeFifo, Mode: 0o600, ModTime: epoch}},
			{hdr: tar.Header{Name: "etc/ping", Typeflag: tar.TypeReg, Mode: 0o755, Size: 1, ModTime: epoch,
				PAXRecords: map[string]string{
					"SCHILY.xattr.security.capability": "\x01\x00\x00\x02",
					"SCHILY.xattr.user.big":            strings.Repeat("v", 3000),
				}}, data: []byte("p")},
			fileEnt("opq/.wh..wh..opq", ""), fileEnt("opq/kept", "k"), fileEnt("etc/.wh.gone", ""),
		}
		for i := range bs / 10 {
			entries = append(entries, fileEnt(fmt.Sprintf("etc/many/f-%06d", i), "v"))
		}
		for i := range 3 {
			entries = append(entries, fileEnt(fmt.Sprintf("etc/few/f%d", i), "v"))
		}
		add(fmt.Sprintf("block-size-%d", bs), bs, "-", tarOf(entries...))
	}
	// A directory whose xattrs push its inline entries out of the inode block.
	add("dir-xattr-not-inline", 4096, "-", tarOf(
		tarEntry{hdr: tar.Header{Name: "x/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: epoch, PAXRecords: map[string]string{
			"SCHILY.xattr.user.pad": strings.Repeat("p", 3900)}}},
		fileEnt("x/a", "a"), fileEnt("x/b", "b")))

	// TestCompileRejectsInvalidBlockSizes.
	{
		raw := tarOf(fileEnt("f", "x"))
		for _, bs := range []int{-4096, 1, 512, 2048, 4097, 5000, 8191, 131072, 1 << 20} {
			add(fmt.Sprintf("invalid-block-size-%d", bs), bs, "-", raw)
		}
		add("block-size-default", 0, "-", raw)
		add("block-size-8192", 8192, "-", raw)
		add("block-size-32768", 32768, "-", raw)
		add("invalid-limit-entries", 4096, "D:N=-1", raw)
		add("invalid-limit-json", 4096, "D:J=0", raw)
		add("invalid-limit-zstd", 4096, "D:Z=0", raw)
	}

	// Malformed tar headers.
	{
		good := ustarHdr("f", tar.TypeReg, 1)
		badSum := append([]byte(nil), good...)
		badSum[0] = 'g'
		add("tar-bad-checksum", 4096, "-", append(badSum, make([]byte, 1536)...))
		zeroThen := append(make([]byte, 512), good...)
		add("tar-zero-then-header", 4096, "-", append(zeroThen, make([]byte, 1536)...))
		badSize := append([]byte(nil), good...)
		copy(badSize[124:136], "0000000009x\x00")
		setChecksum(badSize)
		add("tar-bad-size", 4096, "-", append(badSize, make([]byte, 1536)...))
		v7 := append([]byte(nil), good...)
		copy(v7[257:265], make([]byte, 8))
		setChecksum(v7)
		add("tar-v7", 4096, "-", append(append(v7, padBlock([]byte("v"))...), make([]byte, 1024)...))
		star := append([]byte(nil), good...)
		copy(star[508:512], "tar\x00")
		setChecksum(star)
		add("tar-star", 4096, "-", append(append(star, padBlock([]byte("s"))...), make([]byte, 1024)...))
		pre := ustarHdr("name", tar.TypeReg, 1)
		copy(pre[345:], "the/prefix")
		setChecksum(pre)
		add("tar-ustar-prefix", 4096, "-", append(append(pre, padBlock([]byte("p"))...), make([]byte, 1024)...))
		b256 := ustarHdr("b256", tar.TypeReg, 0)
		copy(b256[108:116], []byte{0x80, 0, 0, 0, 0x7f, 0xff, 0xff, 0xff})
		setChecksum(b256)
		add("tar-base256-uid", 4096, "-", append(b256, make([]byte, 1024)...))
		b256n := ustarHdr("b256n", tar.TypeReg, 0)
		copy(b256n[108:116], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe})
		setChecksum(b256n)
		add("tar-base256-negative", 4096, "-", append(b256n, make([]byte, 1024)...))
		regA := ustarHdr("rega/", 0, 0)
		setChecksum(regA)
		regAf := ustarHdr("regaf", 0, 1)
		add("tar-type-rega", 4096, "-", append(append(append(regA, regAf...), padBlock([]byte("r"))...), make([]byte, 1024)...))
		paxBad := paxRecordsOrdered("size", "abc")
		add("tar-pax-bad-size", 4096, "-", append(append(append(ustarHdr("PaxHeaders/x", tar.TypeXHeader, int64(len(paxBad))), padBlock(paxBad)...), ustarHdr("x", tar.TypeReg, 0)...), make([]byte, 1024)...))
		paxMal := []byte("10 a=b\n")
		add("tar-pax-malformed", 4096, "-", append(append(append(ustarHdr("PaxHeaders/x", tar.TypeXHeader, int64(len(paxMal))), padBlock(paxMal)...), ustarHdr("x", tar.TypeReg, 0)...), make([]byte, 1024)...))
		paxSize := paxRecordsOrdered("size", "3", "uid", "77", "mtime", "1600000000.5", "linkpath", "ignored")
		add("tar-pax-overrides", 4096, "-", append(append(append(append(ustarHdr("PaxHeaders/x", tar.TypeXHeader, int64(len(paxSize))), padBlock(paxSize)...), ustarHdr("x", tar.TypeReg, 0)...), padBlock([]byte("abc"))...), make([]byte, 1024)...))
		longName := []byte(strings.Repeat("L", 300) + "\x00")
		add("tar-gnu-longname", 4096, "-", append(append(append(append(ustarHdr("././@LongLink", tar.TypeGNULongName, int64(len(longName))), padBlock(longName)...), ustarHdr("short", tar.TypeReg, 1)...), padBlock([]byte("l"))...), make([]byte, 1024)...))
		add("tar-trailing-garbage", 4096, "-", append(tarOf(fileEnt("f", "x")), bytes.Repeat([]byte{0xcd}, 700)...))
		add("tar-no-eof-marker", 4096, "-", tarOf(fileEnt("f", "x"))[:1024])
		dirSize := ustarHdr("dsize/", tar.TypeDir, 600)
		add("tar-dir-with-size", 4096, "-", append(dirSize, make([]byte, 1024)...))
	}
	return cs, firstErr
}
