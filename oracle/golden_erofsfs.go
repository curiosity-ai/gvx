package main

// Golden data for pkg/sentry/fsimpl/erofs. erofsfsState adds commands to the
// overlay interpreter (golden_overlay.go), which adds commands to the tmpfs
// and vfs interpreters. The images come from the real Go compiler
// (pkg/oci.CompileTarToEROFSWithOptions); the scripts mount them through the
// real VFS, alone and as overlay lower layers, and patch copies of them to
// reach the error paths for corrupt images. The step runs every script
// twice and fails unless the runs agree. The C# replay lives in
// tests/Gvx.Tests/ErofsfsTestState.cs.

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/pkg/erofs"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/oci"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/blockdev"
	erofsfs "z.gfire.dev/gvx/pkg/sentry/fsimpl/erofs"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

func init() { registerGolden("erofsfs", goldenErofsfs) }

// erofsfsImageNames lists the base images, in the order eimg builds them.
var erofsfsImageNames = []string{"main", "layer2", "bs16k"}

// erofsfsTar returns the tar stream and block size of a base image.
func erofsfsTar(name string) ([]byte, int) {
	dir := func(n string, mode int64) tarEntry {
		return tarEntry{hdr: tar.Header{Name: n, Typeflag: tar.TypeDir, Mode: mode, ModTime: epoch}}
	}
	var e []tarEntry
	bs := 4096
	switch name {
	case "main":
		e = erofsEntries()
		e = append(e,
			tarEntry{hdr: tar.Header{Name: "etc/secret", Typeflag: tar.TypeReg, Mode: 0o600, Size: 6, ModTime: epoch}, data: []byte("s3cret")},
			dir("priv/", 0o700),
			fileEntry("priv/f", []byte("private")),
			dir("noexec/", 0o644),
			fileEntry("noexec/f", []byte("hidden")),
			tarEntry{hdr: tar.Header{Name: "etc/xbig", Typeflag: tar.TypeReg, Mode: 0o644, Size: 1, ModTime: epoch,
				PAXRecords: map[string]string{
					"SCHILY.xattr.user.big":   strings.Repeat("b", 300),
					"SCHILY.xattr.user.small": "s",
				}}, data: []byte("x")},
			tarEntry{hdr: tar.Header{Name: "etc/dirlink", Typeflag: tar.TypeSymlink, Linkname: "many", Mode: 0o777, ModTime: epoch}},
			tarEntry{hdr: tar.Header{Name: "etc/abslink", Typeflag: tar.TypeSymlink, Linkname: "/etc/one", Mode: 0o777, ModTime: epoch}},
			tarEntry{hdr: tar.Header{Name: "etc/loop", Typeflag: tar.TypeSymlink, Linkname: "loop", Mode: 0o777, ModTime: epoch}},
		)
		big := make([]byte, 8<<20)
		copy(big[4<<20:], patternBytes(4096+100, 21))
		copy(big[len(big)-10:], patternBytes(10, 22))
		e = append(e, fileEntry("bigsparse", big), fileEntry("page2", patternBytes(8192, 23)))
	case "layer2":
		e = []tarEntry{
			dir("etc/", 0o755),
			{hdr: tar.Header{Name: "etc/.wh.one", Typeflag: tar.TypeReg, Mode: 0o644, ModTime: epoch}},
			dir("etc/many/", 0o755),
			{hdr: tar.Header{Name: "etc/many/.wh..wh..opq", Typeflag: tar.TypeReg, Mode: 0o644, ModTime: epoch}},
			fileEntry("etc/many/only", []byte("only")),
			fileEntry("etc/new", []byte("new file")),
			fileEntry("etc/exact", patternBytes(5000, 31)),
		}
	case "bs16k":
		bs = 16384
		e = []tarEntry{
			dir("./", 0o755),
			fileEntry("a", patternBytes(100, 41)),
			fileEntry("b", patternBytes(16384+5, 42)),
			fileEntry("c", patternBytes(40000, 43)),
		}
		sp := make([]byte, 200<<10)
		copy(sp[64<<10:], patternBytes(4096, 44))
		e = append(e, fileEntry("sp", sp))
		for i := range 300 {
			e = append(e, fileEntry(fmt.Sprintf("d/e-%03d", i), []byte(strconv.Itoa(i))))
		}
	default:
		panic("unknown erofsfs image " + name)
	}
	t, err := buildTar(e)
	if err != nil {
		panic(err)
	}
	return t, bs
}

// erofsfsCompile compiles a base image with the Go compiler.
func erofsfsCompile(dir, name string) []byte {
	t, bs := erofsfsTar(name)
	p := filepath.Join(dir, "erofsfs-compile-"+name+".img")
	f, err := os.Create(p)
	if err != nil {
		panic(err)
	}
	defer os.Remove(p)
	if _, err := oci.CompileTarToEROFSWithOptions(bytes.NewReader(t), f, oci.CompileOptions{BlockSize: bs}); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		panic(err)
	}
	return b
}

// erofsfsInspect opens an image with the Go reader for the script builder.
type erofsfsInspect struct {
	img *erofs.Image
	raw []byte
}

func erofsfsOpen(dir, name string, raw []byte) *erofsfsInspect {
	p := filepath.Join(dir, "erofsfs-inspect-"+name+".img")
	if err := os.WriteFile(p, raw, 0o644); err != nil {
		panic(err)
	}
	defer os.Remove(p)
	f, err := os.Open(p)
	if err != nil {
		panic(err)
	}
	img, err := erofs.OpenImage(f)
	if err != nil {
		panic(err)
	}
	return &erofsfsInspect{img: img, raw: raw}
}

func (in *erofsfsInspect) nid(p string) uint64 {
	nid := in.img.RootNid()
	for _, c := range strings.Split(strings.Trim(p, "/"), "/") {
		if c == "" {
			continue
		}
		ino, err := in.img.Inode(nid)
		if err != nil {
			panic(err)
		}
		if nid, err = ino.Lookup(c); err != nil {
			panic(fmt.Sprintf("%s: %v", p, err))
		}
	}
	return nid
}

// off returns the image offset of the inode at p.
func (in *erofsfsInspect) off(p string) uint64 {
	sb := in.img.SuperBlock()
	return sb.NidToOffset(in.nid(p))
}

// inodeEnd returns the offset just past the inode and its xattrs.
func (in *erofsfsInspect) inodeEnd(p string) uint64 {
	off := in.off(p)
	format := binary.LittleEndian.Uint16(in.raw[off:])
	icount := binary.LittleEndian.Uint16(in.raw[off+2:])
	size := uint64(32)
	if format&1 != 0 {
		size = 64
	}
	var xsize uint64
	if icount != 0 {
		xsize = 12 + 4*uint64(icount-1)
	}
	return off + size + xsize
}

// dataOff returns the image offset of the first data block of p.
func (in *erofsfsInspect) dataOff(p string, fileOff uint64) uint64 {
	ino, err := in.img.Inode(in.nid(p))
	if err != nil {
		panic(err)
	}
	e, err := ino.MapBlocks(fileOff)
	if err != nil {
		panic(err)
	}
	return e.ImageOff + fileOff - e.Off
}

// direntName returns the name of the first dirent of the directory block at off.
func (in *erofsfsInspect) direntName(off uint64, bs uint64) string {
	nameOff := uint64(binary.LittleEndian.Uint16(in.raw[off+8:]))
	n := nameOff / 12
	end := bs
	if n > 1 {
		end = uint64(binary.LittleEndian.Uint16(in.raw[off+12+8:]))
	}
	name := in.raw[off+nameOff : off+end]
	if i := bytes.IndexByte(name, 0); i >= 0 {
		name = name[:i]
	}
	return string(name)
}

func erofsfsHex(v any) string {
	var b []byte
	switch x := v.(type) {
	case uint16:
		b = binary.LittleEndian.AppendUint16(nil, x)
	case uint32:
		b = binary.LittleEndian.AppendUint32(nil, x)
	case uint64:
		b = binary.LittleEndian.AppendUint64(nil, x)
	case byte:
		b = []byte{x}
	}
	return hex.EncodeToString(b)
}

// erofsfsMapping is a mapping made by emmap.
type erofsfsMapping struct {
	m        memmap.Mappable
	ms       *tmpfsMS
	ar       hostarch.AddrRange
	off      uint64
	writable bool
}

// erofsfsState is the interpreter state.
type erofsfsState struct {
	ov     *overlayState
	dir    string
	images map[string][]byte
	stats  map[string]*blockdev.Stats
	maps   map[string]*erofsfsMapping
}

func (es *erofsfsState) run(line string) string {
	res := es.run1(line)
	es.ov.tf.idle()
	return res
}

func erofsfsSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:8])
}

// erofsfsImpl returns the erofs filesystem mounted at vd.
func erofsfsImpl(vd vfs.VirtualDentry) (reflect.Value, bool) {
	impl := reflect.ValueOf(vd.Mount().Filesystem().Impl())
	if impl.Type().String() != "*erofs.filesystem" {
		return reflect.Value{}, false
	}
	return impl.Elem(), true
}

func (es *erofsfsState) run1(line string) string {
	f := strings.Fields(line)
	tf := es.ov.tf
	switch f[0] {
	case "newefs":
		es.ov.run1("newov " + f[1])
		tf.vt.vfs.MustRegisterFilesystemType(erofsfs.Name, erofsfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true})
		es.stats = map[string]*blockdev.Stats{}
		es.maps = map[string]*erofsfsMapping{}
		return "ok"
	case "eimg":
		// eimg <name>: compiles a base image.
		b := erofsfsCompile(es.dir, f[1])
		es.images[f[1]] = b
		if err := os.WriteFile(filepath.Join(es.dir, f[1]+".img"), b, 0o644); err != nil {
			panic(err)
		}
		return fmt.Sprintf("ok size=%d sha=%s", len(b), erofsfsSum(b))
	case "epatch", "etrunc":
		// epatch <dst> <src> <off> <hex>: a copy of src with bytes replaced.
		// etrunc <dst> <src> <len>: a truncated copy of src.
		src := es.images[f[2]]
		b := append([]byte(nil), src...)
		if f[0] == "epatch" {
			v, err := hex.DecodeString(f[4])
			if err != nil {
				panic(err)
			}
			copy(b[vtInt(f[3]):], v)
		} else {
			b = b[:vtInt(f[3])]
		}
		es.images[f[1]] = b
		if err := os.WriteFile(filepath.Join(es.dir, f[1]+".img"), b, 0o644); err != nil {
			panic(err)
		}
		return fmt.Sprintf("ok sha=%s", erofsfsSum(b))
	}
	st := tf.vt
	ctx := st.ctx
	fdOf := func(name string) (*vfs.FileDescription, bool) {
		fd, ok := st.fds[name]
		return fd, ok
	}
	switch f[0] {
	case "emount":
		// emount <path> <img> [stats] [ro] [noifd] [badifd] [extra=<opt>]
		opts := &vfs.MountOptions{}
		data := ""
		if !vtHas(f[3:], "noifd") {
			if vtHas(f[3:], "badifd") {
				data = "ifd=x"
			} else {
				fd, err := unix.Open(filepath.Join(es.dir, f[2]+".img"), unix.O_RDONLY|unix.O_CLOEXEC, 0)
				if err != nil {
					panic(err)
				}
				data = "ifd=" + strconv.Itoa(fd)
			}
		}
		var iopts erofsfs.InternalFilesystemOptions
		for _, t := range f[3:] {
			if strings.HasPrefix(t, "extra=") {
				data += "," + t[6:]
			}
		}
		if vtHas(f[3:], "stats") {
			s := blockdev.NewStats(func() int64 { return 0 })
			es.stats[f[1]] = s
			iopts.BlockStats = s
		}
		opts.GetFilesystemOptions.Data = data
		opts.GetFilesystemOptions.InternalData = iopts
		opts.ReadOnly = vtHas(f[3:], "ro")
		_, err := st.vfs.MountAt(ctx, st.creds, "none", st.vtPop(f[1], true, nil), erofsfs.Name, opts)
		return vtErr(err)
	case "estats":
		s := es.stats[f[1]]
		sn := s.Snapshot()
		return fmt.Sprintf("ok reads=%d merged=%d sectors=%d inflight=%d", sn.ReadsCompleted, sn.ReadsMerged, sn.SectorsRead, sn.InFlight)
	case "elimit", "ecache":
		// elimit <path> <n>: sets the dentry cache limit. ecache <path>: its length.
		vd, err := st.vfs.GetDentryAt(ctx, st.creds, st.vtPop(f[1], true, nil), &vfs.GetDentryOptions{})
		if err != nil {
			return vtErr(err)
		}
		defer vd.DecRef(ctx)
		fs, ok := erofsfsImpl(vd)
		if !ok {
			return "noterofs"
		}
		if f[0] == "elimit" {
			overlayField(fs, "maxCachedDentries").SetUint(uint64(vtInt(f[2])))
			return "ok"
		}
		return fmt.Sprintf("ok len=%d", overlayField(fs, "cachedDentriesLen").Uint())
	case "ersum", "eread":
		// ersum <fd> <off> <n>: PRead; eread <fd> <n>: Read. Prints a digest.
		fd, ok := fdOf(f[1])
		if !ok {
			return "nofd"
		}
		var n int64
		var err error
		var buf []byte
		if f[0] == "ersum" {
			buf = make([]byte, vtInt(f[3]))
			n, err = fd.PRead(ctx, usermem.BytesIOSequence(buf), vtInt(f[2]), vfs.ReadOptions{})
		} else {
			buf = make([]byte, vtInt(f[2]))
			n, err = fd.Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
		}
		return fmt.Sprintf("%s n=%d sum=%s runs=%s", vtErr(err), n, erofsfsSum(buf[:n]), erofsfsRunsShort(buf[:n]))
	case "eflags":
		// eflags <fd> <hex>: PRead and Read with RWF flags.
		fd, ok := fdOf(f[1])
		if !ok {
			return "nofd"
		}
		buf := make([]byte, 4)
		n1, err1 := fd.PRead(ctx, usermem.BytesIOSequence(buf), 0, vfs.ReadOptions{Flags: uint32(vtHex(f[2]))})
		n2, err2 := fd.Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{Flags: uint32(vtHex(f[2]))})
		n3, err3 := fd.PRead(ctx, usermem.BytesIOSequence(nil), 0, vfs.ReadOptions{})
		n4, err4 := fd.Read(ctx, usermem.BytesIOSequence(nil), vfs.ReadOptions{})
		return fmt.Sprintf("p=%s/%d r=%s/%d p0=%s/%d r0=%s/%d", vtErr(err1), n1, vtErr(err2), n2, vtErr(err3), n3, vtErr(err4), n4)
	case "emmap":
		// emmap <map> <fd> <ms> <addr> <len> <off> <private> <maxwrite>
		fd, ok := fdOf(f[2])
		if !ok {
			return "nofd"
		}
		maxPerms := hostarch.Read
		if f[8] == "1" {
			maxPerms = hostarch.AnyAccess
		}
		opts := &memmap.MMapOpts{Length: vtHex(f[5]), Offset: vtHex(f[6]), Private: f[7] == "1", Perms: hostarch.Read, MaxPerms: maxPerms}
		if err := fd.ConfigureMMap(ctx, opts); err != nil {
			return vtErr(err)
		}
		if opts.MappingIdentity != nil {
			opts.MappingIdentity.DecRef(ctx)
		}
		ar := hostarch.AddrRange{Start: hostarch.Addr(vtHex(f[4])), End: hostarch.Addr(vtHex(f[4]) + vtHex(f[5]))}
		ms := &tmpfsMS{tf: tf, name: f[3]}
		if err := opts.Mappable.AddMapping(ctx, ms, ar, opts.Offset, false); err != nil {
			return vtErr(err)
		}
		es.maps[f[1]] = &erofsfsMapping{m: opts.Mappable, ms: ms, ar: ar, off: opts.Offset}
		return fmt.Sprintf("ok sentryowned=%t huge=%t", opts.SentryOwnedContent, opts.Mappable.MayUseHugepages())
	case "ecopymap":
		// ecopymap <map> <newmap> <addr>: CopyMapping to a new address.
		m := es.maps[f[1]]
		dst := hostarch.AddrRange{Start: hostarch.Addr(vtHex(f[3])), End: hostarch.Addr(vtHex(f[3])) + hostarch.Addr(m.ar.Length())}
		if err := m.m.CopyMapping(ctx, m.ms, m.ar, dst, m.off, false); err != nil {
			return vtErr(err)
		}
		es.maps[f[2]] = &erofsfsMapping{m: m.m, ms: m.ms, ar: dst, off: m.off}
		return "ok"
	case "emunmap":
		m := es.maps[f[1]]
		m.m.RemoveMapping(ctx, m.ms, m.ar, m.off, m.writable)
		delete(es.maps, f[1])
		return "ok"
	case "einval":
		// einval <map>: InvalidateUnsavable, then the invalidation log.
		m := es.maps[f[1]]
		err := m.m.InvalidateUnsavable(ctx)
		return fmt.Sprintf("%s %s", vtErr(err), tf.flushLog())
	case "etranslate":
		// etranslate <map> <reqstart> <reqend> <optstart> <optend> r|w
		m := es.maps[f[1]]
		at := hostarch.Read
		if f[6] == "w" {
			at = hostarch.ReadWrite
		}
		ts, err := m.m.Translate(ctx, memmap.MappableRange{Start: vtHex(f[2]), End: vtHex(f[3])}, memmap.MappableRange{Start: vtHex(f[4]), End: vtHex(f[5])}, at)
		var parts []string
		for _, t := range ts {
			kind := "mf"
			if t.File != tf.mf {
				kind = "img"
			}
			sum := "-"
			bs, err := t.File.MapInternal(t.FileRange(), hostarch.Read)
			if err != nil {
				sum = vtErr(err)
			} else {
				buf := make([]byte, bs.NumBytes())
				safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf)), bs)
				sum = erofsfsSum(buf)
			}
			parts = append(parts, fmt.Sprintf("%#x-%#x@%s:%#x:%s:%s", t.Source.Start, t.Source.End, kind, t.Offset, t.Perms, sum))
		}
		es2 := vtErr(err)
		if be, ok := err.(*memmap.BusError); ok {
			es2 = "bus:" + vtErr(be.Err)
		}
		return fmt.Sprintf("%s [%s]", es2, strings.Join(parts, " "))
	case "eimgfile":
		// eimgfile <map> <off> <len> w: MapInternal of the image file for write,
		// and its descriptor queries.
		m := es.maps[f[1]]
		ts, err := m.m.Translate(ctx, memmap.MappableRange{Start: 0, End: hostarch.PageSize}, memmap.MappableRange{Start: 0, End: hostarch.PageSize}, hostarch.Read)
		if err != nil || len(ts) == 0 {
			return vtErr(err)
		}
		file := ts[0].File
		_, werr := file.MapInternal(memmap.FileRange{Start: vtHex(f[2]), End: vtHex(f[2]) + vtHex(f[3])}, hostarch.Write)
		_, rerr := file.MapInternal(memmap.FileRange{Start: vtHex(f[2]), End: vtHex(f[2]) + vtHex(f[3])}, hostarch.Read)
		ws := vtErr(werr)
		if be, ok := werr.(*memmap.BusError); ok {
			ws = "bus:" + vtErr(be.Err)
		}
		rs := vtErr(rerr)
		if be, ok := rerr.(*memmap.BusError); ok {
			rs = "bus:" + vtErr(be.Err)
		}
		dfd, derr := file.DataFD(memmap.FileRange{Start: 0, End: hostarch.PageSize})
		imm := false
		if i, ok := file.(interface{ ImmutableReadOnly() bool }); ok {
			imm = i.ImmutableReadOnly()
		}
		return fmt.Sprintf("w=%s r=%s datafd=%s/%t fdmatch=%t imm=%t type=%d", ws, rs, vtErr(derr), dfd >= 0, dfd == file.FD(), imm, file.MemoryType())
	case "eflagsfs":
		// eflagsfs <path>: NoPosixACL and ImmutableReadOnly of the filesystem.
		vd, err := st.vfs.GetDentryAt(ctx, st.creds, st.vtPop(f[1], true, nil), &vfs.GetDentryOptions{})
		if err != nil {
			return vtErr(err)
		}
		defer vd.DecRef(ctx)
		impl := vd.Mount().Filesystem().Impl()
		acl, ok1 := impl.(interface{ NoPosixACL() bool })
		imm, ok2 := impl.(interface{ ImmutableReadOnly() bool })
		return fmt.Sprintf("ok noacl=%t/%t imm=%t/%t drain=%s", ok1 && acl.NoPosixACL(), ok1, ok2 && imm.ImmutableReadOnly(), ok2, vtErr(impl.DrainDentryCache(ctx)))
	}
	return es.ov.run1(line)
}

// erofsfsRunsShort summarizes up to the first 6 runs of equal bytes.
func erofsfsRunsShort(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	var parts []string
	i := 0
	for i < len(b) && len(parts) < 6 {
		j := i
		for j < len(b) && b[j] == b[i] {
			j++
		}
		parts = append(parts, fmt.Sprintf("%02xx%d", b[i], j-i))
		i = j
	}
	if i < len(b) {
		parts = append(parts, "+")
	}
	return strings.Join(parts, ",")
}

// erofsfsScripts builds the scripts. Corruptions patch offsets that the Go
// reader finds in the base images, so the lines carry literal offsets.
func erofsfsScripts(dir string, images map[string][]byte) []string {
	main := erofsfsOpen(dir, "main", images["main"])
	defer main.img.Close()
	const bs = 4096
	manyBlk1 := main.dataOff("/etc/many", bs)
	manyName1 := main.direntName(manyBlk1, bs)
	sparseMap := (main.inodeEnd("/sparse") + 3) &^ 3
	oneOff := main.off("/etc/one")
	pingEnd := main.off("/etc/ping") + 32 // the compact inode; the ibody follows.
	if binary.LittleEndian.Uint16(main.raw[main.off("/etc/ping"):])&1 != 0 {
		pingEnd = main.off("/etc/ping") + 64
	}
	rootOff := main.off("/")
	layoutPatch := func(off uint64, dl uint16) string {
		return erofsfsHex(binary.LittleEndian.Uint16(main.raw[off:])&1 | dl<<1)
	}
	manyOff := main.off("/etc/many")
	bigOff := main.off("/etc/big")
	setuidOff := main.off("/etc/setuid")
	nearOff := main.off("/etc/near-full-tail")
	if main.inodeEnd("/etc/big")&(bs-1)+12411%bs > bs || main.inodeEnd("/etc/setuid")&(bs-1)+2 > bs || main.inodeEnd("/etc/near-full-tail")&(bs-1)+4016 <= bs {
		panic("erofsfs: inline tail patches do not fit the image layout")
	}
	exactOff := main.off("/etc/exact")
	return []string{
		// Images, mounts, and mount option errors.
		`newefs 8589934592
eimg main
eimg layer2
eimg bs16k
mkdir /e 0755
mkdir /e2 0755
emount /e main noifd
emount /e main badifd
emount /e2 main extra=foo=bar
umount /e2
emount /e main ro
mem
tstat /e
stat /e
get /e/.
get /e/..
tstatfs /e
statfs /e
eflagsfs /e
drain /e
syncall
emount /e2 main
stat /e2/etc/one
stat /e/etc/one
umount /e2
mem
emount /e2 bs16k
tstatfs /e2
umount /e2
`,
		// Lookup and stat of every kind of file.
		`stat /e/etc
tstat /e/etc/one
tstat /e/etc/hard-one
tstat /e/etc/empty
tstat /e/etc/exact
tstat /e/etc/just-over
tstat /e/etc/big
tstat /e/etc/near-full-tail
tstat /e/etc/null
tstat /e/etc/loop0
tstat /e/etc/bigdev
tstat /e/etc/fifo
tstat /e/etc/setuid
tstat /e/etc/bigids
tstat /e/etc/short-link nofollow
tstat /e/etc/short-link
tstat /e/etc/long-link nofollow
stat /e/etc/long-link
tstat /e/sparse
tstat /e/zeros
tstat /e/large
tstat /e/bigsparse
tstat /e/etc/é世界
tstat /e/etc/` + strings.Repeat("n", 255) + `
stat /e/etc/` + strings.Repeat("n", 256) + `
stat /e/etc/!bang
stat /e/etc/#hash
stat /e/etc/+plus
stat /e/etc/-minus
stat /e/etc/many/file-0000
stat /e/etc/many/file-0749
stat /e/etc/many/file-1499
stat /e/etc/many/file-1500
stat /e/etc/many/file-
stat /e/etc/many/zzz
stat /e/etc/many/.
stat /e/etc/many/..
stat /e/etc/many/../../etc/one
stat /e/etc/one/x
stat /e/etc/one/
stat /e/etc/
stat /e/etc/dirlink/file-0001
stat /e/etc/dirlink/
stat /e/etc/abslink
stat /e/etc/loop
stat /e/etc/loop nofollow
stat /e/nope
stat /e/deep/d/d/d/d/d/d/d/d/d/d/d/11/leaf
stat /e/deep/d/d/d/d/d/d/d/d/d/d/d/d/leaf
get /e/etc/many/..
pathname /e/etc/many/file-0001
pathname /e/deep/d/d/d/5/leaf
readlink /e/etc/short-link
readlink /e/etc/abslink
readlink /e/etc/one
readlink /e/etc
readlink /e/etc/dirlink
stat /e/usr/include/linux/netfilter/xt_CONNMARK.h
stat /e/usr/include/linux/netfilter/xt_connmark.h
`,
		// Permissions as an unprivileged user.
		`as user
stat /e/priv
stat /e/priv/f
stat /e/noexec
stat /e/noexec/f
get /e/noexec search
cd /e/noexec
access /e/etc/one 4
access /e/etc/one 2
access /e/etc/one 1
access /e/etc/setuid 1
access /e/etc/secret 4
access /e/etc/secret 2
access /e/priv/f 4
open s /e/etc/secret rdonly 0
open p /e/etc/one rdonly 0
close p
open x /e/etc/one rdonly|exec 0
open x /e/etc/setuid rdonly|exec 0
close x
getx /e/etc/ping user.comment 0
getx /e/etc/ping trusted.overlay.x 0
listx /e/etc/ping 0
getx /e/etc/secret user.a 0
open d /e/priv rdonly|directory 0
xattr /e/etc/one
as root
access /e/etc/secret 6
access /e/etc 2
access /e/etc 3
`,
		// Opening, and the read-only errors of every mutation.
		`open f /e/etc/one rdonly 0
open w /e/etc/one wronly 0
open w /e/etc/one rdwr 0
open w /e/etc/one rdonly|trunc 0
open w /e/etc/one rdonly|creat 0644
close w
open w /e/etc/one rdonly|creat|excl 0644
open w /e/etc/new rdonly|creat 0644
open w /e/etc/new rdonly|creat|excl 0644
open w /e/etc/nodir/new rdonly|creat 0644
open w /e/etc/ rdonly|creat 0644
open w /e/ rdonly|creat 0644
open w /e rdonly|creat 0644
open w /e rdonly|creat|excl 0644
open w /e/etc/short-link rdonly|creat 0644
close w
open w /e/etc/short-link rdonly|creat|excl 0644
open w /e/etc/dirlink rdonly|creat 0644
open w /e/etc/loop rdonly|creat 0644
open w /e/etc/one/x rdonly|creat 0644
open w /e/etc/one rdwr|tmpfile 0644
open w /e/etc rdwr|tmpfile 0644
open w /e/etc/null rdonly 0
open w /e/etc/fifo rdonly 0
open w /e/etc/null rdonly|exec 0
open w /e/etc rdonly|exec 0
open w /e/etc/short-link rdonly|nofollow 0
open w /e/etc/short-link rdonly|path|nofollow 0
close w
open w /e/etc/short-link rdonly|exec 0
close w
open w /e/etc rdwr 0
open w /e/etc rdonly|creat 0644
open w /e/etc rdonly|direct 0
open w /e/etc/one rdonly|direct 0
close w
open w /e/etc/one rdonly|directory 0
open w /e/etc rdonly|directory 0
close w
mkdir /e/etc/x 0755
mkdir /e/etc/one 0755
mkdir /e/etc/. 0755
mkdir /e/etc/` + strings.Repeat("n", 256) + ` 0755
mkdir /e/etc/one/x 0755
mknod /e/etc/x 0644
mknod /e/etc/x/ 0644
mknod /e/etc/one 0644
symlink one /e/etc/x
link /e/etc/one /e/etc/x
link /e/etc/one /e2/x
unlink /e/etc/one
unlink /e/etc/x
unlink /e/etc/.
rmdir /e/etc/many
rmdir /e/etc/.
rmdir /e/etc/..
rename /e/etc/one /e/etc/two
rename /e/etc/one /e/etc/` + strings.Repeat("n", 256) + `
chmod /e/etc/one 0777
chown /e/etc/one 1 1
chmod /e/nope 0777
fstat f
tstatfs /e/etc/one
statfs /e/nope
fchmod f 0777
fdops f 0
fstatfs f
tfstatfs f
fxattr f user.a v
acl /e/etc/one access
acl /e/etc/one default
facl f
bep /e/etc/one
bep /e/nope
fdpath f
mappedname f
lockp f 7 1 0 10
testp f 8 1 0 10
unlockp f 7 0 10
flock f 1 1
funlock f
setfl f rdonly|append
close f
`,
		// Reads at many offsets of every layout.
		`open f /e/etc/one rdonly 0
ersum f 0 1
ersum f 0 100
ersum f 1 1
ersum f 2 1
ersum f -1 1
eflags f 1
eflags f 8
eflags f 10
read f 1
read f 1
seek f 0 2
seek f -1 2
seek f -2 2
seek f 5 0
seek f 3 1
seek f 0 3
read f 4
seek f 0 0
read f 4
close f
open f /e/etc/empty rdonly 0
ersum f 0 10
read f 10
close f
open f /e/etc/exact rdonly 0
ersum f 0 4096
ersum f 0 5000
ersum f 4095 2
ersum f 4096 1
ersum f 100 200
close f
open f /e/etc/just-over rdonly 0
ersum f 0 4097
ersum f 4090 100
ersum f 4096 1
ersum f 4097 1
close f
open f /e/etc/big rdonly 0
ersum f 0 20000
ersum f 12288 200
ersum f 12300 2
ersum f 12410 13
ersum f 12411 13
ersum f 1 12290
eread f 4096
eread f 4096
eread f 4096
eread f 4096
eread f 4096
close f
open f /e/etc/near-full-tail rdonly 0
ersum f 0 4096
ersum f 4000 100
close f
open f /e/sparse rdonly 0
ersum f 0 1048576
ersum f 0 4096
ersum f 12287 2
ersum f 12288 4096
ersum f 16383 2
ersum f 1048476 100
ersum f 1048575 1
ersum f 1048576 1
ersum f 524288 8192
close f
open f /e/zeros rdonly 0
ersum f 0 262144
ersum f 131072 1
close f
open f /e/large rdonly 0
ersum f 0 41737
ersum f 40960 777
ersum f 40959 2
ersum f 1000 40000
close f
open f /e/bigsparse rdonly 0
ersum f 0 8388608
ersum f 4194303 4098
ersum f 4198400 100
ersum f 4198495 10
ersum f 8388598 10
ersum f 8388600 100
close f
open f /e/page2 rdonly 0
ersum f 0 8192
ersum f 4095 2
close f
open f /e/deep/d/d/d/d/d/d/d/d/d/d/d/11/leaf rdonly 0
ersum f 0 1000
close f
open f /e/etc/long-link rdonly|path|nofollow 0
close f
`,
		// Readdir offsets, seeks, and inotify on readdir.
		`open d /e/etc rdonly|directory 0
dirents d
seek d 0 0
dirents d 3
dirents d 2
seek d 0 1
seek d 5 1
dirents d 2
seek d 100 0
dirents d
seek d -1 0
seek d -10 1
seek d 0 2
read d 1
pread d 0 1
close d
open d /e/etc/many rdonly|directory 0
dirents d 4
seek d 1498 0
dirents d
seek d 1501 0
dirents d
seek d 1502 0
dirents d
seek d 700 0
dirents d 3
close d
open d /e/etc/many rdonly|directory 0
seek d 1000 0
dirents d 2
close d
open d /e/usr/include/linux/netfilter rdonly|directory 0
dirents d
close d
open d /e rdonly|directory 0
dirents d
fstat d
close d
inotify i nonblock
iwatch i /e/etc fff
open d /e/etc/many rdonly|directory 0
dirents d 1
iread i 256
open d2 /e/etc rdonly|directory 0
dirents d2 1
iread i 256
close d2
close d
irm i 1
close i
`,
		// Extended attributes.
		`getx /e/etc/ping security.capability 0
getx /e/etc/ping security.capability 4
getx /e/etc/ping security.capability 100
getx /e/etc/ping user.comment 0
getx /e/etc/ping user.comment 1
getx /e/etc/ping trusted.overlay.x 0
getx /e/etc/ping trusted.overlay.y 0
getx /e/etc/ping user.nope 0
getx /e/etc/ping system.posix_acl_access 0
getx /e/etc/ping bad 0
getx /e/etc/xbig user.big 0
getx /e/etc/xbig user.big 299
getx /e/etc/xbig user.small 0
listx /e/etc/ping 0
listx /e/etc/ping 10
listx /e/etc/ping 200
listx /e/etc/xbig 0
listx /e/etc/xbig 21
listx /e/etc/xbig 20
listx /e/etc/one 0
listx /e/etc/one 1
getx /e/etc/one user.a 0
setx /e/etc/ping user.x v 0
rmx /e/etc/ping user.comment
getx /e/nope user.a 0
listx /e/nope 0
setx /e/nope user.x v 0
rmx /e/nope user.x
acl /e/nope access
open f /e/etc/ping rdonly 0
fxattr f user.comment v
close f
as user
listx /e/etc/ping 0
getx /e/etc/ping security.capability 0
as root
`,
		// Memory mappings and translations.
		`open f /e/etc/big rdonly 0
emmap m f ms 0x10000 0x4000 0x0 0 0
emmap mw f ms 0x10000 0x4000 0x0 0 1
emmap mp f ms 0x20000 0x4000 0x0 1 1
etranslate m 0x0 0x1000 0x0 0x4000 r
etranslate m 0x1000 0x2000 0x0 0x4000 r
etranslate m 0x3000 0x4000 0x0 0x4000 r
mem
etranslate m 0x3000 0x4000 0x3000 0x4000 r
etranslate m 0x2000 0x4000 0x0 0x4000 r
etranslate m 0x3000 0x5000 0x0 0x6000 r
etranslate m 0x4000 0x5000 0x0 0x6000 r
etranslate m 0x0 0x1000 0x0 0x1000 w
etranslate mp 0x0 0x4000 0x0 0x4000 r
eimgfile m 0x0 0x1000
eimgfile m 0x1000000000 0x1000
ecopymap m m2 0x40000
einval m
emunmap m2
emunmap mp
emunmap m
close f
mem
open f /e/etc/one rdonly 0
emmap m f ms 0x10000 0x1000 0x0 0 0
etranslate m 0x0 0x1000 0x0 0x1000 r
etranslate m 0x0 0x1000 0x0 0x1000 r
emunmap m
close f
open f /e/etc/hard-one rdonly 0
emmap m f ms 0x10000 0x1000 0x0 0 0
etranslate m 0x0 0x1000 0x0 0x1000 r
emunmap m
close f
open f /e/etc/near-full-tail rdonly 0
emmap m f ms 0x10000 0x1000 0x0 0 0
etranslate m 0x0 0x1000 0x0 0x1000 r
emunmap m
close f
open f /e/sparse rdonly 0
emmap m f ms 0x100000 0x100000 0x0 0 0
etranslate m 0x0 0x5000 0x0 0x100000 r
etranslate m 0x2000 0x4000 0x0 0x100000 r
etranslate m 0xfe000 0x100000 0x0 0x100000 r
etranslate m 0xff000 0x101000 0x0 0x102000 r
emunmap m
close f
open f /e/zeros rdonly 0
emmap m f ms 0x100000 0x40000 0x0 0 0
etranslate m 0x0 0x3000 0x0 0x40000 r
emunmap m
close f
open f /e/page2 rdonly 0
emmap m f ms 0x100000 0x2000 0x1000 0 0
etranslate m 0x1000 0x2000 0x0 0x2000 r
emunmap m
close f
open f /e/etc/empty rdonly 0
emmap m f ms 0x100000 0x1000 0x0 0 0
etranslate m 0x0 0x1000 0x0 0x1000 r
emunmap m
close f
open f /e/etc/one rdonly 0
emmap m f ms 0x10000 0x1000 0x7ffffffffffff000 0 0
close f
open d /e/etc rdonly|directory 0
emmap m d ms 0x10000 0x1000 0x0 0 0
close d
mem
`,
		// Block statistics.
		`mkdir /s 0755
emount /s main stats
estats /s
stat /s/etc/big
estats /s
open f /s/etc/big rdonly 0
ersum f 0 100
estats /s
ersum f 0 100
estats /s
ersum f 0 20000
estats /s
close f
open f /s/sparse rdonly 0
ersum f 0 12288
estats /s
ersum f 12288 4096
estats /s
emmap m f ms 0x100000 0x100000 0x0 0 0
etranslate m 0x3000 0x4000 0x0 0x100000 r
estats /s
etranslate m 0xff000 0x100000 0x0 0x100000 r
estats /s
emunmap m
close f
open f /s/etc/one rdonly 0
emmap m f ms 0x10000 0x1000 0x0 0 0
etranslate m 0x0 0x1000 0x0 0x1000 r
estats /s
etranslate m 0x0 0x1000 0x0 0x1000 r
estats /s
emunmap m
ersum f 0 1
estats /s
close f
open f /s/page2 rdonly 0
emmap m f ms 0x100000 0x2000 0x0 0 0
etranslate m 0x0 0x1000 0x0 0x2000 r
estats /s
ersum f 0 8192
estats /s
emunmap m
close f
umount /s
mem
`,
		// The dentry cache.
		`mkdir /c 0755
emount /c main
ecache /c
stat /c/etc/one
ecache /c
stat /c/etc/many/file-0001
stat /c/etc/many/file-0002
ecache /c
elimit /c 2
stat /c/etc/many/file-0003
ecache /c
stat /c/etc/many/file-0001
ecache /c
open f /c/etc/many/file-0004 rdonly 0
stat /c/etc/many/file-0005
stat /c/etc/many/file-0006
ecache /c
close f
ecache /c
open f /c/etc/one rdonly 0
emmap m f ms 0x10000 0x1000 0x0 0 0
etranslate m 0x0 0x1000 0x0 0x1000 r
mem
emunmap m
close f
stat /c/etc/many/file-0007
stat /c/etc/many/file-0008
stat /c/etc/many/file-0009
ecache /c
mem
elimit /c 0
stat /c/etc/one
ecache /c
inotify i nonblock
iwatch i /c/etc/one fff
stat /c/etc/many/file-0010
ecache /c
open f /c/etc/one rdonly 0
ersum f 0 1
close f
iread i 256
close i
ecache /c
stat /c/etc/one
umount /c
mem
`,
		// Corrupt images.
		fmt.Sprintf(`mkdir /x 0755
epatch badmagic main 1024 00
emount /x badmagic
etrunc short main 1100
emount /x short
epatch badbits main 1036 0b
emount /x badbits
epatch badroot main %d %s
emount /x badroot
mem
epatch badfile main %d %s
emount /x badfile
stat /x/etc
stat /x/etc/one
stat /x/etc/hard-one
open d /x/etc rdonly|directory 0
dirents d 3
close d
umount /x
epatch baddirent main %d %s
emount /x baddirent
stat /x/etc/many/file-0001
stat /x/etc/many/file-1499
open d /x/etc/many rdonly|directory 0
dirents d 3
close d
umount /x
epatch badnid main %d %s
emount /x badnid
stat /x/etc/many/%s
open d /x/etc/many rdonly|directory 0
dirents d 1
close d
stat /x/etc/many/%s
umount /x
epatch badxattr main %d %s
emount /x badxattr
listx /x/etc/ping 0
getx /x/etc/ping user.comment 0
stat /x/etc/ping
umount /x
epatch badchunk main %d %s
emount /x badchunk
open f /x/sparse rdonly 0
ersum f 0 12288
ersum f 0 16384
ersum f 12288 1
ersum f 16384 100
emmap m f ms 0x100000 0x100000 0x0 0 0
etranslate m 0x0 0x2000 0x0 0x100000 r
etranslate m 0x2000 0x4000 0x0 0x100000 r
etranslate m 0x4000 0x5000 0x0 0x100000 r
emunmap m
close f
umount /x
epatch baddirsize main %d %s
emount /x baddirsize
stat /x/etc/many/file-0001
open d /x/etc/many rdonly|directory 0
dirents d
close d
umount /x
epatch badexact main %d %s
emount /x badexact
open f /x/etc/exact rdonly 0
ersum f 0 10
close f
umount /x
mem
`,
			rootOff, layoutPatch(rootOff, 7),
			oneOff, layoutPatch(oneOff, 5),
			manyBlk1+8, erofsfsHex(uint16(0xffff)),
			manyBlk1, erofsfsHex(uint64(1)<<40), manyName1, manyName1,
			pingEnd+4, erofsfsHex(byte(255)),
			sparseMap+3*4, erofsfsHex(uint32(0x7ffffff0)),
			manyOff+8, erofsfsHex(uint32(0)),
			exactOff+16, erofsfsHex(uint32(0x7ffffff0)),
		),
		// Inline tails. The Go compiler writes no inline layouts, so the
		// script switches plain files to the inline layout. The tail is then
		// whatever bytes follow the inode.
		fmt.Sprintf(`mkdir /i 0755
epatch inl1 main %d %s
epatch inl inl1 %d %s
emount /i inl stats
tstat /i/etc/big
open f /i/etc/big rdonly 0
ersum f 0 20000
ersum f 12288 123
ersum f 12280 20
ersum f 12400 20
estats /i
emmap m f ms 0x10000 0x4000 0x0 0 0
etranslate m 0x0 0x1000 0x0 0x4000 r
estats /i
mem
etranslate m 0x3000 0x4000 0x0 0x4000 r
estats /i
mem
etranslate m 0x3000 0x4000 0x3000 0x4000 r
etranslate m 0x2000 0x4000 0x2000 0x4000 r
etranslate m 0x3000 0x5000 0x0 0x5000 r
mem
emunmap m
close f
open f /i/etc/setuid rdonly 0
ersum f 0 2
ersum f 1 10
emmap m f ms 0x10000 0x1000 0x0 0 0
etranslate m 0x0 0x1000 0x0 0x1000 r
estats /i
emunmap m
close f
mem
elimit /i 0
stat /i/etc/one
mem
umount /i
mem
epatch badinline main %d %s
emount /i badinline
stat /i/etc/near-full-tail
stat /i/etc
umount /i
`, bigOff, layoutPatch(bigOff, 2), setuidOff, layoutPatch(setuidOff, 2), nearOff, layoutPatch(nearOff, 2)),
		// A 16 KiB block image.
		`mkdir /b 0755
emount /b bs16k
tstat /b/a
tstat /b/b
tstat /b/c
tstat /b/sp
stat /b/d/e-000
stat /b/d/e-299
stat /b/d/e-300
open f /b/b rdonly 0
ersum f 0 20000
ersum f 16380 10
ersum f 16384 5
close f
open f /b/c rdonly 0
ersum f 0 40000
ersum f 32760 10
emmap m f ms 0x100000 0xa000 0x0 0 0
etranslate m 0x0 0x1000 0x0 0xa000 r
etranslate m 0x8000 0x9000 0x0 0xa000 r
etranslate m 0x9000 0xa000 0x0 0xa000 r
emunmap m
close f
open f /b/a rdonly 0
emmap m f ms 0x100000 0x1000 0x0 0 0
etranslate m 0x0 0x1000 0x0 0x1000 r
emunmap m
close f
open f /b/sp rdonly 0
ersum f 0 204800
ersum f 65530 10
emmap m f ms 0x100000 0x32000 0x0 0 0
etranslate m 0x0 0x2000 0x0 0x32000 r
etranslate m 0x10000 0x11000 0x0 0x32000 r
etranslate m 0x31000 0x32000 0x0 0x32000 r
emunmap m
close f
open d /b/d rdonly|directory 0
dirents d 5
seek d 299 0
dirents d
close d
umount /b
`,
		// EROFS as overlay lower layers.
		`mkdir /lower2 0755
mkdir /upper 0755
mkdir /work 0755
mkdir /o 0755
mkdir /o2 0755
tmount /upper ''
tmount /work ''
emount /lower2 layer2
omount /o lowerdir=/e:/lower2
tstat /o/etc/one
stat /o/etc/hard-one
open f /o/etc/big rdonly 0
ersum f 0 20000
close f
open f /o/etc/one rdwr 0
umount /o
omount /o lowerdir=/lower2:/e,upperdir=/upper,workdir=/work
stat /o/etc/one
stat /o/etc/hard-one
stat /o/etc/new
stat /o/etc/many/only
stat /o/etc/many/file-0001
tstat /o/etc/exact
open d /o/etc/many rdonly|directory 0
dirents d
close d
open f /o/etc/exact rdonly 0
ersum f 0 6000
close f
open f /o/etc/big rdwr 0
ersum f 0 20000
pwrite f 1 Z
ersum f 0 20000
close f
ostate /o/etc/big
tstat /upper/etc/big
open f /upper/etc/big rdonly 0
ersum f 0 20000
close f
getx /o/etc/ping user.comment 0
listx /o/etc/ping 0
setx /o/etc/ping user.added v 0
listx /o/etc/ping 0
listx /upper/etc/ping 0
ostate /o/etc/ping
setx /o/etc/xbig user.added v 0
listx /o/etc/xbig 0
listx /upper/etc/xbig 0
getx /upper/etc/xbig user.big 0
ostate /o/etc/xbig
open f /o/etc/ping rdonly 0
ersum f 0 10
close f
unlink /o/etc/short-link
stat /o/etc/short-link nofollow
tstat /upper/etc/short-link nofollow
rename /o/etc/just-over /o/etc/moved
open f /o/etc/moved rdonly 0
ersum f 0 4097
close f
mkdir /o/etc/many/newdir 0755
open d /o/etc/many rdonly|directory 0
dirents d
close d
open f /o/sparse rdonly 0
emmap m f ms 0x100000 0x100000 0x0 1 1
etranslate m 0x3000 0x4000 0x0 0x100000 r
emunmap m
close f
umount /o
oimount /o2 /upper /lower2,/e
stat /o2/etc/moved
stat /o2/etc/one
umount /o2
umount /lower2
umount /e
mem
`,
	}
}

func goldenErofsfs(dir string) error {
	if hostarch.PageSize != 4096 {
		return fmt.Errorf("erofsfs golden needs 4 KiB pages")
	}
	tmp, err := os.MkdirTemp("", "erofsfs-golden")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	images := map[string][]byte{}
	for _, name := range erofsfsImageNames {
		images[name] = erofsfsCompile(tmp, name)
		var buf bytes.Buffer
		zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
		if err != nil {
			return err
		}
		zw.ModTime = time.Time{}
		zw.Write(images[name])
		if err := zw.Close(); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name+".img.gz"), buf.Bytes(), 0o644); err != nil {
			return err
		}
	}
	scripts := erofsfsScripts(tmp, images)
	var outs []string
	for run := 0; run < 2; run++ {
		var b strings.Builder
		es := &erofsfsState{ov: &overlayState{tf: &tmpfsState{}}, dir: tmp, images: map[string][]byte{}}
		for _, script := range scripts {
			for _, line := range strings.Split(strings.TrimSpace(script), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				if os.Getenv("VT_TRACE") != "" {
					fmt.Fprintln(os.Stderr, line)
				}
				fmt.Fprintf(&b, "%s => %s\n", line, es.run(line))
			}
		}
		for _, fd := range es.ov.tf.vt.fds {
			fd.DecRef(es.ov.tf.vt.ctx)
		}
		es.ov.tf.idle()
		if es.ov.tf.mf != nil {
			es.ov.tf.mf.Destroy()
		}
		outs = append(outs, b.String())
		if outs[run] != outs[0] {
			return fmt.Errorf("erofsfs scripts are not deterministic: run %d differs", run)
		}
	}
	return createText(filepath.Join(dir, "scripts.txt"), func(w *bufio.Writer) {
		w.WriteString(outs[0])
	})
}
