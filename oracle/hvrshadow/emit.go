//go:build ignore

// Emitter for the shadow build of pkg/sentry/platform/hvcommon/regions.go
// (see golden_hvregions.go). Each operation prints as "> op args", then the
// backend calls it made, its result ("= ..."), and a dump of the RegionMap
// and RegionUser state. Host addresses print relative to a 2 MiB aligned
// arena ("a<off>"), to a private copy ("c<id>"), or as fake addresses that
// no memory backs ("x<addr>").

package main

import (
	"bufio"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unsafe"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

const (
	hvrArenaSize = 32 << 20
	hvrFakeBase  = uintptr(0x7f00_0000_1000_0000)
)

var hvrHex = regexp.MustCompile(`0x[0-9a-f]+`)

var hvrSeqs = map[*ownerRegions]int{}
var hvrSeqNext int

func hvrOwnerAdded(o *ownerRegions) {
	hvrSeqNext++
	hvrSeqs[o] = hvrSeqNext
}

func hvrOwnerOrder(m map[memmap.File]*ownerRegions) []*ownerRegions {
	out := make([]*ownerRegions, 0, len(m))
	for _, o := range m {
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool { return hvrSeqs[out[i]] < hvrSeqs[out[j]] })
	return out
}

func hvrByGPA[V any](m map[*Region]V) []*Region {
	out := make([]*Region, 0, len(m))
	for r := range m {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].gpa < out[j].gpa })
	return out
}

var (
	hvrErrClosed    = errors.New("test: closed")
	hvrErrExhausted = errors.New("test: gpa exhausted")
	hvrErrRejected  = errors.New("test: rejected")
	hvrErrRefused   = errors.New("test: refused")
	hvrErrMap       = errors.New("test: map failed")
	hvrErrCopyMap   = errors.New("test: copy map failed")
	hvrErrUnmap     = errors.New("test: unmap failed")
	hvrErrAlloc     = errors.New("test: alloc failed")
	hvrErrFree      = errors.New("test: free failed")
)

type hvrFile struct {
	memmap.File
	name string
}

type hvrImmFile struct {
	hvrFile
	imm bool
}

func (f *hvrImmFile) ImmutableReadOnly() bool { return f.imm }

type hvrChunkFile struct {
	hvrFile
	env    *hvrEnv
	chunks [][2]uint64
}

func (f *hvrChunkFile) TotalSize() uint64 {
	var n uint64
	for _, c := range f.chunks {
		n += c[1]
	}
	return n
}

func (f *hvrChunkFile) MapInternal(memmap.FileRange, hostarch.AccessType) (safemem.BlockSeq, error) {
	var bs []safemem.Block
	for _, c := range f.chunks {
		bs = append(bs, safemem.BlockFromSafeSlice(f.env.arena[c[0]:c[0]+c[1]]))
	}
	return safemem.BlockSeqFromSlice(bs), nil
}

type hvrBackend struct {
	env         *hvrEnv
	refuseLo    uint64
	refuseHi    uint64
	refuseFake  bool
	failMap     string
	failUnmap   bool
	failAlloc   bool
	failCopyMap bool
	failFree    bool
}

func (b *hvrBackend) MapHost(host uintptr, gpa uint64, size uintptr, writable bool) error {
	e := b.env
	name := e.hostName(host)
	var err error
	switch {
	case strings.HasPrefix(name, "c"):
		if b.failCopyMap {
			err = hvrErrCopyMap
		}
	case name == b.failMap:
		err = hvrErrMap
	case strings.HasPrefix(name, "a"):
		off := uint64(host - e.base)
		if off >= b.refuseLo && off < b.refuseHi {
			err = hvrErrRefused
		}
	default:
		if b.refuseFake {
			err = hvrErrRefused
		}
	}
	e.p("  map %s %x %x %d -> %s", name, gpa, size, hvrB(writable), hvrErrText(err))
	return err
}

func (b *hvrBackend) UnmapGPA(gpa uint64, size uintptr) error {
	var err error
	if b.failUnmap {
		err = hvrErrUnmap
	}
	b.env.p("  unmap %x %x -> %s", gpa, size, hvrErrText(err))
	return err
}

func (b *hvrBackend) RefusedMemory(err error) bool { return errors.Is(err, hvrErrRefused) }

func (b *hvrBackend) AllocCopy(size uintptr) ([]byte, error) {
	if b.failAlloc {
		b.env.p("  alloc %x -> %s", size, hvrErrAlloc)
		return nil, hvrErrAlloc
	}
	mem := make([]byte, size)
	b.env.copies = append(b.env.copies, mem)
	b.env.p("  alloc %x -> c%d", size, len(b.env.copies)-1)
	return mem, nil
}

func (b *hvrBackend) FreeCopy(mem []byte) error {
	id := b.env.copyID(mem)
	b.env.copies[id] = nil
	var err error
	if b.failFree {
		err = hvrErrFree
	}
	b.env.p("  free c%d -> %s", id, hvrErrText(err))
	return err
}

type hvrEnv struct {
	w       *bufio.Writer
	arena   []byte
	base    uintptr
	m       *RegionMap
	be      *hvrBackend
	files   map[string]memmap.File
	names   map[memmap.File]string
	users   [4]RegionUser
	copies  [][]byte
	allocs  []uint64
	errsSet bool
}

func (e *hvrEnv) p(format string, v ...any) {
	fmt.Fprintf(e.w, format, v...)
	e.w.WriteByte('\n')
}

func hvrB(b bool) int {
	if b {
		return 1
	}
	return 0
}

func hvrErrText(err error) string {
	if err == nil {
		return "ok"
	}
	return strings.ReplaceAll(err.Error(), "\n", "|")
}

func (e *hvrEnv) copyID(mem []byte) int {
	for i, c := range e.copies {
		if c != nil && unsafe.SliceData(c) == unsafe.SliceData(mem) {
			return i
		}
	}
	panic("unknown copy")
}

func (e *hvrEnv) hostName(host uintptr) string {
	if host >= e.base && host < e.base+hvrArenaSize {
		return fmt.Sprintf("a%x", host-e.base)
	}
	for i, c := range e.copies {
		if c == nil {
			continue
		}
		start := uintptr(unsafe.Pointer(unsafe.SliceData(c)))
		if host >= start && host < start+uintptr(len(c)) {
			if host == start {
				return fmt.Sprintf("c%d", i)
			}
			return fmt.Sprintf("c%d+%x", i, host-start)
		}
	}
	return fmt.Sprintf("x%x", host)
}

func (e *hvrEnv) errLine(err error) string {
	var is []string
	for _, s := range []struct {
		n string
		e error
	}{{"closed", hvrErrClosed}, {"exhausted", hvrErrExhausted}, {"rejected", hvrErrRejected}, {"refused", hvrErrRefused}, {"map", hvrErrMap}, {"copymap", hvrErrCopyMap}, {"unmap", hvrErrUnmap}, {"alloc", hvrErrAlloc}, {"free", hvrErrFree}} {
		if errors.Is(err, s.e) {
			is = append(is, s.n)
		}
	}
	// Messages quote host addresses; name them as hostName does.
	text := hvrHex.ReplaceAllStringFunc(hvrErrText(err), func(h string) string {
		v, _ := strconv.ParseUint(h[2:], 16, 64)
		if n := e.hostName(uintptr(v)); n[0] != 'x' {
			return "{" + n + "}"
		}
		return h
	})
	return fmt.Sprintf("err %s [%s]", text, strings.Join(is, " "))
}

func (e *hvrEnv) file(name string) memmap.File {
	if name == "nil" {
		return nil
	}
	if f, ok := e.files[name]; ok {
		return f
	}
	var f memmap.File
	switch name[0] {
	case 't':
		f = &hvrFile{name: name}
	case 'i':
		f = &hvrImmFile{hvrFile: hvrFile{name: name}, imm: true}
	case 'm':
		f = &hvrImmFile{hvrFile: hvrFile{name: name}}
	case 'c':
		f = &hvrChunkFile{hvrFile: hvrFile{name: name}, env: e}
	default:
		panic("bad file " + name)
	}
	e.files[name] = f
	e.names[f] = name
	return f
}

func hvrX(s string) uint64 {
	v, err := strconv.ParseUint(s, 16, 64)
	if err != nil {
		panic(err)
	}
	return v
}

// blocks parses "a<off>+<len>[:<slicelen>]" (arena memory) and
// "x<addr>+<len>" (fake address, no slice).
func (e *hvrEnv) blocks(args []string) []HostBlock {
	var out []HostBlock
	for _, a := range args {
		addrLen, sliceLen, hasSlice := strings.Cut(a[1:], ":")
		as, ls, _ := strings.Cut(addrLen, "+")
		addr, n := hvrX(as), hvrX(ls)
		if a[0] == 'x' {
			out = append(out, HostBlock{Addr: uintptr(addr), Len: uintptr(n)})
			continue
		}
		sl := n
		if hasSlice {
			sl = hvrX(sliceLen)
		}
		b := HostBlock{Addr: e.base + uintptr(addr), Len: uintptr(n)}
		if sl > 0 {
			b.Slice = e.arena[addr : addr+sl]
		}
		out = append(out, b)
	}
	return out
}

func (e *hvrEnv) seq(args []string) safemem.BlockSeq {
	var bs []safemem.Block
	for _, a := range args {
		as, ls, _ := strings.Cut(a[1:], "+")
		addr, n := hvrX(as), hvrX(ls)
		bs = append(bs, safemem.BlockFromSafeSlice(e.arena[addr:addr+n]))
	}
	return safemem.BlockSeqFromSlice(bs)
}

func hvrGPA(r *Region) string {
	if r == nil {
		return "-"
	}
	return fmt.Sprintf("%x", r.gpa)
}

func hvrRegions(rs []*Region) string {
	var s []string
	for _, r := range rs {
		s = append(s, hvrGPA(r))
	}
	return "[" + strings.Join(s, " ") + "]"
}

func hvrRuns(runs []GPARun) string {
	var s []string
	for _, r := range runs {
		s = append(s, fmt.Sprintf("%x+%x@%s", r.GPA, r.Size, hvrGPA(r.region)))
	}
	return "[" + strings.Join(s, " ") + "]"
}

func (e *hvrEnv) region(r *Region) string {
	s := fmt.Sprintf("%x:%s+%x:w%d:r%d:i%d", r.gpa, e.hostName(r.host), r.size, hvrB(r.writable), r.refs, hvrB(r.inIdle))
	if r.copied != nil {
		var f strings.Builder
		for _, b := range r.filled {
			f.WriteByte('0' + byte(hvrB(b)))
		}
		s += fmt.Sprintf(":c%d:%s", e.copyID(r.copied), f.String())
	}
	return s
}

func (e *hvrEnv) list(l regionList) string {
	var s []string
	for _, r := range l {
		s = append(s, e.region(r))
	}
	return "[" + strings.Join(s, " ") + "]"
}

func (e *hvrEnv) owner(name string, o *ownerRegions) {
	e.p("O %s p%d c%d ct=%x use=%d st%d rw=%s ro=%s", name, hvrB(o.persistent), hvrB(o.cacheReadOnly), o.chunkTotal, o.inUse, hvrB(o.stored), e.list(o.rw), e.list(o.ro))
}

func (e *hvrEnv) dump() {
	m := e.m
	var free []string
	for _, s := range m.free {
		free = append(free, fmt.Sprintf("%x-%x", s.Start, s.End))
	}
	var lru []string
	for r := m.idleHead; r != nil; r = r.idleNext {
		lru = append(lru, hvrGPA(r))
	}
	e.p("S free=[%s] next=%x count=%d idle=%x lru=[%s] closed=%d", strings.Join(free, " "), m.next, m.count, m.idleCopyBytes, strings.Join(lru, " "), hvrB(m.closed))
	var names []string
	for f := range m.owners {
		names = append(names, e.names[f])
	}
	sort.Strings(names)
	for _, n := range names {
		o := m.owners[e.files[n]]
		e.owner(n, o)
	}
	for _, o := range m.unowned {
		e.owner("nil", o)
	}
	for i := range e.users {
		u := &e.users[i]
		if len(u.set) == 0 && u.last == nil && len(u.extents) == 0 && len(u.extCounts) == 0 {
			continue
		}
		var set []string
		for _, r := range hvrByGPA(u.set) {
			set = append(set, hvrGPA(r))
		}
		var ext []string
		for _, x := range u.extents {
			ext = append(ext, fmt.Sprintf("%x-%x@%s", x.start, x.end, hvrGPA(x.region)))
		}
		var cnt []string
		for _, r := range hvrByGPA(u.extCounts) {
			cnt = append(cnt, fmt.Sprintf("%s:%d", hvrGPA(r), u.extCounts[r]))
		}
		e.p("U%d last=%s set=[%s] ext=[%s] cnt=[%s]", i, hvrGPA(u.last), strings.Join(set, " "), strings.Join(ext, " "), strings.Join(cnt, " "))
	}
}

func (e *hvrEnv) user(s string) *RegionUser {
	if s == "u-" {
		return nil
	}
	i, err := strconv.Atoi(s[1:])
	if err != nil {
		panic(err)
	}
	return &e.users[i]
}

func hvrFNV(b []byte) uint64 {
	h := uint64(14695981039346656037)
	for _, c := range b {
		h ^= uint64(c)
		h *= 1099511628211
	}
	return h
}

func (e *hvrEnv) run(op string) {
	e.p("> %s", op)
	a := strings.Fields(op)
	switch a[0] {
	case "new":
		kv := map[string]string{}
		for _, f := range a[1:] {
			k, v, _ := strings.Cut(f, "=")
			kv[k] = v
		}
		cfg := RegionMapConfig{
			Granule:          uintptr(hvrX(kv["g"])),
			Base:             hvrX(kv["base"]),
			Limit:            hvrX(kv["limit"]),
			SeparateReadOnly: kv["sep"] == "1",
			MaxIdleCopyBytes: hvrX(kv["idle"]),
		}
		if kv["prefix"] != "-" {
			cfg.LogPrefix = kv["prefix"]
		}
		if kv["errs"] == "1" {
			cfg.ErrClosed, cfg.ErrExhausted, cfg.ErrRejected = hvrErrClosed, hvrErrExhausted, hvrErrRejected
		}
		e.be = &hvrBackend{env: e}
		e.m = NewRegionMap(e.be, cfg)
		e.files = map[string]memmap.File{}
		e.names = map[memmap.File]string{}
		e.users = [4]RegionUser{}
		e.allocs = nil
	case "be":
		switch a[1] {
		case "refuse":
			e.be.refuseLo, e.be.refuseHi = hvrX(a[2]), hvrX(a[3])
		case "refusefake":
			e.be.refuseFake = a[2] == "1"
		case "failmap":
			e.be.failMap = a[2]
		case "failunmap":
			e.be.failUnmap = a[2] == "1"
		case "failalloc":
			e.be.failAlloc = a[2] == "1"
		case "failcopymap":
			e.be.failCopyMap = a[2] == "1"
		case "failfree":
			e.be.failFree = a[2] == "1"
		default:
			panic(op)
		}
	case "chunk":
		f := e.file(a[1]).(*hvrChunkFile)
		f.chunks = append(f.chunks, [2]uint64{hvrX(a[2]), hvrX(a[3])})
	case "resolve", "resolveseq":
		u, f, w := e.user(a[1]), e.file(a[2]), a[3] == "w"
		var runs []GPARun
		var err error
		if a[0] == "resolve" {
			runs, err = e.m.ResolveBlocks(u, f, e.blocks(a[4:]), w)
		} else {
			runs, err = e.m.Resolve(u, f, e.seq(a[4:]), w)
		}
		if err != nil {
			e.p("= %s", e.errLine(err))
		} else {
			e.p("= runs=%s reserve=%d", hvrRuns(runs), ReserveForRuns(runs))
		}
	case "pin", "pinseq":
		u, f, w, gva := e.user(a[1]), e.file(a[2]), a[3] == "w", hvrX(a[4])
		var runs []GPARun
		var err error
		if a[0] == "pin" {
			runs, err = e.m.ResolvePinnedBlocks(u, f, e.blocks(a[5:]), w)
		} else {
			runs, err = e.m.ResolvePinned(u, f, e.seq(a[5:]), w)
		}
		if err != nil {
			e.p("= %s", e.errLine(err))
			break
		}
		acq, drop := u.RecordRuns(gva, runs)
		e.p("= runs=%s acq=%s drop=%s", hvrRuns(runs), hvrRegions(acq), hvrRegions(drop))
		e.m.FinishPin(runs, acq, drop)
	case "clear":
		u := e.user(a[1])
		dropped := u.ClearRange(hvrX(a[2]), hvrX(a[3]))
		e.p("= drop=%s", hvrRegions(dropped))
		e.m.ReleaseRegions(dropped)
	case "release":
		e.m.Release(e.user(a[1]))
	case "evict":
		e.m.EvictIdle()
	case "markclosed":
		e.m.MarkClosed()
	case "freeafter":
		e.m.FreeAfterDestroy()
	case "close":
		err := e.m.Close()
		if err != nil {
			e.p("= %s", e.errLine(err))
		} else {
			e.p("= ok")
		}
	case "alloc":
		gpa, err := e.m.AllocGPAForTest(hvrX(a[1]))
		if err != nil {
			e.p("= %s", e.errLine(err))
		} else {
			e.p("= %x", gpa)
		}
	case "freegpa":
		e.m.FreeGPAForTest(hvrX(a[1]), hvrX(a[2]))
	case "counts":
		e.p("= regions=%d copies=%d idle=%x", e.m.RegionCount(), e.m.CopyCount(), e.m.IdleCopyBytes())
	case "regions":
		var s []string
		for _, r := range e.m.RegionsOfForTest(e.file(a[1])) {
			c := "-"
			if r.Copied() != nil {
				c = fmt.Sprintf("c%d", e.copyID(r.Copied()))
			}
			s = append(s, fmt.Sprintf("%x:%s+%x:%s", r.GPA(), e.hostName(r.Host()), r.Size(), c))
		}
		e.p("= [%s]", strings.Join(s, " "))
	case "hash":
		var s []string
		for i, c := range e.copies {
			if c != nil {
				s = append(s, fmt.Sprintf("c%d=%x", i, hvrFNV(c)))
			}
		}
		e.p("= [%s]", strings.Join(s, " "))
	case "seq":
		var s []string
		for _, b := range HostBlocksFromSeq(e.seqWithEmpty(a[1:])) {
			s = append(s, fmt.Sprintf("%s+%x:%x", e.hostName(b.Addr), b.Len, len(b.Slice)))
		}
		e.p("= [%s]", strings.Join(s, " "))
	case "gparun":
		var runs []GPARun
		for _, x := range a[1:] {
			g, n, _ := strings.Cut(x, "+")
			runs = AppendGPARun(runs, hvrX(g), hvrX(n))
		}
		e.p("= %s reserve=%d", hvrRuns(runs), ReserveForRuns(runs))
	default:
		panic(op)
	}
	e.dump()
}

// seqWithEmpty is seq, but "e" adds an empty block.
func (e *hvrEnv) seqWithEmpty(args []string) safemem.BlockSeq {
	var bs []safemem.Block
	for _, a := range args {
		if a == "e" {
			bs = append(bs, safemem.Block{})
			continue
		}
		as, ls, _ := strings.Cut(a[1:], "+")
		addr, n := hvrX(as), hvrX(ls)
		bs = append(bs, safemem.BlockFromSafeSlice(e.arena[addr:addr+n]))
	}
	return safemem.BlockSeqFromSlice(bs)
}

func hvrNew(g uint64, limitPages uint64, sep bool, idle uint64, errs bool) string {
	return fmt.Sprintf("new g=%x base=140000000 limit=%x sep=%d idle=%x prefix=test errs=%d", g, 0x140000000+limitPages*g, hvrB(sep), idle, hvrB(errs))
}

// scripted holds hand-written scenarios for each branch of regions.go.
var hvrScripted = []string{
	// Two files at the same host address (regions_test.go).
	hvrNew(0x1000, 0x40000, true, 0, true),
	"pin u0 t1 r 400000 x7f00000000000000+4000",
	"clear u0 400000 404000",
	"pin u0 t2 r 400000 x7f00000000000000+4000",
	"release u0",
	"counts",
	// Extent bookkeeping: merges, splits, punches.
	"pin u0 t1 r 400000 a0+4000",
	"pin u0 t1 r 404000 a4000+4000",
	"pin u0 t1 r 408000 a8000+2000",
	"pin u0 t1 r 408000 a8000+1000",
	"pin u0 t1 w 40c000 a8000+4000",
	"pin u1 t1 r 500000 a0+c000",
	"clear u0 401000 402000",
	"clear u0 400000 401000",
	"clear u0 403000 40a000",
	"pin u0 t1 r 402000 a1000+1000",
	"pin u0 t1 r 401000 a0+1000",
	"clear u0 0 ffffffffffff",
	"clear u0 0 0",
	"clear u1 504000 508000",
	"pin u1 t1 r 504000 a4000+4000",
	"pin u1 t2 r 504000 a4000+4000",
	"pin u1 t1 r 600000 a4000+1000 a8000+1000 a5000+1000",
	"release u1",
	"counts",
	// Non-pinned resolve, nil user, nil file, write and read lists.
	"resolve u2 t3 r a10000+3000 a20000+1000",
	"resolve u2 t3 w a10000+1000",
	"resolve u- t3 r a30000+1000",
	"resolve u2 nil r a40000+2000",
	"resolve u2 nil w a40000+2000",
	"resolve u3 t3 r a10000+3000 a10000+0 a20000+1000",
	"resolve u2 t3 r a10800+1000",
	"resolve u2 t3 r a10000+1800",
	"regions t3",
	"regions t9",
	"release u2",
	"release u3",
	"evict",
	"counts",
	// GPA allocator.
	hvrNew(0x1000, 0x40, true, 0, true),
	"alloc 1000",
	"alloc 3000",
	"alloc 1000",
	"alloc 8000",
	"freegpa 140001000 3000",
	"alloc 2000",
	"alloc 2000",
	"freegpa 140000000 1000",
	"freegpa 140004000 1000",
	"freegpa 140005000 8000",
	"alloc 40000",
	"alloc 3f000",
	"alloc 2000",
	// Large-page alignment and fallback.
	hvrNew(0x1000, 0x800, true, 0, true),
	"alloc 1000",
	"pin u0 t1 r 400000 a200000+200000",
	"pin u0 t1 r 800000 a401000+200000",
	"pin u0 t1 r c00000 a600000+200000",
	"release u0",
	hvrNew(0x1000, 0x201, true, 0, true),
	"alloc 1000",
	"pin u0 t1 r 400000 a200000+200000",
	"release u0",
	// Exhaustion, then eviction of idle regions during allocation.
	hvrNew(0x1000, 0x8, true, 0, false),
	"resolve u0 t1 r a0+4000",
	"resolve u0 t1 r a10000+4000",
	"resolve u- t2 r a20000+4000",
	"pin u1 t3 r 400000 a30000+4000",
	"pin u1 t3 r 400000 a30000+8000",
	"release u0",
	"resolve u- t2 r a20000+4000",
	"pin u1 t3 r 400000 a40000+2000",
	"close",
	"resolve u0 t1 r a0+4000",
	"pin u1 t3 r 400000 a0+1000",
	"release u1",
	"counts",
	"close",
	// Default error messages and prefixes.
	"new g=1000 base=0 limit=2000 sep=1 idle=0 prefix=- errs=0",
	"resolve u0 t1 r a1+1000",
	"resolve u0 t1 r a0+1001",
	"resolve u0 t1 r a0+3000",
	"markclosed",
	"resolve u0 t1 r a0+1000",
	"new g=1000 base=0 limit=2000 sep=1 idle=0 prefix=- errs=0",
	"be refuse 0 100000",
	"resolve u0 t1 r a0+1000",
	"resolve u0 t1 w a0+1000",
	"be failmap a0",
	"resolve u0 t1 w a0+1000",
	"close",
	"new g=1000 base=0 limit=10000 sep=1 idle=0 prefix=hv errs=0",
	"be failmap a1000",
	"resolve u0 t1 w a1000+1000",
	"be refuse 0 100000",
	"be failmap -",
	"resolve u0 t1 r a1000+1000",
	"resolve u0 t1 w a1000+1000",
	"be failunmap 1",
	"release u0",
	"be failunmap 0",
	"evict",
	"counts",
	// Private copies, fills, and the idle cache of immutable files.
	hvrNew(0x4000, 0x1000, true, 0x10000, true),
	"be refuse 100000 200000",
	"pin u0 i1 r 400000 a100000+4000",
	"hash",
	"pin u0 i1 r 404000 a104000+2000",
	"pin u0 i1 r 404000 a105000+2000:1000",
	"pin u0 i1 r 404000 a106000+1000:0",
	"pin u0 i1 r 404000 a106000+1000",
	"pin u0 i1 w 404000 a106000+1000",
	"hash",
	"resolve u1 i1 r a100000+1000 a200000+1000",
	"pin u0 i2 r 500000 a110000+4000",
	"pin u0 i3 r 600000 a120000+8000",
	"pin u0 m1 r 700000 a130000+4000",
	"clear u0 0 ffffffffffff",
	"counts",
	"hash",
	"pin u1 i1 r 400000 a100000+1000",
	"pin u0 i2 r 400000 a110000+1000",
	"pin u0 i4 r 500000 a140000+4000",
	"pin u0 i5 r 600000 a150000+4000",
	"clear u0 0 ffffffffffff",
	"pin u0 i6 r 400000 a160000+14000",
	"clear u0 0 ffffffffffff",
	"release u1",
	"counts",
	"evict",
	"counts",
	"pin u0 i1 r 400000 a1fc000+8000",
	"release u0",
	"be failalloc 1",
	"pin u0 i7 r 400000 a170000+4000",
	"be failalloc 0",
	"be failcopymap 1",
	"pin u0 i7 r 400000 a170000+4000",
	"be failcopymap 0",
	"be failfree 1",
	"pin u0 m2 r 400000 a170000+4000",
	"release u0",
	"pin u0 i8 r 400000 a180000+4000",
	"pin u0 i9 r 500000 a190000+4000",
	"clear u0 0 ffffffffffff",
	"freeafter",
	"counts",
	"pin u0 i8 r 400000 a180000+4000",
	"be failfree 0",
	"pin u0 i9 r 500000 a1a0000+4000",
	"resolve u1 t1 r a0+4000",
	"close",
	"close",
	"release u0",
	"release u1",
	"evict",
	"counts",
	// Same with SeparateReadOnly off: copies are never used for writes.
	hvrNew(0x1000, 0x1000, false, 0x8000, false),
	"be refuse 100000 200000",
	"pin u0 i1 r 400000 a100000+2000",
	"pin u0 i1 w 400000 a100000+2000",
	"resolve u0 t1 r a0+2000",
	"resolve u0 t1 w a0+3000",
	"clear u0 0 ffffffffffff",
	"release u0",
	"be refusefake 1",
	"pin u0 i2 r 400000 x7f00000000100000+2000",
	"clear u0 0 ffffffffffff",
	"counts",
	"evict",
	// Chunked (persistent) files.
	hvrNew(0x1000, 0x10000, true, 0, true),
	"chunk c1 400000 200000",
	"chunk c1 a00000 100000",
	"pin u0 c1 r 400000 a400000+4000",
	"pin u0 c1 r 404000 a400000+1000 a401000+1000",
	"resolve u1 c1 r aa00000+2000",
	"resolve u1 c1 r a700000+1000",
	"pin u0 t1 r 600000 a0+1000",
	"chunk c1 c00000 3000",
	"pin u0 c1 w 400000 a400000+1000",
	"pin u0 c1 r 400000 ac00000+3000",
	"clear u0 0 ffffffffffff",
	"release u1",
	"evict",
	"pin u0 c1 r 400000 a400000+1000",
	"release u0",
	"regions c1",
	"close",
	hvrNew(0x1000, 0x10000, false, 0, true),
	"chunk c2 0 8000",
	"be failmap a4000",
	"resolve u0 c2 r a0+1000",
	"resolve u0 c2 r a5000+1000",
	"be failmap -",
	"resolve u0 c2 r a6000+1000",
	"release u0",
	"evict",
	// HostBlocksFromSeq and seq-based resolve.
	hvrNew(0x1000, 0x1000, true, 0, true),
	"seq",
	"seq a0+1000",
	"seq a0+1000 e a2000+3000 e",
	"seq e a5000+1000",
	"resolveseq u0 t1 r a0+2000 a3000+1000",
	"pinseq u1 t1 w 400000 a4000+2000 a6000+1000",
	"resolveseq u0 t1 r",
	"release u0",
	"release u1",
	// GPARun coalescing.
	"gparun",
	"gparun 1000+1000 2000+1000 4000+1000 5000+0 5000+3000",
	"gparun 0+400000 400000+1000",
}

func (e *hvrEnv) randomBlocks(r *rand.Rand) string {
	var bs []string
	for k := 1 + r.IntN(3); k > 0; k-- {
		switch r.IntN(10) {
		case 0:
			bs = append(bs, fmt.Sprintf("a%x+200000", uint64(1+r.IntN(4))<<21))
		case 1:
			bs = append(bs, fmt.Sprintf("x%x+%x", uint64(hvrFakeBase)+uint64(r.IntN(64))*0x1000, uint64(1+r.IntN(4))*0x1000))
		default:
			bs = append(bs, fmt.Sprintf("a%x+%x", uint64(r.IntN(512))*0x1000, uint64(1+r.IntN(8))*0x1000))
		}
	}
	return strings.Join(bs, " ")
}

func (e *hvrEnv) random(r *rand.Rand) {
	files := []string{"t1", "t2", "i1", "i2", "i3", "m1", "c1", "nil"}
	for round := 0; round < 12; round++ {
		g := []uint64{0x1000, 0x1000, 0x4000, 0x10000}[r.IntN(4)]
		limit := []uint64{0x40, 0x200, 0x2000}[r.IntN(3)]
		e.run(hvrNew(g, limit, r.IntN(4) != 0, []uint64{0, 0x8000, 0x40000}[r.IntN(3)], r.IntN(2) == 0))
		e.run(fmt.Sprintf("be refuse %x %x", uint64(r.IntN(4))<<20, uint64(2+r.IntN(4))<<20))
		e.run(fmt.Sprintf("chunk c1 %x %x", uint64(10+r.IntN(4))<<20, uint64(1+r.IntN(2))<<20))
		for k := 0; k < 120; k++ {
			u := fmt.Sprintf("u%d", r.IntN(4))
			f := files[r.IntN(len(files))]
			w := "r"
			if r.IntN(4) == 0 {
				w = "w"
			}
			switch op := r.IntN(20); {
			case op < 9:
				if f == "nil" {
					f = "t1"
				}
				e.run(fmt.Sprintf("pin %s %s %s %x %s", u, f, w, 0x400000+uint64(r.IntN(64))*0x1000, e.randomBlocks(r)))
			case op < 12:
				if r.IntN(3) == 0 {
					u = "u-"
				}
				e.run(fmt.Sprintf("resolve %s %s %s %s", u, f, w, e.randomBlocks(r)))
			case op < 15:
				s := 0x400000 + uint64(r.IntN(80))*0x1000
				e.run(fmt.Sprintf("clear %s %x %x", u, s, s+uint64(1+r.IntN(16))*0x1000))
			case op < 16:
				e.run("release " + u)
			case op < 17:
				e.run("evict")
			case op < 18:
				e.run(fmt.Sprintf("be failunmap %d", hvrB(r.IntN(6) == 0)))
			case op < 19:
				e.run("counts")
			default:
				if r.IntN(8) == 0 {
					e.run(fmt.Sprintf("chunk c1 %x %x", uint64(14+r.IntN(4))<<20, uint64(1+r.IntN(4))<<12))
				} else {
					e.run("hash")
				}
			}
		}
		for i := 0; i < 4; i++ {
			e.run(fmt.Sprintf("release u%d", i))
		}
		e.run("counts")
		e.run("close")
	}
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	raw := make([]byte, hvrArenaSize+(2<<20))
	skip := int(-uintptr(unsafe.Pointer(&raw[0])) & uintptr(2<<20-1))
	e := &hvrEnv{w: w, arena: raw[skip : skip+hvrArenaSize : skip+hvrArenaSize]}
	e.base = uintptr(unsafe.Pointer(&e.arena[0]))
	for i := range e.arena {
		v := uint64(i) + (uint64(i)>>12)*31
		e.arena[i] = byte(v%251 + 1)
	}
	for _, op := range hvrScripted {
		e.run(op)
	}
	e.random(rand.New(rand.NewPCG(0x68767265, 0x67696f6e)))
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
