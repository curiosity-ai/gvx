package main

// Golden data for pkg/sentry/mm. A random scenario driver runs a real
// mm.MemoryManager on a memfd-backed pgalloc.MemoryFile with a fake platform
// whose AddressSpace records MapFile and Unmap calls (and, in some
// scenarios, serves AddressSpace I/O from what it mapped). It prints every
// input it draws, the result, the recorded address space calls, and dumps
// of the vma and pma sets read with reflect and unsafe.
// tests/Gvx.Tests/MmGoldenTests.cs replays it.

import (
	"bufio"
	"bytes"
	"fmt"
	"hash/fnv"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"unsafe"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel/shm"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/mm"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/usermem"
)

func init() { registerGolden("mm", goldenMm) }

// mmWindow is where the driver places most fixed mappings and accesses, so
// that operations overlap. It starts at MAP_32BIT's lower bound.
const (
	mmWindow     = 0x40000000
	mmWindowSize = 32 << 20
)

// mmLog collects the address space calls of one operation.
type mmLog struct{ lines []string }

func (l *mmLog) add(format string, args ...any) {
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

// mmPlatform is a fake platform.Platform. Methods the memory manager does
// not call panic through the nil embedded interface.
type mmPlatform struct {
	platform.Platform
	asio      bool
	hostBlock bool
	mapUnit   uint64
	log       *mmLog
	names     *mmNames
	nextAS    int
}

func (p *mmPlatform) SupportsAddressSpaceIO() bool  { return p.asio }
func (p *mmPlatform) MapUnit() uint64               { return p.mapUnit }
func (p *mmPlatform) MinUserAddress() hostarch.Addr { return 0x10000 }
func (p *mmPlatform) MaxUserAddress() hostarch.Addr { return 0x7fffffff0000 }
func (p *mmPlatform) NewAddressSpace(opts platform.AddressSpaceOptions) (platform.AddressSpace, error) {
	as := &mmAS{id: p.nextAS, p: p, pages: map[hostarch.Addr]mmPage{}}
	p.nextAS++
	p.log.add("as%d new %v", as.id, opts.DisableSyscallPatching)
	if p.hostBlock {
		return mmHBAS{as}, nil
	}
	return as, nil
}

// mmHBPlatform is an mmPlatform that maps 16 KiB host blocks.
type mmHBPlatform struct{ *mmPlatform }

func (p *mmHBPlatform) HostBlockSize() uint64 { return 0x4000 }

// mmHBAS is an mmAS that owns the spare pages of host blocks.
type mmHBAS struct{ *mmAS }

func (as mmHBAS) AdoptHostBlock(addr hostarch.Addr, f memmap.File, fr memmap.FileRange, spare uint8) {
	as.p.log.add("as%d adopt %#x %s %#x-%#x %x", as.id, addr, as.p.names.file(f), fr.Start, fr.End, spare)
}

func (as mmHBAS) ReleaseHostBlocks(ar hostarch.AddrRange) {
	as.p.log.add("as%d releasehb %#x-%#x", as.id, ar.Start, ar.End)
}

// mmHolePlatform adds address holes to mmPlatform.
type mmHolePlatform struct {
	*mmPlatform
	holes []hostarch.AddrRange
}

func (p *mmHolePlatform) UserAddressHoles() []hostarch.AddrRange { return p.holes }

// mmPage is one page that an mmAS maps.
type mmPage struct {
	f   memmap.File
	off uint64
	at  hostarch.AccessType
}

// mmAS is a fake platform.AddressSpace that records calls. With asio it
// serves AddressSpace I/O through the internal mappings of what it maps,
// and faults on pages it does not map.
type mmAS struct {
	id    int
	p     *mmPlatform
	pages map[hostarch.Addr]mmPage
}

func (as *mmAS) MapFile(addr hostarch.Addr, f memmap.File, fr memmap.FileRange, at hostarch.AccessType, precommit bool) error {
	as.p.log.add("as%d map %#x %s %#x-%#x %s %v", as.id, addr, as.p.names.file(f), fr.Start, fr.End, at, precommit)
	for off := uint64(0); off < fr.Length(); off += hostarch.PageSize {
		as.pages[addr+hostarch.Addr(off)] = mmPage{f, fr.Start + off, at}
	}
	return nil
}

func (as *mmAS) Unmap(addr hostarch.Addr, length uint64) {
	as.p.log.add("as%d unmap %#x %#x", as.id, addr, length)
	end := addr + hostarch.Addr(length)
	for a := range as.pages {
		if a >= addr && a < end {
			delete(as.pages, a)
		}
	}
}

func (as *mmAS) Release()                                                       { as.p.log.add("as%d release", as.id) }
func (as *mmAS) PreFork()                                                       {}
func (as *mmAS) PostFork()                                                      {}
func (as *mmAS) PrepareForPtrace(context.Context, platform.MemoryManager) error { return nil }
func (as *mmAS) UserModifiedGS(context.Context, platform.MemoryManager) error   { return nil }

// block returns the internal mapping of the page at addr for access at, or
// a segmentation fault.
func (as *mmAS) block(addr hostarch.Addr, at hostarch.AccessType) (safemem.Block, error) {
	pg, ok := as.pages[addr.RoundDown()]
	if !ok || !pg.at.SupersetOf(at) {
		return safemem.Block{}, platform.SegmentationFault{Addr: addr}
	}
	bs, err := pg.f.MapInternal(memmap.FileRange{Start: pg.off, End: pg.off + hostarch.PageSize}, at)
	if err != nil {
		panic(err)
	}
	return bs.Head().DropFirst64(uint64(addr.PageOffset())), nil
}

func (as *mmAS) CopyOut(addr hostarch.Addr, src []byte) (int, error) {
	done := 0
	for done < len(src) {
		b, err := as.block(addr+hostarch.Addr(done), hostarch.Write)
		if err != nil {
			return done, err
		}
		n, _ := safemem.Copy(b, safemem.BlockFromSafeSlice(src[done:]))
		done += n
	}
	return done, nil
}

func (as *mmAS) CopyIn(addr hostarch.Addr, dst []byte) (int, error) {
	done := 0
	for done < len(dst) {
		b, err := as.block(addr+hostarch.Addr(done), hostarch.Read)
		if err != nil {
			return done, err
		}
		n, _ := safemem.Copy(safemem.BlockFromSafeSlice(dst[done:]), b)
		done += n
	}
	return done, nil
}

func (as *mmAS) ZeroOut(addr hostarch.Addr, toZero uintptr) (uintptr, error) {
	done := uintptr(0)
	for done < toZero {
		b, err := as.block(addr+hostarch.Addr(done), hostarch.Write)
		if err != nil {
			return done, err
		}
		b = b.TakeFirst64(uint64(toZero - done))
		n, _ := safemem.Zero(b)
		done += uintptr(n)
	}
	return done, nil
}

func (as *mmAS) atomicBlock(addr hostarch.Addr, at hostarch.AccessType) (safemem.Block, error) {
	if addr.PageOffset() > hostarch.PageSize-4 {
		// The fake address space serves only accesses inside one page.
		return safemem.Block{}, platform.AddressSpaceIOUnavailable{}
	}
	return as.block(addr, at)
}

func (as *mmAS) SwapUint32(addr hostarch.Addr, new uint32) (uint32, error) {
	b, err := as.atomicBlock(addr, hostarch.ReadWrite)
	if err != nil {
		return 0, err
	}
	return safemem.SwapUint32(b, new)
}

func (as *mmAS) CompareAndSwapUint32(addr hostarch.Addr, old, new uint32) (uint32, error) {
	b, err := as.atomicBlock(addr, hostarch.ReadWrite)
	if err != nil {
		return 0, err
	}
	return safemem.CompareAndSwapUint32(b, old, new)
}

func (as *mmAS) LoadUint32(addr hostarch.Addr) (uint32, error) {
	b, err := as.atomicBlock(addr, hostarch.Read)
	if err != nil {
		return 0, err
	}
	return safemem.LoadUint32(b)
}

// mmTestMappable is a file-like Mappable over a MemoryFile range. Its
// translations carry only the requested permissions plus read, so writes
// through a read translation must translate again. It logs mapping calls.
type mmTestMappable struct {
	name   string
	mf     *pgalloc.MemoryFile
	fr     memmap.FileRange
	refs   int64
	dev    uint64
	ino    uint64
	huge   bool
	log    *mmLog
	synced int
}

func (m *mmTestMappable) IncRef() { m.refs++ }
func (m *mmTestMappable) DecRef(ctx context.Context) {
	m.refs--
	if m.refs == 0 {
		m.mf.DecRef(m.fr)
	}
}
func (m *mmTestMappable) MappedName(ctx context.Context) string { return "/tmp/" + m.name }
func (m *mmTestMappable) DeviceID() uint64                      { return m.dev }
func (m *mmTestMappable) InodeID() uint64                       { return m.ino }
func (m *mmTestMappable) Msync(ctx context.Context, mr memmap.MappableRange) error {
	m.log.add("%s msync %#x-%#x", m.name, mr.Start, mr.End)
	return nil
}
func (m *mmTestMappable) AddMapping(ctx context.Context, ms memmap.MappingSpace, ar hostarch.AddrRange, offset uint64, writable bool) error {
	m.log.add("%s add %#x-%#x %#x %v", m.name, ar.Start, ar.End, offset, writable)
	return nil
}
func (m *mmTestMappable) RemoveMapping(ctx context.Context, ms memmap.MappingSpace, ar hostarch.AddrRange, offset uint64, writable bool) {
	m.log.add("%s remove %#x-%#x %#x %v", m.name, ar.Start, ar.End, offset, writable)
}
func (m *mmTestMappable) CopyMapping(ctx context.Context, ms memmap.MappingSpace, srcAR, dstAR hostarch.AddrRange, offset uint64, writable bool) error {
	m.log.add("%s copy %#x-%#x %#x-%#x %#x %v", m.name, srcAR.Start, srcAR.End, dstAR.Start, dstAR.End, offset, writable)
	return nil
}
func (m *mmTestMappable) Translate(ctx context.Context, required, optional memmap.MappableRange, at hostarch.AccessType) ([]memmap.Translation, error) {
	m.log.add("%s translate %#x-%#x %#x-%#x %s", m.name, required.Start, required.End, optional.Start, optional.End, at)
	var err error
	if required.End > m.fr.Length() {
		err = &memmap.BusError{Err: linuxerr.EFAULT}
	}
	perms := at
	perms.Read = true
	source := optional.Intersect(memmap.MappableRange{Start: 0, End: m.fr.Length()})
	if source.Length() == 0 {
		return nil, err
	}
	// Return one translation per 16 KiB chunk, so a pma can start before
	// the vma when the optional range does.
	var ts []memmap.Translation
	for s := source.Start; s < source.End; {
		e := min((s+0x4000)&^0x3fff, source.End)
		ts = append(ts, memmap.Translation{
			Source: memmap.MappableRange{Start: s, End: e},
			File:   m.mf,
			Offset: m.fr.Start + s,
			Perms:  perms,
		})
		s = e
	}
	return ts, err
}
func (m *mmTestMappable) MayUseHugepages() bool                         { return m.huge }
func (m *mmTestMappable) InvalidateUnsavable(ctx context.Context) error { return nil }

// mmNames names the objects that dumps refer to.
type mmNames struct {
	mf    *pgalloc.MemoryFile
	byObj map[any]string
}

func (n *mmNames) file(f memmap.File) string {
	if f == memmap.File(n.mf) {
		return "mf"
	}
	return fmt.Sprintf("%T", f)
}

func (n *mmNames) obj(o any) string {
	if o == nil || reflect.ValueOf(o).IsNil() {
		return "-"
	}
	if s, ok := n.byObj[o]; ok {
		return s
	}
	return fmt.Sprintf("%T", o)
}

func mmErr(err error) string {
	if err == nil {
		return "ok"
	}
	switch e := err.(type) {
	case *errors.Error:
		return fmt.Sprintf("e%d", e.Errno())
	case *memmap.BusError:
		return "bus" + mmErr(e.Err)
	}
	panic(fmt.Sprintf("unexpected error %T %v", err, err))
}

// mmField returns field name of the struct that p points to, writable.
func mmField(p any, name string) reflect.Value {
	f := reflect.ValueOf(p).Elem().FieldByName(name)
	return reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem()
}

func mmSub(v reflect.Value, name string) reflect.Value {
	f := v.FieldByName(name)
	return reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem()
}

func mmBit(b bool) int {
	if b {
		return 1
	}
	return 0
}

// mmDumpState returns the vma and pma sets and counters of m.
func mmDumpState(m *mm.MemoryManager, names *mmNames) []string {
	var out []string
	vmas := mmField(m, "vmas").Addr().MethodByName("ExportSlice").Call(nil)[0]
	for i := 0; i < vmas.Len(); i++ {
		seg := vmas.Index(i)
		v := seg.FieldByName("Value")
		at := func(n string) hostarch.AccessType { return mmSub(v, n).Interface().(hostarch.AccessType) }
		bo := func(n string) int { return mmBit(mmSub(v, n).Bool()) }
		out = append(out, fmt.Sprintf("v %x-%x %s off=%x %s/%s/%s p%d gd%d st%d df%d dd%d ef%d se%d ml%d numa=%d/%x id=%s name=%q nm=%d lf=%x",
			seg.FieldByName("Start").Uint(), seg.FieldByName("End").Uint(),
			names.obj(mmSub(v, "mappable").Interface()), mmSub(v, "off").Uint(),
			at("realPerms"), at("effectivePerms"), at("maxPerms"),
			bo("private"), bo("growsDown"), bo("isStack"), bo("dontfork"), bo("dontdump"), bo("eagerForkCopy"), bo("sealed"),
			mmSub(v, "mlockMode").Int(), mmSub(v, "numaPolicy").Int(), mmSub(v, "numaNodemask").Uint(),
			names.obj(mmSub(v, "id").Interface()), mmSub(v, "name").String(), mmSub(v, "nameMut").Uint(), mmSub(v, "lastFault").Uint()))
	}
	pmas := mmField(m, "pmas").Addr().MethodByName("ExportSlice").Call(nil)[0]
	for i := 0; i < pmas.Len(); i++ {
		seg := pmas.Index(i)
		v := seg.FieldByName("Value")
		at := func(n string) hostarch.AccessType { return mmSub(v, n).Interface().(hostarch.AccessType) }
		bo := func(n string) int { return mmBit(mmSub(v, n).Bool()) }
		ims := mmSub(v, "internalMappings").Interface().(safemem.BlockSeq)
		out = append(out, fmt.Sprintf("p %x-%x %s off=%x %s/%s/%s cow%d p%d h%d im%d",
			seg.FieldByName("Start").Uint(), seg.FieldByName("End").Uint(),
			names.file(mmSub(v, "file").Interface().(memmap.File)), mmSub(v, "off").Uint(),
			at("translatePerms"), at("effectivePerms"), at("maxPerms"),
			bo("needCOW"), bo("private"), bo("huge"), mmBit(!ims.IsEmpty())))
	}
	brk := mmField(m, "brk").Interface().(hostarch.AddrRange)
	out = append(out, fmt.Sprintf("c as=%x locked=%x data=%x rss=%x maxrss=%x def=%d brk=%x-%x pinned=%d",
		mmField(m, "usageAS").Uint(), mmField(m, "lockedAS").Uint(), mmField(m, "dataAS").Uint(),
		mmField(m, "curRSS").Uint(), mmField(m, "maxRSS").Uint(), mmField(m, "defMLockMode").Int(),
		brk.Start, brk.End, mmBit(mmField(m, "hasPinned").Bool())))
	return out
}

func mmHash(lines []string) uint64 {
	h := fnv.New64a()
	for _, l := range lines {
		h.Write([]byte(l))
		h.Write([]byte{'\n'})
	}
	return h.Sum64()
}

func mmBytesHash(b []byte) uint64 {
	h := fnv.New64a()
	h.Write(b)
	return h.Sum64()
}

// mmPattern returns n bytes derived from seed.
func mmPattern(n int, seed int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*31 + seed)
	}
	return b
}

func goldenMm(dir string) error {
	if hostarch.PageSize != 4096 {
		return fmt.Errorf("mm golden needs 4 KiB pages")
	}
	r := rand.New(rand.NewPCG(301, 302))
	return createText(filepath.Join(dir, "trace.txt"), func(w *bufio.Writer) {
		for sc := 0; sc < 30; sc++ {
			mmScenario(w, r, sc, false)
		}
		// Platforms that map 16 KiB host blocks, as on Apple silicon.
		for sc := 30; sc < 38; sc++ {
			mmScenario(w, r, sc, true)
		}
	})
}

// mmState is the state of one scenario.
type mmState struct {
	w      *bufio.Writer
	r      *rand.Rand
	mf     *pgalloc.MemoryFile
	gate   *mmReleaserGate
	ctx    *ipcCtx
	plat   platform.Platform
	fp     *mmPlatform
	log    *mmLog
	names  *mmNames
	mms    []*mm.MemoryManager
	maps   []memmap.Mappable // special and test mappables
	pins   [][]mm.PinnedRange
	shmReg *shm.Registry
	shms   []*shm.Shm
	aios   []uint64
	op     int
	// hostBlock is set for platforms that map 16 KiB host blocks.
	hostBlock bool
	layout    arch.MmapLayout
	scratch   []byte
}

func (s *mmState) idle() {
	s.gate.set(true)
	if err := s.mf.WaitReleaserIdle(context.Background()); err != nil {
		panic(err)
	}
	s.gate.set(false)
}

// mmReleaserGate holds the MemoryFile releaser between operations. An
// operation that frees pages and then allocates would otherwise race with
// the releaser, and the allocated offsets would depend on scheduling. The
// gate wraps releaseCond.L: the releaser relocks it when it wakes, so it
// waits for the gate there. The driver opens the gate only while it waits
// for the releaser to go idle after each operation.
type mmReleaserGate struct {
	inner sync.Locker
	mu    sync.Mutex
	cond  sync.Cond
	open  bool
}

// mmHoldReleaser installs a closed gate on the releaser of mf.
func mmHoldReleaser(mf *pgalloc.MemoryFile) *mmReleaserGate {
	rc := mmField(mf, "releaseCond").Addr().Interface().(*sync.Cond)
	g := &mmReleaserGate{inner: rc.L}
	g.cond.L = &g.mu
	// With f.mu held, the releaser is either parked in releaseCond.Wait or
	// not yet started, so it reads the new locker when it next wakes.
	g.inner.Lock()
	rc.L = g
	g.inner.Unlock()
	return g
}

func (g *mmReleaserGate) set(open bool) {
	g.mu.Lock()
	g.open = open
	g.mu.Unlock()
	g.cond.Broadcast()
}

func (g *mmReleaserGate) Lock() {
	g.mu.Lock()
	for !g.open {
		g.cond.Wait()
	}
	g.mu.Unlock()
	g.inner.Lock()
}

func (g *mmReleaserGate) Unlock() { g.inner.Unlock() }

// flush prints the address space calls of the last operation, then res.
func (s *mmState) flush(format string, args ...any) {
	s.idle()
	for _, l := range s.log.lines {
		fmt.Fprintf(s.w, "> %s\n", l)
	}
	s.log.lines = s.log.lines[:0]
	fmt.Fprintf(s.w, "= "+format+"\n", args...)
}

func mmScenario(w *bufio.Writer, r *rand.Rand, sc int, hostBlock bool) {
	fd, err := memutil.CreateMemFD("mm-golden", 0)
	if err != nil {
		panic(err)
	}
	huge := r.IntN(3) == 0
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "mm-golden"), pgalloc.MemoryFileOpts{
		DelayedEviction:      pgalloc.DelayedEvictionManual,
		DisableIMAWorkAround: true,
		ExpectHugepages:      huge,
		Accounting:           usage.NewMemoryLocked(),
	})
	if err != nil {
		panic(err)
	}
	defer mf.Destroy()
	gate := mmHoldReleaser(mf)
	// Destroy wakes the releaser, so open the gate first.
	defer gate.set(true)

	log := &mmLog{}
	names := &mmNames{mf: mf, byObj: map[any]string{}}
	asio := r.IntN(3) == 0
	mapUnit := []uint64{0, 0, 0x10000, 0x200000}[r.IntN(4)]
	fp := &mmPlatform{asio: asio, mapUnit: mapUnit, log: log, names: names, hostBlock: hostBlock}
	var plat platform.Platform = fp
	var holes []hostarch.AddrRange
	if hostBlock {
		plat = &mmHBPlatform{mmPlatform: fp}
	} else if r.IntN(4) == 0 {
		holes = []hostarch.AddrRange{{Start: mmWindow + 0x800000, End: mmWindow + 0xa00000}, {Start: 0x3f0000000000, End: 0x3f0040000000}}
		plat = &mmHolePlatform{mmPlatform: fp, holes: holes}
	}
	creds := ipcMakeCreds()
	root := r.IntN(2) == 0
	ls := limits.NewLimitSet()
	pick := func(vs ...uint64) uint64 { return vs[r.IntN(len(vs))] }
	lAS := pick(limits.Infinity, limits.Infinity, 1<<30, 64<<20)
	lML := pick(limits.Infinity, 0, 64<<10, 4<<20)
	lData := pick(limits.Infinity, 1<<20)
	lStack := pick(8<<20, limits.Infinity, 256<<20, 0)
	ls.SetUnchecked(limits.AS, limits.Limit{Cur: lAS, Max: lAS})
	ls.SetUnchecked(limits.MemoryLocked, limits.Limit{Cur: lML, Max: lML})
	ls.SetUnchecked(limits.Data, limits.Limit{Cur: lData, Max: lData})
	ls.SetUnchecked(limits.Stack, limits.Limit{Cur: lStack, Max: lStack})
	cred := creds[1]
	if root {
		cred = creds[0]
	}
	clock := &ktime.SyntheticClock{}
	ctx := &ipcCtx{Context: context.Background(), creds: cred, clock: clock,
		extra: map[any]any{limits.CtxLimits: ls, pgalloc.CtxMemoryFile: mf, shm.CtxDeviceID: uint32(7)}}
	dir := arch.MmapTopDown
	if r.IntN(3) == 0 {
		dir = arch.MmapBottomUp
	}
	layout := arch.MmapLayout{
		MinAddr:          0x10000,
		MaxAddr:          0x7fffffff0000,
		BottomUpBase:     0x2aaaaaaab000,
		TopDownBase:      0x7f0000000000,
		DefaultDirection: dir,
		MaxStackRand:     1,
	}
	hb := ""
	if hostBlock {
		hb = " hb=1"
	}
	fmt.Fprintf(w, "scenario %d huge=%d asio=%d mapunit=%x holes=%d root=%d as=%x ml=%x data=%x stack=%x dir=%d%s\n",
		sc, mmBit(huge), mmBit(asio), mapUnit, len(holes), mmBit(root), lAS, lML, lData, lStack, dir, hb)

	m, err := mm.NewMemoryManager(plat, mf)
	if err != nil {
		panic(err)
	}
	mmField(m, "layout").Set(reflect.ValueOf(layout))
	s := &mmState{w: w, r: r, mf: mf, gate: gate, ctx: ctx, plat: plat, fp: fp, log: log, names: names, hostBlock: hostBlock,
		mms: []*mm.MemoryManager{m}, shmReg: shm.NewRegistry(creds[0].UserNamespace), layout: layout}
	s.flush("new")

	// Mappables shared by the scenario.
	for i := 0; i < 3; i++ {
		pages := uint64(1 + r.IntN(24))
		fr, err := mf.Allocate(pages*hostarch.PageSize, pgalloc.AllocOpts{Kind: usage.Anonymous})
		if err != nil {
			panic(err)
		}
		seed := r.IntN(256)
		mmFill(mf, fr, seed)
		var mp memmap.Mappable
		var name string
		if i == 0 {
			name = "sp"
			mp = mm.NewSpecialMappable("[special]", mf, fr)
		} else {
			name = fmt.Sprintf("tm%d", i)
			mp = &mmTestMappable{name: name, mf: mf, fr: fr, refs: 1, dev: uint64(i)<<20 | 3, ino: uint64(100 + i), huge: i == 2, log: log}
		}
		names.byObj[mp] = name
		s.maps = append(s.maps, mp)
		fmt.Fprintf(w, "mappable %s %d %d\n", name, pages, seed)
		s.flush("ok")
	}

	for s.op = 0; s.op < 250; s.op++ {
		s.step()
		s.dumpAll(s.op%50 == 49, false)
	}
	fmt.Fprintf(w, "end\n")
	s.dumpAll(true, true)
	s.smaps()
	// Tear down: drop pins, then the users of every memory manager.
	for _, prs := range s.pins {
		mm.Unpin(prs)
	}
	for i, m := range s.mms {
		m.DecUsers(ctx)
		s.flush("exit %d", i)
	}
	for _, mp := range s.maps {
		mp.(memmap.MappingIdentity).DecRef(ctx)
	}
	for _, sh := range s.shms {
		sh.DecRef(ctx)
	}
	s.flush("teardown %s", s.refs())
}

func mmFill(mf *pgalloc.MemoryFile, fr memmap.FileRange, seed int) {
	bs, err := mf.MapInternal(fr, hostarch.Write)
	if err != nil {
		panic(err)
	}
	src := mmPattern(int(fr.Length()), seed)
	if _, err := safemem.CopySeq(bs, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(src))); err != nil {
		panic(err)
	}
}

// refs returns the reference counts of the scenario mappables.
func (s *mmState) refs() string {
	var parts []string
	for _, mp := range s.maps {
		switch m := mp.(type) {
		case *mm.SpecialMappable:
			parts = append(parts, fmt.Sprintf("%d", m.ReadRefs()))
		case *mmTestMappable:
			parts = append(parts, fmt.Sprintf("%d", m.refs))
		}
	}
	for _, sh := range s.shms {
		parts = append(parts, fmt.Sprintf("%d", sh.ReadRefs()))
	}
	return strings.Join(parts, ",")
}

// dumpAll prints the state of every memory manager: every vma and pma,
// and with maps the maps text, if full, else a hash of the dump.
func (s *mmState) dumpAll(full, maps bool) {
	var all []string
	for i, m := range s.mms {
		all = append(all, fmt.Sprintf("dump %d", i))
		for _, l := range mmDumpState(m, s.names) {
			all = append(all, "| "+l)
		}
		if maps {
			var b strings.Builder
			m.ReadMapsDataInto(s.ctx, func(start, end hostarch.Addr, permissions hostarch.AccessType, private string, offset uint64, devMajor, devMinor uint32, inode uint64, path string) {
				fmt.Fprintf(&b, "%x %x %s%s %x %d:%d %d %s\n", start, end, permissions, private, offset, devMajor, devMinor, inode, path)
			})
			for _, l := range strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n") {
				all = append(all, "| "+l)
			}
		}
	}
	if full {
		for _, l := range all {
			fmt.Fprintf(s.w, "%s\n", l)
		}
	}
	fmt.Fprintf(s.w, "# %x refs %s\n", mmHash(all), s.refs())
}

func (s *mmState) smaps() {
	for i, m := range s.mms[:1] {
		fmt.Fprintf(s.w, "smaps %d\n", i)
		var b bytes.Buffer
		m.ReadSmapsDataInto(s.ctx, &b)
		m.ReadMapsDataInto(s.ctx, m.MapsCallbackFuncForBuffer(&b))
		b.WriteString(m.String())
		for _, l := range strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n") {
			fmt.Fprintf(s.w, "| %s\n", l)
		}
	}
}

// pickMM returns the index of a random memory manager.
func (s *mmState) pickMM() int { return s.r.IntN(len(s.mms)) }

// vmaRanges returns the vma ranges of m.
func (s *mmState) vmaRanges(m *mm.MemoryManager) []hostarch.AddrRange {
	var out []hostarch.AddrRange
	vmas := mmField(m, "vmas").Addr().MethodByName("ExportSlice").Call(nil)[0]
	for i := 0; i < vmas.Len(); i++ {
		seg := vmas.Index(i)
		out = append(out, hostarch.AddrRange{Start: hostarch.Addr(seg.FieldByName("Start").Uint()), End: hostarch.Addr(seg.FieldByName("End").Uint())})
	}
	return out
}

// pickAddr returns an address that often lies in or near a vma of m.
func (s *mmState) pickAddr(m *mm.MemoryManager, aligned bool) hostarch.Addr {
	r := s.r
	var a hostarch.Addr
	switch k := r.IntN(20); {
	case k < 9:
		a = mmWindow + hostarch.Addr(r.IntN(mmWindowSize/4096))*4096
	case k < 18:
		vs := s.vmaRanges(m)
		if len(vs) == 0 {
			a = mmWindow
			break
		}
		v := vs[r.IntN(len(vs))]
		if r.IntN(3) == 0 {
			a = v.Start
		} else {
			a = v.Start + hostarch.Addr(r.Uint64N(uint64(v.Length())/4096+1))*4096
		}
	case k < 19:
		a = 0
	default:
		a = hostarch.Addr([]uint64{0x7fffffff0000, 0xffffffffffff0000, 0x7ffffff000, 0x80000000 - 0x2000, 1 << 47}[r.IntN(5)])
	}
	if !aligned && r.IntN(4) == 0 {
		a += hostarch.Addr(r.IntN(4096))
	}
	return a
}

func (s *mmState) pickLen() uint64 {
	r := s.r
	switch k := r.IntN(10); {
	case k < 6:
		return uint64(1+r.IntN(16)) * 4096
	case k < 7:
		return uint64(1 + r.IntN(20000))
	case k < 8:
		return []uint64{2 << 20, 4 << 20, (2 << 20) + 4096, 600 * 4096}[r.IntN(4)]
	case k < 9:
		return 0
	default:
		return []uint64{1<<64 - 4096, 1 << 40, 3}[r.IntN(3)]
	}
}

func (s *mmState) pickPerms() hostarch.AccessType {
	k := s.r.IntN(8)
	return hostarch.AccessType{Read: k&1 != 0, Write: k&2 != 0, Execute: k&4 != 0}
}

func mmPerms(at hostarch.AccessType) string { return at.String() }

func (s *mmState) step() {
	r := s.r
	i := s.pickMM()
	m := s.mms[i]
	ctx := s.ctx
	if s.hostBlock && r.IntN(8) == 0 {
		addr := s.pickAddr(m, false)
		fmt.Fprintf(s.w, "populate %d %x\n", i, addr)
		ok := m.PopulateSubBlock(ctx, addr)
		s.flush("%v", ok)
		return
	}
	switch k := r.IntN(100); {
	case k < 22:
		s.mmap(i, m)
	case k < 28:
		addr := s.pickAddr(m, r.IntN(8) != 0)
		length := s.pickLen()
		fmt.Fprintf(s.w, "munmap %d %x %x\n", i, addr, length)
		err := m.MUnmap(ctx, addr, length)
		s.flush("%s", mmErr(err))
	case k < 34:
		addr := s.pickAddr(m, r.IntN(8) != 0)
		length := s.pickLen()
		perms := s.pickPerms()
		gd := r.IntN(8) == 0
		fmt.Fprintf(s.w, "mprotect %d %x %x %s %d\n", i, addr, length, perms, mmBit(gd))
		err := m.MProtect(addr, length, perms, gd)
		s.flush("%s", mmErr(err))
	case k < 39:
		old := s.pickAddr(m, r.IntN(8) != 0)
		oldSize := s.pickLen()
		if r.IntN(6) == 0 {
			oldSize = 0
		}
		newSize := s.pickLen()
		move := mm.MRemapMoveMode(r.IntN(3))
		newAddr := s.pickAddr(m, r.IntN(8) != 0)
		fmt.Fprintf(s.w, "mremap %d %x %x %x %d %x\n", i, old, oldSize, newSize, move, newAddr)
		a, err := m.MRemap(ctx, old, oldSize, newSize, mm.MRemapOpts{Move: move, NewAddr: newAddr})
		s.flush("%s %x", mmErr(err), a)
	case k < 41:
		// BrkSetup unmaps an unaligned brk range, which mm forbids, so only
		// call it before the first Brk.
		if brk := mmField(m, "brk").Interface().(hostarch.AddrRange); brk.Start == 0 {
			a := mmWindow + hostarch.Addr(r.IntN(mmWindowSize/4096))*4096
			fmt.Fprintf(s.w, "brksetup %d %x\n", i, a)
			m.BrkSetup(ctx, a)
			s.flush("ok")
		} else {
			brk := mmField(m, "brk").Interface().(hostarch.AddrRange)
			a := brk.End + hostarch.Addr(r.IntN(0x40000)) - 0x10000
			if r.IntN(10) == 0 {
				a = hostarch.Addr(r.Uint64())
			}
			fmt.Fprintf(s.w, "brk %d %x\n", i, a)
			res, err := m.Brk(ctx, a)
			s.flush("%s %x", mmErr(err), res)
		}
	case k < 45:
		addr := s.pickAddr(m, false)
		length := s.pickLen()
		mode := memmap.MLockMode(r.IntN(3))
		fmt.Fprintf(s.w, "mlock %d %x %x %d\n", i, addr, length, mode)
		err := m.MLock(ctx, addr, length, mode)
		s.flush("%s", mmErr(err))
	case k < 46:
		opts := mm.MLockAllOpts{Current: r.IntN(2) == 0, Future: r.IntN(2) == 0, Mode: memmap.MLockMode(r.IntN(3))}
		fmt.Fprintf(s.w, "mlockall %d %d %d %d\n", i, mmBit(opts.Current), mmBit(opts.Future), opts.Mode)
		err := m.MLockAll(ctx, opts)
		s.flush("%s", mmErr(err))
	case k < 50:
		addr := s.pickAddr(m, r.IntN(8) != 0)
		length := s.pickLen()
		fmt.Fprintf(s.w, "decommit %d %x %x\n", i, addr, length)
		err := m.Decommit(addr, length)
		s.flush("%s", mmErr(err))
	case k < 53:
		addr := s.pickAddr(m, r.IntN(8) != 0)
		length := s.pickLen()
		kind := r.IntN(3)
		v := r.IntN(2) == 0
		var err error
		switch kind {
		case 0:
			fmt.Fprintf(s.w, "dontfork %d %x %x %d\n", i, addr, length, mmBit(v))
			err = m.SetDontFork(addr, length, v)
		case 1:
			fmt.Fprintf(s.w, "dontdump %d %x %x %d\n", i, addr, length, mmBit(v))
			err = m.SetDontDump(addr, length, v)
		default:
			name := []string{"x", "heap2", "bad[", "", "a b"}[r.IntN(5)]
			fmt.Fprintf(s.w, "anonname %d %x %x %q %d\n", i, addr, length, name, mmBit(v))
			err = m.SetVMAAnonName(addr, length, name, v)
		}
		s.flush("%s", mmErr(err))
	case k < 55:
		addr := s.pickAddr(m, r.IntN(8) != 0)
		if r.IntN(2) == 0 {
			length := s.pickLen()
			pol := linux.NumaPolicy(r.IntN(4))
			mask := r.Uint64N(16)
			fmt.Fprintf(s.w, "setnuma %d %x %x %d %x\n", i, addr, length, pol, mask)
			err := m.SetNumaPolicy(addr, length, pol, mask)
			s.flush("%s", mmErr(err))
		} else {
			fmt.Fprintf(s.w, "getnuma %d %x\n", i, addr)
			pol, mask, err := m.NumaPolicy(addr)
			s.flush("%s %d %x", mmErr(err), pol, mask)
		}
	case k < 57:
		addr := s.pickAddr(m, r.IntN(8) != 0)
		length := s.pickLen()
		opts := mm.MSyncOpts{Sync: r.IntN(2) == 0, Invalidate: r.IntN(3) == 0}
		fmt.Fprintf(s.w, "msync %d %x %x %d %d\n", i, addr, length, mmBit(opts.Sync), mmBit(opts.Invalidate))
		err := m.MSync(ctx, addr, length, opts)
		s.flush("%s", mmErr(err))
	case k < 66:
		addr := s.pickAddr(m, false)
		at := s.pickPerms()
		fmt.Fprintf(s.w, "fault %d %x %s\n", i, addr, at)
		err := m.HandleUserFault(ctx, addr, at, 0)
		s.flush("%s", mmErr(err))
	case k < 75:
		s.io(i, m)
	case k < 78:
		if len(s.mms) < 3 {
			fmt.Fprintf(s.w, "fork %d\n", i)
			m2, err := m.Fork(ctx)
			if err == nil {
				s.mms = append(s.mms, m2)
			}
			s.flush("%s", mmErr(err))
		} else {
			j := 1 + r.IntN(len(s.mms)-1)
			fmt.Fprintf(s.w, "exit %d\n", j)
			s.mms[j].DecUsers(ctx)
			s.mms = append(s.mms[:j], s.mms[j+1:]...)
			s.flush("ok")
		}
	case k < 81:
		if len(s.pins) > 0 && r.IntN(2) == 0 {
			j := r.IntN(len(s.pins))
			fmt.Fprintf(s.w, "unpin %d\n", j)
			mm.Unpin(s.pins[j])
			s.pins = append(s.pins[:j], s.pins[j+1:]...)
			s.flush("ok")
			break
		}
		addr := s.pickAddr(m, true)
		length := uint64(1+r.IntN(8)) * 4096
		at := s.pickPerms()
		ign := r.IntN(4) == 0
		fmt.Fprintf(s.w, "pin %d %x %x %s %d\n", i, addr, length, at, mmBit(ign))
		if addr+hostarch.Addr(length) < addr {
			s.flush("skip")
			break
		}
		prs, err := m.Pin(ctx, hostarch.AddrRange{Start: addr, End: addr + hostarch.Addr(length)}, at, ign)
		var parts []string
		for _, pr := range prs {
			parts = append(parts, fmt.Sprintf("%x-%x:%s:%x", pr.Source.Start, pr.Source.End, s.names.file(pr.File), pr.Offset))
		}
		if len(prs) > 0 {
			s.pins = append(s.pins, prs)
		}
		s.flush("%s [%s]", mmErr(err), strings.Join(parts, " "))
	case k < 83:
		addr := s.pickAddr(m, false)
		fmt.Fprintf(s.w, "futexkey %d %x\n", i, addr)
		key, err := m.GetSharedFutexKey(ctx, addr)
		if err != nil {
			s.flush("%s", mmErr(err))
			break
		}
		s.flush("ok %d %s %s %x", key.Kind, s.names.obj(key.Mappable), s.names.obj(key.MappingIdentity), key.Offset)
		if key.MappingIdentity != nil {
			key.MappingIdentity.DecRef(ctx)
		}
	case k < 86:
		s.aio(i, m)
	case k < 87:
		fmt.Fprintf(s.w, "mapstack %d\n", i)
		ar, err := m.MapStack(ctx)
		s.flush("%s %x-%x", mmErr(err), ar.Start, ar.End)
	case k < 92:
		s.shm(i, m)
	case k < 94:
		addr := s.pickAddr(m, false)
		fmt.Fprintf(s.w, "query %d %x\n", i, addr)
		ar, err := m.FindVMARange(addr)
		s.flush("%s %x-%x %x %x %x %x %x %d %d", mmErr(err), ar.Start, ar.End, m.VirtualMemorySize(),
			m.VirtualMemorySizeRange(hostarch.AddrRange{Start: mmWindow, End: mmWindow + mmWindowSize}),
			m.ResidentSetSize(), m.MaxResidentSetSize(), m.VirtualDataSize(),
			mmBit(m.HasMappingIn(hostarch.AddrRange{Start: addr, End: addr + 0x10000})), m.ExecImageAt(ctx, addr).Kind)
	default:
		fmt.Fprintf(s.w, "dumpall\n")
		s.dumpAll(true, false)
	}
}

func (s *mmState) mmap(i int, m *mm.MemoryManager) {
	r := s.r
	var opts memmap.MMapOpts
	kind := r.IntN(5)
	mname := "-"
	switch kind {
	case 0, 1:
		// Private anonymous.
		opts.Private = true
	case 2:
		// The special mappable.
		mp := s.maps[0]
		opts.Mappable = mp
		opts.MappingIdentity = mp.(memmap.MappingIdentity)
		opts.Private = r.IntN(2) == 0
		mname = "sp"
	default:
		j := 1 + r.IntN(2)
		mp := s.maps[j]
		opts.Mappable = mp
		opts.MappingIdentity = mp.(memmap.MappingIdentity)
		opts.Private = r.IntN(2) == 0
		mname = s.names.byObj[mp]
	}
	opts.Length = s.pickLen()
	if r.IntN(10) == 0 {
		opts.Length = []uint64{2 << 20, 8 << 20, 1 << 30}[r.IntN(3)]
	}
	switch k := r.IntN(10); {
	case k < 5:
		opts.Addr = s.pickAddr(m, r.IntN(6) != 0)
		opts.Fixed = r.IntN(3) != 0
		opts.Unmap = opts.Fixed && r.IntN(5) != 0
		opts.NoReplace = opts.Fixed && !opts.Unmap && r.IntN(2) == 0
	case k < 8:
		opts.Addr = s.pickAddr(m, r.IntN(6) != 0)
	default:
	}
	if r.IntN(12) == 0 {
		opts.Unmap = !opts.Unmap
	}
	opts.Map32Bit = r.IntN(10) == 0
	if opts.Mappable != nil {
		opts.Offset = uint64(r.IntN(8)) * 4096
		if r.IntN(10) == 0 {
			opts.Offset += uint64(r.IntN(4096))
		}
		if r.IntN(20) == 0 {
			opts.Offset = 1<<64 - 4096
		}
	}
	opts.Perms = s.pickPerms()
	opts.MaxPerms = hostarch.AnyAccess
	if r.IntN(4) == 0 {
		opts.MaxPerms = s.pickPerms().Effective()
	}
	if opts.Mappable == nil {
		opts.GrowsDown = r.IntN(10) == 0
		opts.Stack = opts.GrowsDown || r.IntN(15) == 0
	} else if r.IntN(25) == 0 {
		opts.GrowsDown = true
	}
	opts.PlatformEffect = memmap.MMapPlatformEffect(r.IntN(3))
	if r.IntN(2) == 0 {
		opts.PlatformEffect = memmap.PlatformEffectDefault
	}
	opts.RequirePlatformEffect = r.IntN(4) == 0
	opts.MLockMode = memmap.MLockMode(r.IntN(3))
	if r.IntN(2) == 0 {
		opts.MLockMode = memmap.MLockNone
	}
	if opts.Mappable == nil && r.IntN(3) == 0 {
		opts.Name = []string{"[heap]", "[anon:x]", "named"}[r.IntN(3)]
		opts.NameMut = memmap.NameMut(r.IntN(3))
	} else if opts.Mappable == nil {
		opts.NameMut = memmap.NameMutAnon
	}
	opts.EagerForkCopy = r.IntN(6) == 0
	opts.Sealed = r.IntN(30) == 0
	// Force with a range that wraps creates an inverted vma, which mm
	// callers never do.
	opts.Force = r.IntN(20) == 0 && opts.Length < 1<<40
	fmt.Fprintf(s.w, "mmap %d %s %x %x %x %d%d%d%d %s %s %d%d%d %d %d %d %q %d %d%d%d %d\n", i, mname, opts.Length, opts.Addr, opts.Offset,
		mmBit(opts.Fixed), mmBit(opts.Unmap), mmBit(opts.NoReplace), mmBit(opts.Map32Bit),
		opts.Perms, opts.MaxPerms, mmBit(opts.Private), mmBit(opts.GrowsDown), mmBit(opts.Stack),
		opts.PlatformEffect, mmBit(opts.RequirePlatformEffect), opts.MLockMode, opts.Name, opts.NameMut,
		mmBit(opts.EagerForkCopy), mmBit(opts.Sealed), mmBit(opts.Force), 0)
	addr, err := m.MMap(s.ctx, opts)
	s.flush("%s %x", mmErr(err), addr)
}

func (s *mmState) io(i int, m *mm.MemoryManager) {
	r := s.r
	ctx := s.ctx
	addr := s.pickAddr(m, false)
	ign := r.IntN(5) == 0
	opts := usermem.IOOpts{IgnorePermissions: ign}
	n := []int{1, 4, 100, 4096, 5000, 3 * 4096, 40 << 10, 0}[r.IntN(8)]
	switch k := r.IntN(10); {
	case k < 3:
		seed := r.IntN(256)
		fmt.Fprintf(s.w, "copyout %d %x %x %d %d\n", i, addr, n, seed, mmBit(ign))
		c, err := m.CopyOut(ctx, addr, mmPattern(n, seed), opts)
		s.flush("%s %x", mmErr(err), c)
	case k < 6:
		fmt.Fprintf(s.w, "copyin %d %x %x %d\n", i, addr, n, mmBit(ign))
		buf := make([]byte, n)
		c, err := m.CopyIn(ctx, addr, buf, opts)
		s.flush("%s %x %x", mmErr(err), c, mmBytesHash(buf))
	case k < 7:
		fmt.Fprintf(s.w, "zeroout %d %x %x %d\n", i, addr, n, mmBit(ign))
		c, err := m.ZeroOut(ctx, addr, int64(n), opts)
		s.flush("%s %x", mmErr(err), c)
	case k < 8:
		nr := 1 + r.IntN(3)
		var ars []hostarch.AddrRange
		desc := ""
		for j := 0; j < nr; j++ {
			a := s.pickAddr(m, false)
			l := []uint64{0, 1, 100, 4096, 9000}[r.IntN(5)]
			if a+hostarch.Addr(l) < a {
				l = 0
			}
			ars = append(ars, hostarch.AddrRange{Start: a, End: a + hostarch.Addr(l)})
			desc += fmt.Sprintf(" %x:%x", a, l)
		}
		seq := hostarch.AddrRangeSeqFromSlice(ars)
		out := r.IntN(2) == 0
		seed := r.IntN(256)
		fmt.Fprintf(s.w, "vec %d %d %d %d%s\n", i, mmBit(out), seed, mmBit(ign), desc)
		total := int(seq.NumBytes())
		if out {
			src := mmPattern(total, seed)
			c, err := m.CopyOutFrom(ctx, seq, &safemem.BlockSeqReader{Blocks: safemem.BlockSeqOf(safemem.BlockFromSafeSlice(src))}, opts)
			s.flush("%s %x", mmErr(err), c)
		} else {
			buf := make([]byte, total)
			c, err := m.CopyInTo(ctx, seq, &safemem.BlockSeqWriter{Blocks: safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf))}, opts)
			s.flush("%s %x %x", mmErr(err), c, mmBytesHash(buf))
		}
	case k < 9:
		op := r.IntN(3)
		old := uint32(r.IntN(3))
		nv := r.Uint32()
		fmt.Fprintf(s.w, "atomic %d %x %d %x %x %d\n", i, addr, op, old, nv, mmBit(ign))
		var v uint32
		var err error
		switch op {
		case 0:
			v, err = m.SwapUint32(ctx, addr, nv, opts)
		case 1:
			v, err = m.CompareAndSwapUint32(ctx, addr, old, nv, opts)
		default:
			v, err = m.LoadUint32(ctx, addr, opts)
		}
		s.flush("%s %x", mmErr(err), v)
	default:
		fmt.Fprintf(s.w, "ensure %d %x %x %d\n", i, addr, n, mmBit(ign))
		c, err := m.EnsurePMAsExist(ctx, addr, int64(n), opts)
		s.flush("%s %x", mmErr(err), c)
	}
}

func (s *mmState) aio(i int, m *mm.MemoryManager) {
	r := s.r
	ctx := s.ctx
	switch k := r.IntN(4); {
	case k < 2 || len(s.aios) == 0:
		events := uint32(r.IntN(4))
		fmt.Fprintf(s.w, "aionew %d %d\n", i, events)
		id, err := m.NewAIOContext(ctx, events)
		if err == nil {
			s.aios = append(s.aios, id)
		}
		s.flush("%s %x", mmErr(err), id)
	case k < 3:
		id := s.aios[r.IntN(len(s.aios))]
		fmt.Fprintf(s.w, "aiolookup %d %x\n", i, id)
		c, ok := m.LookupAIOContext(ctx, id)
		res := "-"
		if ok {
			err := c.Prepare()
			res = mmErr(err)
			if err == nil {
				c.FinishRequest(7)
				d, ok := c.PopRequest()
				res += fmt.Sprintf(" %v %v %v", d, ok, c.Dead())
			}
		}
		s.flush("%v %s", ok, res)
	default:
		id := s.aios[r.IntN(len(s.aios))]
		fmt.Fprintf(s.w, "aiodestroy %d %x\n", i, id)
		c := m.DestroyAIOContext(ctx, id)
		res := "nil"
		if c != nil {
			res = fmt.Sprintf("%v %v", c.Dead(), c.WaitChannel() == nil)
		}
		s.flush("%s", res)
	}
}

func (s *mmState) shm(i int, m *mm.MemoryManager) {
	r := s.r
	ctx := s.ctx
	if len(s.shms) == 0 || r.IntN(3) == 0 {
		size := uint64(1+r.IntN(6)) * 4096
		if r.IntN(3) == 0 {
			size -= uint64(r.IntN(4095))
		}
		fmt.Fprintf(s.w, "shmget %x\n", size)
		sh, err := s.shmReg.FindOrCreate(ctx, 1, 0, size, 0o666, true, true, false)
		if err == nil {
			s.shms = append(s.shms, sh)
			s.names.byObj[sh] = fmt.Sprintf("shm%d", len(s.shms)-1)
		}
		s.flush("%s", mmErr(err))
		return
	}
	j := r.IntN(len(s.shms))
	sh := s.shms[j]
	if r.IntN(2) == 0 {
		addr := hostarch.Addr(0)
		if r.IntN(2) == 0 {
			addr = s.pickAddr(m, true)
		}
		aopts := shm.AttachOpts{Readonly: r.IntN(3) == 0, Remap: addr != 0 && r.IntN(2) == 0}
		fmt.Fprintf(s.w, "shmat %d %d %x %d %d\n", i, j, addr, mmBit(aopts.Readonly), mmBit(aopts.Remap))
		opts, err := sh.ConfigureAttach(ctx, addr, aopts)
		if err != nil {
			s.flush("%s", mmErr(err))
			return
		}
		a, err := m.MMap(ctx, opts)
		s.flush("%s %x", mmErr(err), a)
	} else {
		addr := s.pickAddr(m, r.IntN(6) != 0)
		fmt.Fprintf(s.w, "shmdt %d %x\n", i, addr)
		err := m.DetachShm(ctx, addr)
		s.flush("%s", mmErr(err))
	}
}
