package main

// Golden data for pkg/sentry/fsutil. Each file replays random operation
// sequences on the real Go types; every line carries its inputs, so
// tests/Gvx.Tests/SentryFsutilGoldenTests.cs replays them without the
// random source.
//
//	dirty.txt     DirtySet marking, with dirty memory accounting deltas
//	frameref.txt  FrameRefSet reference counting, with per-cgroup Mapped bytes
//	filerange.txt FileRangeSet Fill, Truncate, Drop, and SyncDirty over a
//	              memfd-backed pgalloc.MemoryFile
//	mmapfile.txt  MmapFileRefs, MmapCachedFile, MmapPreciseFile, and
//	              MmapNoInternalFile over a memfd

import (
	"bufio"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
	gcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/fsutil"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/usage"
)

func init() { registerGolden("sentryfsutil", goldenSentryFsutil) }

func goldenSentryFsutil(dir string) error {
	steps := []struct {
		name string
		fn   func(w *bufio.Writer) error
	}{
		{"dirty.txt", sfDirty},
		{"frameref.txt", sfFrameRef},
		{"filerange.txt", sfFileRange},
		{"mmapfile.txt", sfMmapFile},
	}
	for _, s := range steps {
		var stepErr error
		if err := createText(filepath.Join(dir, s.name), func(w *bufio.Writer) { stepErr = s.fn(w) }); err != nil {
			return err
		}
		if stepErr != nil {
			return fmt.Errorf("%s: %w", s.name, stepErr)
		}
	}
	return nil
}

// sfuErr prints an error as an errno number, "EOF", or 0 for nil.
func sfuErr(err error) string {
	switch {
	case err == nil:
		return "0"
	case err == io.EOF:
		return "EOF"
	}
	if e, ok := err.(unix.Errno); ok {
		return fmt.Sprint(uint32(e))
	}
	return mxErr(err)
}

func sfFnv(b []byte) uint32 {
	h := fnv.New32a()
	h.Write(b)
	return h.Sum32()
}

// sfByte is the content of the simulated source file at offset off.
func sfByte(off uint64, seed byte) byte { return byte(off*13) + byte(off>>12) + seed }

// sfReadSeq copies seq into a new slice.
func sfReadSeq(seq safemem.BlockSeq) []byte {
	b := make([]byte, seq.NumBytes())
	if _, err := safemem.CopySeq(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(b)), seq); err != nil {
		panic(err)
	}
	return b
}

// ---- DirtySet ----

func sfDirtyDump(s *fsutil.DirtySet) string {
	var parts []string
	for seg := s.FirstSegment(); seg.Ok(); seg = seg.NextSegment() {
		k := ""
		if seg.Value().Keep {
			k = "k"
		}
		parts = append(parts, fmt.Sprintf("%d-%d%s", seg.Start(), seg.End(), k))
	}
	if parts == nil {
		return "empty"
	}
	return strings.Join(parts, " ")
}

// sfRange draws a non-empty range of small keys, sometimes reaching MaxUint64.
func sfRange(r *rand.Rand, max int) memmap.MappableRange {
	a := uint64(r.IntN(max))
	b := a + 1 + uint64(r.IntN(max/3+1))
	switch r.IntN(12) {
	case 0:
		b = math.MaxUint64
	case 1:
		a, b = 0, uint64(max)
	}
	return memmap.MappableRange{Start: a, End: b}
}

func sfDirty(w *bufio.Writer) error {
	r := rand.New(rand.NewPCG(1101, 1102))
	for script := 0; script < 50; script++ {
		var s fsutil.DirtySet
		fmt.Fprintln(w, "new")
		for step := 0; step < 120; step++ {
			mr := sfRange(r, 60)
			d0, wb0 := usage.DirtyMemoryAccounting.Copy()
			var line string
			switch op := r.IntN(13); {
			case op < 3:
				line = fmt.Sprintf("markdirty %d %d", mr.Start, mr.End)
				s.MarkDirty(mr)
			case op < 5:
				line = fmt.Sprintf("keepdirty %d %d", mr.Start, mr.End)
				s.KeepDirty(mr)
			case op < 8:
				line = fmt.Sprintf("markclean %d %d", mr.Start, mr.End)
				s.MarkClean(mr)
			case op < 10:
				line = fmt.Sprintf("keepclean %d %d", mr.Start, mr.End)
				s.KeepClean(mr)
			case op < 12:
				line = fmt.Sprintf("allowclean %d %d", mr.Start, mr.End)
				s.AllowClean(mr)
			default:
				line = "removeall"
				s.RemoveAllAndAccount()
			}
			d1, wb1 := usage.DirtyMemoryAccounting.Copy()
			fmt.Fprintf(w, "%s => %d %d %s\n", line, int64(d1-d0), int64(wb1-wb0), sfDirtyDump(&s))
		}
		s.RemoveAllAndAccount()
	}
	return nil
}

// ---- FrameRefSet ----

func sfFrameDump(s *fsutil.FrameRefSet) string {
	var parts []string
	for seg := s.FirstSegment(); seg.Ok(); seg = seg.NextSegment() {
		parts = append(parts, fmt.Sprintf("%d-%d%v", seg.Start(), seg.End(), seg.Value()))
	}
	if parts == nil {
		return "empty"
	}
	return strings.Join(parts, " ")
}

func sfMapped(m *usage.MemoryLocked) string {
	var parts []string
	for cg := uint32(0); cg < 3; cg++ {
		st, _ := m.CopyPerCg(cg)
		parts = append(parts, fmt.Sprint(st.Mapped))
	}
	return strings.Join(parts, "/")
}

func sfFrameRef(w *bufio.Writer) error {
	r := rand.New(rand.NewPCG(1201, 1202))
	const pg = hostarch.PageSize
	saved := usage.MemoryAccounting
	defer func() { usage.MemoryAccounting = saved }()
	for script := 0; script < 40; script++ {
		usage.MemoryAccounting = usage.NewMemoryLocked()
		var s fsutil.FrameRefSet
		fmt.Fprintln(w, "new")
		for step := 0; step < 120; step++ {
			a := uint64(r.IntN(40))
			b := a + 1 + uint64(r.IntN(12))
			fr := memmap.FileRange{Start: a * pg, End: b * pg}
			if r.IntN(5) < 3 {
				cg := uint32(r.IntN(3))
				s.IncRefAndAccount(fr, cg)
				fmt.Fprintf(w, "inc %d %d %d", fr.Start, fr.End, cg)
			} else {
				s.DecRefAndAccount(fr)
				fmt.Fprintf(w, "dec %d %d", fr.Start, fr.End)
			}
			fmt.Fprintf(w, " => %s %s\n", sfMapped(usage.MemoryAccounting), sfFrameDump(&s))
		}
	}
	return nil
}

// ---- FileRangeSet ----

func sfCacheDump(s *fsutil.FileRangeSet) string {
	var parts []string
	for seg := s.FirstSegment(); seg.Ok(); seg = seg.NextSegment() {
		parts = append(parts, fmt.Sprintf("%d-%d@%d", seg.Start(), seg.End(), seg.Value()))
	}
	if parts == nil {
		return "empty"
	}
	return strings.Join(parts, " ")
}

// sfCacheRead hashes the cached content of every segment overlapping mr.
func sfCacheRead(s *fsutil.FileRangeSet, mf *pgalloc.MemoryFile, mr memmap.MappableRange) string {
	var parts []string
	for seg := s.LowerBoundSegment(mr.Start); seg.Ok() && seg.Start() < mr.End; seg = seg.NextSegment() {
		sr := seg.Range().Intersect(mr)
		ims, err := mf.MapInternal(seg.FileRangeOf(sr), hostarch.Read)
		if err != nil {
			parts = append(parts, "err "+sfuErr(err))
			continue
		}
		parts = append(parts, fmt.Sprintf("%d-%d:%08x", sr.Start, sr.End, sfFnv(sfReadSeq(ims))))
	}
	if parts == nil {
		return "none"
	}
	return strings.Join(parts, " ")
}

// sfReader is a readAt for Fill. mode 0 reads fully, 1 reads at most 1000
// bytes per call, 2 fails with EIO at errAt.
type sfReader struct {
	mode  int
	errAt uint64
	seed  byte
	calls []string
}

func (rd *sfReader) readAt(_ gcontext.Context, dsts safemem.BlockSeq, off uint64) (uint64, error) {
	n := dsts.NumBytes()
	var err error
	switch rd.mode {
	case 1:
		n = min(n, 1000)
	case 2:
		if off >= rd.errAt {
			n, err = 0, unix.EIO
		} else if off+n > rd.errAt {
			n, err = rd.errAt-off, unix.EIO
		}
	}
	rd.calls = append(rd.calls, fmt.Sprintf("%d:%d", off, n))
	buf := make([]byte, n)
	for i := range buf {
		buf[i] = sfByte(off+uint64(i), rd.seed)
	}
	if _, cerr := safemem.CopySeq(dsts, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf))); cerr != nil {
		panic(cerr)
	}
	return n, err
}

// sfWriter is a writeAt for SyncDirty. mode 0 writes fully, 1 writes at
// most 3000 bytes per call, 2 fails with EIO at errAt.
type sfWriter struct {
	mode  int
	errAt uint64
	calls []string
}

func (wr *sfWriter) writeAt(_ gcontext.Context, srcs safemem.BlockSeq, off uint64) (uint64, error) {
	n := srcs.NumBytes()
	var err error
	switch wr.mode {
	case 1:
		n = min(n, 3000)
	case 2:
		if off >= wr.errAt {
			n, err = 0, unix.EIO
		} else if off+n > wr.errAt {
			n, err = wr.errAt-off, unix.EIO
		}
	}
	data := sfReadSeq(srcs.TakeFirst64(n))
	wr.calls = append(wr.calls, fmt.Sprintf("%d:%d:%08x", off, n, sfFnv(data)))
	return n, err
}

func sfCalls(c []string) string {
	if len(c) == 0 {
		return "-"
	}
	return strings.Join(c, ",")
}

func sfFileRange(w *bufio.Writer) error {
	r := rand.New(rand.NewPCG(1301, 1302))
	const pg = uint64(hostarch.PageSize)
	hpg := uint64(hostarch.HugePageSize)
	ctx := gcontext.Background()
	for script := 0; script < 24; script++ {
		huge := script%3 == 2
		fd, err := memutil.CreateMemFD("sentryfsutil-golden", 0)
		if err != nil {
			return err
		}
		acct := usage.NewMemoryLocked()
		mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "sentryfsutil-golden"), pgalloc.MemoryFileOpts{
			DelayedEviction:      pgalloc.DelayedEvictionManual,
			DisableIMAWorkAround: true,
			ExpectHugepages:      huge,
			Accounting:           acct,
		})
		if err != nil {
			return err
		}
		var cache fsutil.FileRangeSet
		var dirty fsutil.DirtySet
		// span is the key space of the script in pages.
		span := 48
		if huge {
			span = int(3 * hpg / pg)
		}
		pgRange := func() memmap.MappableRange {
			a := uint64(r.IntN(span))
			b := a + 1 + uint64(r.IntN(span/4+1))
			return memmap.MappableRange{Start: a * pg, End: b * pg}
		}
		fmt.Fprintf(w, "new %t\n", huge)
		d0, wb0 := usage.DirtyMemoryAccounting.Copy()
		for step := 0; step < 50; step++ {
			var line, res string
			switch op := r.IntN(16); {
			case op < 4:
				req := pgRange()
				opt := req
				opt.Start -= min(opt.Start, uint64(r.IntN(4))*pg)
				opt.End += uint64(r.IntN(4)) * pg
				if huge && r.IntN(2) == 0 {
					opt.Start &^= hpg - 1
					opt.End = (opt.End + hpg - 1) &^ (hpg - 1)
				}
				fileSize := opt.End - pg + uint64(r.IntN(int(2*pg)))
				if r.IntN(4) == 0 {
					fileSize = uint64(r.IntN(int(opt.End + pg)))
				}
				rd := &sfReader{mode: r.IntN(4), seed: byte(r.IntN(256))}
				rd.errAt = req.Start + uint64(r.IntN(int(req.Length()+pg)))
				opts := pgalloc.AllocOpts{Kind: usage.PageCache, MemCgID: uint32(r.IntN(3)), Huge: r.IntN(2) == 0, Mode: pgalloc.AllocationMode(r.IntN(2))}
				line = fmt.Sprintf("fill %d %d %d %d %d %d %d %d %t %d", req.Start, req.End, opt.Start, opt.End, fileSize, rd.mode, rd.errAt, rd.seed, opts.Huge, opts.MemCgID)
				readAt := rd.readAt
				if rd.mode == 3 {
					readAt = nil
				}
				line += fmt.Sprintf(" %d", opts.Mode)
				n, err := cache.Fill(ctx, req, opt, fileSize, mf, opts, readAt)
				res = fmt.Sprintf("%d %s %s %s", n, sfuErr(err), sfCalls(rd.calls), sfCacheDump(&cache))
			case op < 5:
				req := pgRange()
				opt := memmap.MappableRange{Start: req.Start - min(req.Start, uint64(r.IntN(4))*pg), End: req.End + uint64(r.IntN(4))*pg}
				line = fmt.Sprintf("pages %d %d %d %d", req.Start, req.End, opt.Start, opt.End)
				res = fmt.Sprint(cache.PagesToFill(req, opt))
			case op < 7:
				mr := pgRange()
				line = fmt.Sprintf("read %d %d", mr.Start, mr.End)
				res = sfCacheRead(&cache, mf, mr)
			case op < 9:
				// Write a pattern into cached pages of mr and mark them dirty.
				mr := pgRange()
				seed := byte(r.IntN(256))
				keep := r.IntN(4) == 0
				line = fmt.Sprintf("write %d %d %d %t", mr.Start, mr.End, seed, keep)
				var parts []string
				for seg := cache.LowerBoundSegment(mr.Start); seg.Ok() && seg.Start() < mr.End; seg = seg.NextSegment() {
					sr := seg.Range().Intersect(mr)
					ims, err := mf.MapInternal(seg.FileRangeOf(sr), hostarch.Write)
					if err != nil {
						return err
					}
					buf := make([]byte, sr.Length())
					for i := range buf {
						buf[i] = sfByte(sr.Start+uint64(i), seed)
					}
					if _, err := safemem.CopySeq(ims, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf))); err != nil {
						return err
					}
					if keep {
						dirty.KeepDirty(sr)
					} else {
						dirty.MarkDirty(sr)
					}
					parts = append(parts, fmt.Sprintf("%d-%d", sr.Start, sr.End))
				}
				res = sfCalls(parts) + " " + sfDirtyDump(&dirty)
			case op < 10:
				end := uint64(r.IntN(span+1)) * pg
				if r.IntN(2) == 0 {
					end += uint64(1 + r.IntN(int(pg-1)))
				}
				line = fmt.Sprintf("truncate %d", end)
				n := cache.Truncate(end, mf)
				if err := mf.WaitReleaserIdle(ctx); err != nil {
					return err
				}
				res = fmt.Sprintf("%d %s", n, sfCacheDump(&cache))
			case op < 11:
				mr := pgRange()
				line = fmt.Sprintf("drop %d %d", mr.Start, mr.End)
				cache.Drop(mr, mf)
				dirty.KeepClean(mr)
				if err := mf.WaitReleaserIdle(ctx); err != nil {
					return err
				}
				res = sfCacheDump(&cache)
			case op < 15:
				mr := pgRange()
				max := mr.Start + uint64(r.IntN(int(mr.Length()+2*pg)))
				if r.IntN(3) == 0 {
					max = math.MaxUint64
				}
				wr := &sfWriter{mode: r.IntN(3)}
				wr.errAt = mr.Start + uint64(r.IntN(int(mr.Length()+pg)))
				all := r.IntN(4) == 0
				var err error
				if all {
					line = fmt.Sprintf("syncall %d %d %d", max, wr.mode, wr.errAt)
					err = fsutil.SyncDirtyAll(ctx, &cache, &dirty, max, mf, wr.writeAt)
				} else {
					line = fmt.Sprintf("sync %d %d %d %d %d", mr.Start, mr.End, max, wr.mode, wr.errAt)
					err = fsutil.SyncDirty(ctx, mr, &cache, &dirty, max, mf, wr.writeAt)
				}
				res = fmt.Sprintf("%s %s %s", sfuErr(err), sfCalls(wr.calls), sfDirtyDump(&dirty))
			default:
				line = "dropall"
				n := cache.DropAll(mf)
				dirty.RemoveAllAndAccount()
				if err := mf.WaitReleaserIdle(ctx); err != nil {
					return err
				}
				res = fmt.Sprint(n)
			}
			// Freed pages are released asynchronously; wait so that later
			// allocations do not depend on timing.
			if err := mf.WaitReleaserIdle(ctx); err != nil {
				return err
			}
			d1, wb1 := usage.DirtyMemoryAccounting.Copy()
			st := mf.AllocationStats()
			fmt.Fprintf(w, "%s => %s ; %d %d ; %s ; %d\n", line, res, int64(d1-d0), int64(wb1-wb0), pgAcct(acct), st.AllocatedBytes)
		}
		cache.DropAll(mf)
		dirty.RemoveAllAndAccount()
		mf.Destroy()
	}
	return nil
}

// ---- MmapFile implementations ----

// sfCloser counts Close calls.
type sfCloser struct{ n int }

func (c *sfCloser) Close() error { c.n++; return nil }

// sfCatch runs f and returns "panic <msg>" if it panics, else "ok".
func sfCatch(f func()) (res string) {
	defer func() {
		if p := recover(); p != nil {
			res = fmt.Sprintf("panic %v", p)
		}
	}()
	f()
	return "ok"
}

// sfCachedState dumps the unexported state of an MmapCachedFile.
func sfCachedState(f *fsutil.MmapCachedFile) string {
	v := reflect.ValueOf(f).Elem()
	var refs []string
	it := v.FieldByName("refs").MapRange()
	for it.Next() {
		refs = append(refs, fmt.Sprintf("%d:%d", it.Key().Uint(), it.Value().Int()))
	}
	slices.Sort(refs)
	memAcct := (*fsutil.FrameRefSet)(unsafe.Pointer(v.FieldByName("memAcct").UnsafeAddr()))
	return fmt.Sprintf("refs=[%s] maps=%d old=%d released=%t acct=%s", strings.Join(refs, ","),
		v.FieldByName("mappings").Len(), v.FieldByName("oldMappings").Len(), v.FieldByName("mappableReleased").Bool(), sfFrameDump(memAcct))
}

// sfPreciseState dumps the reference set of an MmapPreciseFile. refsSet has
// the layout of FileRangeSet: both are uint64-valued instantiations with
// minDegree 3 and no gap tracking.
func sfPreciseState(f *fsutil.MmapPreciseFile) string {
	v := reflect.ValueOf(f).Elem()
	refs := (*fsutil.FileRangeSet)(unsafe.Pointer(v.FieldByName("refs").UnsafeAddr()))
	var parts []string
	for seg := refs.FirstSegment(); seg.Ok(); seg = seg.NextSegment() {
		parts = append(parts, fmt.Sprintf("%d-%d:%d", seg.Start(), seg.End(), seg.Value()))
	}
	return fmt.Sprintf("refs=[%s] released=%t", strings.Join(parts, ","), v.FieldByName("mappableReleased").Bool())
}

// sfMemfd returns a memfd of size bytes filled with sfByte(off, 7).
func sfMemfd(size uint64) (int, error) {
	fd, err := memutil.CreateMemFD("sentryfsutil-mmap", 0)
	if err != nil {
		return -1, err
	}
	buf := make([]byte, size)
	for i := range buf {
		buf[i] = sfByte(uint64(i), 7)
	}
	if _, err := unix.Pwrite(fd, buf, 0); err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// sfMapOp reads or writes fr through f.MapInternal and returns the hash of
// the bytes then in the memfd at fr.
func sfMapOp(f memmap.File, memfd int, fr memmap.FileRange, write bool, seed byte) string {
	at := hostarch.Read
	if write {
		at = hostarch.ReadWrite
	}
	ims, err := f.MapInternal(fr, at)
	if err != nil {
		return "err " + sfuErr(err)
	}
	if ims.NumBytes() != fr.Length() {
		return fmt.Sprintf("short %d", ims.NumBytes())
	}
	if write {
		buf := make([]byte, fr.Length())
		for i := range buf {
			buf[i] = sfByte(fr.Start+uint64(i), seed)
		}
		if _, err := safemem.CopySeq(ims, safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf))); err != nil {
			return "err " + sfuErr(err)
		}
	}
	mapped := sfFnv(sfReadSeq(ims))
	file := make([]byte, fr.Length())
	if _, err := unix.Pread(memfd, file, int64(fr.Start)); err != nil {
		return "err " + sfuErr(err)
	}
	return fmt.Sprintf("%08x %08x", mapped, sfFnv(file))
}

func sfMmapFile(w *bufio.Writer) error {
	r := rand.New(rand.NewPCG(1401, 1402))
	const pg = uint64(hostarch.PageSize)
	chunk := uint64(hostarch.HugePageSize)
	size := 4 * chunk
	saved := usage.MemoryAccounting
	defer func() { usage.MemoryAccounting = saved }()

	// MmapFileRefs.
	for script := 0; script < 10; script++ {
		c := &sfCloser{}
		f := fsutil.MmapFileRefs{Closer: c}
		fmt.Fprintln(w, "refs")
		for step := 0; step < 40; step++ {
			var line, res string
			switch op := r.IntN(10); {
			case op < 5:
				n := uint64(1 + r.IntN(8))
				if r.IntN(15) == 0 {
					n = math.MaxInt64 / 4096 * 4096
				}
				fr := memmap.FileRange{Start: 0, End: n * pg}
				line = fmt.Sprintf("inc %d", fr.End)
				res = sfCatch(func() { f.IncRef(fr, 0) })
			case op < 9:
				fr := memmap.FileRange{Start: pg, End: pg + uint64(1+r.IntN(8))*pg}
				line = fmt.Sprintf("dec %d %d", fr.Start, fr.End)
				res = sfCatch(func() { f.DecRef(fr) })
			default:
				line = "release"
				res = sfCatch(f.MappableRelease)
			}
			fmt.Fprintf(w, "%s => %s %d\n", line, res, c.n)
		}
	}

	// MmapNoInternalFile.
	{
		fd, err := sfMemfd(pg)
		if err != nil {
			return err
		}
		var f fsutil.MmapNoInternalFile
		f.SetFD(fd)
		f.Closer = &f
		_, err = f.MapInternal(memmap.FileRange{Start: 0, End: pg}, hostarch.Read)
		dfd, derr := f.DataFD(memmap.FileRange{Start: 0, End: pg})
		fmt.Fprintf(w, "nointernal => %s %t %s %t\n", sfuErr(err), dfd == fd, sfuErr(derr), f.FD() == fd)
		f.IncRef(memmap.FileRange{Start: 0, End: pg}, 0)
		f.MappableRelease()
		open := f.FD() >= 0
		f.DecRef(memmap.FileRange{Start: 0, End: pg})
		fmt.Fprintf(w, "nointernal release => %t %t\n", open, f.FD() >= 0)
	}

	// MmapCachedFile and MmapPreciseFile.
	for script := 0; script < 30; script++ {
		cached := script%2 == 0
		usage.MemoryAccounting = usage.NewMemoryLocked()
		memfd, err := sfMemfd(size)
		if err != nil {
			return err
		}
		fd, err := unix.Dup(memfd)
		if err != nil {
			return err
		}
		var cf fsutil.MmapCachedFile
		var pf fsutil.MmapPreciseFile
		var f memmap.File = &pf
		if cached {
			cf.SetFD(fd)
			f = &cf
			fmt.Fprintln(w, "cached")
		} else {
			pf.SetFD(fd)
			fmt.Fprintln(w, "precise")
		}
		state := func() string {
			s := ""
			if cached {
				s = sfCachedState(&cf) + " mapped=" + sfMapped(usage.MemoryAccounting)
			} else {
				s = sfPreciseState(&pf)
			}
			return fmt.Sprintf("%s fd=%t", s, f.FD() >= 0)
		}
		var held []memmap.FileRange
		var mapsHeld []memmap.FileRange
		released := false
		// pageRefs and pageMapped model MmapPreciseFile's references and
		// internal mappings per page. See preciseMapRange.
		pageRefs := map[uint64]int{}
		pageMapped := map[uint64]bool{}
		addRefs := func(fr memmap.FileRange, d int) {
			for p := fr.Start; p < fr.End; p += pg {
				pageRefs[p] += d
				if pageRefs[p] == 0 {
					delete(pageRefs, p)
					delete(pageMapped, p)
				}
			}
		}
		randFR := func() memmap.FileRange {
			a := uint64(r.IntN(int(size/pg) - 1))
			n := uint64(1 + r.IntN(16))
			if r.IntN(4) == 0 {
				n += uint64(r.IntN(int(chunk / pg)))
			}
			b := min(a+n, size/pg)
			return memmap.FileRange{Start: a * pg, End: b * pg}
		}
		for step := 0; step < 50 && f.FD() >= 0; step++ {
			var line, res string
			switch op := r.IntN(16); {
			case op < 4 && !released:
				fr := randFR()
				cg := uint32(r.IntN(3))
				line = fmt.Sprintf("inc %d %d %d", fr.Start, fr.End, cg)
				f.IncRef(fr, cg)
				addRefs(fr, 1)
				held = append(held, fr)
				res = "ok"
			case op < 6 && cached && !released:
				fr := randFR()
				line = fmt.Sprintf("addmap %d %d", fr.Start, fr.End)
				cf.AddMapping(hostarch.AddrRange{Start: 0x10000, End: 0x10000 + hostarch.Addr(fr.Length())}, fr.Start)
				mapsHeld = append(mapsHeld, fr)
				res = "ok"
			case op < 8 && len(held) > 0:
				i := r.IntN(len(held))
				fr := held[i]
				held = slices.Delete(held, i, i+1)
				line = fmt.Sprintf("dec %d %d", fr.Start, fr.End)
				f.DecRef(fr)
				addRefs(fr, -1)
				res = "ok"
			case op < 9 && len(mapsHeld) > 0:
				i := r.IntN(len(mapsHeld))
				fr := mapsHeld[i]
				mapsHeld = slices.Delete(mapsHeld, i, i+1)
				line = fmt.Sprintf("removemap %d %d", fr.Start, fr.End)
				cf.RemoveMapping(hostarch.AddrRange{Start: 0x10000, End: 0x10000 + hostarch.Addr(fr.Length())}, fr.Start)
				res = "ok"
			case op < 13 && len(held) > 0:
				// Access a subrange of a held range.
				h := held[r.IntN(len(held))]
				n := h.Length() / pg
				a := uint64(r.IntN(int(n)))
				b := a + 1 + uint64(r.IntN(int(n-a)))
				fr := memmap.FileRange{Start: h.Start + a*pg, End: h.Start + b*pg}
				if !cached {
					fr = preciseMapRange(fr, pageMapped)
					for p := fr.Start; p < fr.End; p += pg {
						pageMapped[p] = true
					}
				}
				write := r.IntN(2) == 0
				seed := byte(r.IntN(256))
				line = fmt.Sprintf("map %d %d %t %d", fr.Start, fr.End, write, seed)
				res = sfMapOp(f, memfd, fr, write, seed)
			case op < 14 && cached:
				fail := r.IntN(3) == 0
				line = fmt.Sprintf("regen %t", fail)
				newFD, err := unix.Dup(memfd)
				if err != nil {
					return err
				}
				err = cf.RegenerateMappings(newFD, func() error {
					if fail {
						return unix.EIO
					}
					return unix.Dup3(newFD, cf.FD(), 0)
				})
				unix.Close(newFD)
				res = sfuErr(err)
			case op < 15 && !released && step > 35:
				line = "release"
				f.(fsutil.MmapFile).MappableRelease()
				released = true
				res = "ok"
			default:
				line = "state"
				res = "ok"
			}
			fmt.Fprintf(w, "%s => %s ; %s\n", line, res, state())
		}
		// Drop everything so the file closes.
		if !released {
			f.(fsutil.MmapFile).MappableRelease()
		}
		for _, fr := range held {
			f.DecRef(fr)
		}
		for _, fr := range mapsHeld {
			cf.RemoveMapping(hostarch.AddrRange{Start: 0x10000, End: 0x10000 + hostarch.Addr(fr.Length())}, fr.Start)
		}
		fmt.Fprintf(w, "end => %s\n", state())
		unix.Close(memfd)
	}
	return nil
}

// preciseMapRange shortens fr so that it never holds an unmapped page
// followed by a mapped one. MmapPreciseFile.MapInternal inserts the mapping
// of such a gap with merging; if the host placed it just below the next
// mapping, the two merge and MapInternal skips the rest of fr and fails
// with "failed to map range". Host address placement decides that, so the
// golden data avoids it.
func preciseMapRange(fr memmap.FileRange, mapped map[uint64]bool) memmap.FileRange {
	const pg = uint64(hostarch.PageSize)
	sawGap := false
	for p := fr.Start; p < fr.End; p += pg {
		if !mapped[p] {
			sawGap = true
		} else if sawGap {
			fr.End = p
			break
		}
	}
	return fr
}
