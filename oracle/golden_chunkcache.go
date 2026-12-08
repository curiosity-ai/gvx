package main

// Golden data for pkg/sentry/fsimpl/chunkcache.
//
//	maxfill.txt  MaxFillRange over random ranges.
//	readat.txt   ReadAtToBlocks over block lists and readers that end, stop
//	             short, or fail.
//	dircursor.txt  DirCursor iteration and seeks.
//	cache.txt    Cache operations against an in-memory backend that mirrors
//	             hostfs (chunkcacheBackend) and a chunk memory that logs
//	             allocations and Sentry writes (chunkcacheMem).
//
// Every line prints its inputs. tests/Gvx.Tests/ChunkcacheGoldenTests.cs
// mirrors the backend and the memory and replays the lines.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/context"
	gerrors "z.gfire.dev/gvx/pkg/errors"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/chunkcache"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

func init() { registerGolden("chunkcache", goldenChunkcache) }

// chunkcacheErr prints nil as 0, io.EOF as EOF, an errno as its number, a
// BusError as bus:<inner>, and a joined error as its first member.
func chunkcacheErr(err error) string {
	if err == nil {
		return "0"
	}
	if err == io.EOF {
		return "EOF"
	}
	var be *memmap.BusError
	if errors.As(err, &be) {
		return "bus:" + chunkcacheErr(be.Err)
	}
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		return chunkcacheErr(j.Unwrap()[0])
	}
	if e, ok := err.(*gerrors.Error); ok {
		return fmt.Sprint(uint32(e.Errno()))
	}
	return "other:" + err.Error()
}

func chunkcacheHash(b []byte) string { return fsutilxHash(b) }

func goldenChunkcache(dir string) error {
	if err := chunkcacheMaxFill(dir); err != nil {
		return err
	}
	if err := chunkcacheReadAt(dir); err != nil {
		return err
	}
	if err := chunkcacheDirCursor(dir); err != nil {
		return err
	}
	return chunkcacheCache(dir)
}

func chunkcacheMaxFill(dir string) error {
	r := rand.New(rand.NewPCG(1301, 1302))
	return createText(filepath.Join(dir, "maxfill.txt"), func(w *bufio.Writer) {
		for i := 0; i < 2000; i++ {
			pg := func(n int) uint64 { return uint64(r.IntN(n)) * hostarch.PageSize }
			reqStart := pg(64)
			reqEnd := reqStart + pg(40) + hostarch.PageSize
			optStart := reqStart - min(reqStart, pg(40))
			optEnd := reqEnd + pg(40)
			got := chunkcache.MaxFillRange(memmap.MappableRange{Start: reqStart, End: reqEnd}, memmap.MappableRange{Start: optStart, End: optEnd})
			fmt.Fprintf(w, "%d %d %d %d => %d %d\n", reqStart, reqEnd, optStart, optEnd, got.Start, got.End)
		}
		var ref atomicbitops.Int64
		for _, v := range []int64{-3, 0, 1, 5} {
			ref.Store(v)
			ok := chunkcache.TryIncRef(&ref)
			fmt.Fprintf(w, "tryincref %d => %t %d\n", v, ok, ref.Load())
		}
	})
}

func chunkcacheReadAt(dir string) error {
	r := rand.New(rand.NewPCG(1303, 1304))
	return createText(filepath.Join(dir, "readat.txt"), func(w *bufio.Writer) {
		for i := 0; i < 1500; i++ {
			size := r.IntN(5000)
			src := patternBytes(size, uint64(i))
			// mode 0 reads like a file, 1 stops short without an error, 2
			// fails with EIO at failAt, 3 returns EOF with no bytes.
			mode := r.IntN(4)
			short := 1 + r.IntN(700)
			failAt := r.IntN(size + 1)
			nblocks := r.IntN(5)
			var blocks []safemem.Block
			var bufs [][]byte
			var desc []string
			for b := 0; b < nblocks; b++ {
				n := r.IntN(2000)
				unsafeBlock := r.IntN(2) == 0
				buf := make([]byte, n)
				bufs = append(bufs, buf)
				if unsafeBlock {
					blocks = append(blocks, safemem.BlockFromUnsafeSlice(buf))
				} else {
					blocks = append(blocks, safemem.BlockFromSafeSlice(buf))
				}
				desc = append(desc, fmt.Sprintf("%d:%t", n, unsafeBlock))
			}
			off := int64(r.IntN(size + 100))
			readAt := func(p []byte, off int64) (int, error) {
				switch mode {
				case 3:
					return 0, io.EOF
				case 2:
					if off >= int64(failAt) {
						return 0, linuxerr.EIO
					}
					n := copy(p, src[off:min(int64(failAt), int64(len(src)))])
					if n < len(p) {
						return n, linuxerr.EIO
					}
					return n, nil
				}
				if off >= int64(len(src)) {
					if mode == 1 {
						return 0, nil
					}
					return 0, io.EOF
				}
				n := copy(p, src[off:])
				if mode == 1 {
					n = min(n, short)
					return n, nil
				}
				if n < len(p) {
					return n, io.EOF
				}
				return n, nil
			}
			done, noff, err := chunkcache.ReadAtToBlocks(safemem.BlockSeqFromSlice(blocks), off, readAt)
			var all []byte
			for _, b := range bufs {
				all = append(all, b...)
			}
			fmt.Fprintf(w, "readat %d %d %d %d %d [%s] %d => %d %d %s %s\n", i, size, mode, short, failAt, strings.Join(desc, ","), off,
				done, noff, chunkcacheErr(err), chunkcacheHash(all))
		}
	})
}

func chunkcacheDirCursor(dir string) error {
	r := rand.New(rand.NewPCG(1305, 1306))
	return createText(filepath.Join(dir, "dircursor.txt"), func(w *bufio.Writer) {
		for script := 0; script < 50; script++ {
			var c chunkcache.DirCursor
			n := r.IntN(8)
			gen := 0
			loadFails := false
			fmt.Fprintf(w, "new %d\n", n)
			for step := 0; step < 30; step++ {
				switch op := r.IntN(10); {
				case op < 1:
					loadFails = !loadFails
					fmt.Fprintf(w, "loadfails %t\n", loadFails)
				case op < 6:
					limit := r.IntN(n + 2)
					var seen []string
					cb := vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
						if len(seen) == limit {
							return linuxerr.EINVAL
						}
						seen = append(seen, fmt.Sprintf("%s/%d/%d", d.Name, d.Ino, d.NextOff))
						return nil
					})
					err := c.IterDirents(&cb, func() ([]vfs.Dirent, error) {
						if loadFails {
							return nil, linuxerr.EIO
						}
						gen++
						ds := make([]vfs.Dirent, n)
						for i := range ds {
							ds[i] = vfs.Dirent{Name: fmt.Sprintf("g%de%d", gen, i), Type: linux_DT_REG, Ino: uint64(100*gen + i), NextOff: int64(i + 1)}
						}
						return ds, nil
					})
					fmt.Fprintf(w, "iter %d => %s [%s]\n", limit, chunkcacheErr(err), strings.Join(seen, ","))
				default:
					off := int64(r.IntN(10)) - 2
					whence := int32(r.IntN(4))
					got, err := c.SeekDir(off, whence)
					fmt.Fprintf(w, "seek %d %d => %d %s\n", off, whence, got, chunkcacheErr(err))
				}
			}
		}
	})
}

const linux_DT_REG = 8

// chunkcacheMem is chunk memory that hands out ranges with gaps between them,
// maps every splitEvery-th allocation as two blocks, and logs its use.
type chunkcacheMem struct {
	*mmFile
	next       uint64
	allocs     []memmap.FileRange
	bufs       [][]byte
	held       int
	n          int
	splitEvery int
	failAlloc  bool
	notes      []string
}

func (m *chunkcacheMem) AllocateChunk(length uint64) (memmap.FileRange, error) {
	if m.failAlloc {
		return memmap.FileRange{}, linuxerr.ENOMEM
	}
	fr := memmap.FileRange{Start: m.next, End: m.next + length}
	m.next += length + 0x3000
	m.allocs = append(m.allocs, fr)
	m.bufs = append(m.bufs, make([]byte, length))
	m.held++
	return fr, nil
}

func (m *chunkcacheMem) find(fr memmap.FileRange) ([]byte, int) {
	for i, a := range m.allocs {
		if fr.Start >= a.Start && fr.End <= a.End {
			return m.bufs[i][fr.Start-a.Start : fr.End-a.Start], i
		}
	}
	panic(fmt.Sprintf("chunkcacheMem: no allocation holds %v", fr))
}

func (m *chunkcacheMem) MapInternal(fr memmap.FileRange, at hostarch.AccessType) (safemem.BlockSeq, error) {
	buf, i := m.find(fr)
	if m.splitEvery > 0 && i%m.splitEvery == m.splitEvery-1 && len(buf) > 1 {
		h := len(buf) / 2
		return safemem.BlockSeqFromSlice([]safemem.Block{safemem.BlockFromSafeSlice(buf[:h]), safemem.BlockFromSafeSlice(buf[h:])}), nil
	}
	return safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf)), nil
}

func (m *chunkcacheMem) DecRef(fr memmap.FileRange) { m.held-- }

func (m *chunkcacheMem) NoteHostWrite(fr memmap.FileRange) {
	m.notes = append(m.notes, fmt.Sprintf("%x-%x", fr.Start, fr.End))
}

// chunkcacheBackend is a file in memory. It attaches like hostfs: the first
// PrepareAddMappingLocked creates the chunk map, and DropBackendLocked
// detaches.
type chunkcacheBackend struct {
	c        *chunkcache.Cache
	mem      chunkcache.ChunkMemory
	data     []byte
	attached bool
	writable bool
	prepErr  error
	readErr  int // chunk index whose read fails with EIO, or -1
	flushErr error
	log      []string
}

func (b *chunkcacheBackend) ChunkMemory() chunkcache.ChunkMemory { return b.mem }
func (b *chunkcacheBackend) FileSizeLocked() uint64              { return uint64(len(b.data)) }

func (b *chunkcacheBackend) CanTranslateLocked(write bool) error {
	if !b.attached {
		return linuxerr.ENODEV
	}
	if write && !b.writable {
		return linuxerr.EACCES
	}
	return nil
}

func (b *chunkcacheBackend) PrepareAddMappingLocked() error {
	b.log = append(b.log, "prepare")
	if b.prepErr != nil {
		return b.prepErr
	}
	if !b.attached {
		b.attached = true
		b.c.Chunks = make(map[uint64]*chunkcache.Chunk)
		b.c.Active.Store(true)
	}
	return nil
}

func (b *chunkcacheBackend) ReadChunkAtLocked(dst []byte, off int64) error {
	b.log = append(b.log, fmt.Sprintf("read %d %d", off, len(dst)))
	if int(off>>chunkcache.ChunkShift) == b.readErr {
		return linuxerr.EIO
	}
	if off >= int64(len(b.data)) {
		return io.EOF
	}
	if n := copy(dst, b.data[off:]); n < len(dst) {
		return io.EOF
	}
	return nil
}

func (b *chunkcacheBackend) FlushLocked(start, end uint64) error {
	b.log = append(b.log, fmt.Sprintf("flush %d %d", start, end))
	if b.flushErr != nil {
		return b.flushErr
	}
	idxs := make([]uint64, 0, len(b.c.Chunks))
	for idx := range b.c.Chunks {
		idxs = append(idxs, idx)
	}
	slices.Sort(idxs)
	for _, idx := range idxs {
		ch := b.c.Chunks[idx]
		base := idx << chunkcache.ChunkShift
		if !ch.Dirty || base >= end || base+chunkcache.ChunkSize <= start {
			continue
		}
		if base < uint64(len(b.data)) {
			copy(b.data[base:], ch.Buf[:min(uint64(chunkcache.ChunkSize), uint64(len(b.data))-base)])
		}
		if b.c.WritableMaps == 0 {
			ch.Dirty = false
		}
	}
	return nil
}

func (b *chunkcacheBackend) DropBackendLocked() {
	b.log = append(b.log, "dropbackend")
	b.attached = false
}

func (b *chunkcacheBackend) TranslateError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, linuxerr.ENOMEM) {
		return linuxerr.ENOSPC
	}
	return err
}

type chunkcacheMapping struct {
	ms       *mmSpace
	ar       hostarch.AddrRange
	off      uint64
	writable bool
}

func chunkcacheCache(dir string) error {
	r := rand.New(rand.NewPCG(1307, 1308))
	errs := []error{nil, linuxerr.EIO, linuxerr.ENOSPC}
	return createText(filepath.Join(dir, "cache.txt"), func(w *bufio.Writer) {
		for script := 0; script < 60; script++ {
			var mem *chunkcacheMem
			memKind := r.IntN(3)
			if memKind > 0 {
				mem = &chunkcacheMem{mmFile: &mmFile{name: "mem"}, next: 0x10000}
				if memKind == 2 {
					mem.splitEvery = 3
				}
			}
			size := r.IntN(6 * chunkcache.ChunkSize)
			c := &chunkcache.Cache{}
			b := &chunkcacheBackend{c: c, data: patternBytes(size, uint64(script)), readErr: -1, writable: r.IntN(4) != 0}
			if mem != nil {
				b.mem = mem
			}
			c.Init(b)
			fmt.Fprintf(w, "new %d %d %d %t\n", script, memKind, size, b.writable)
			var invals []string
			spaces := []*mmSpace{{id: 0, log: &invals}, {id: 1, log: &invals}}
			var maps []chunkcacheMapping
			pageIn := func(n uint64) uint64 { return uint64(r.Int64N(int64(n/hostarch.PageSize)+1)) * hostarch.PageSize }
			for step := 0; step < 70; step++ {
				fsize := uint64(len(b.data))
				var line string
				switch op := r.IntN(32); {
				case op < 7:
					start := pageIn(fsize + 2*hostarch.PageSize)
					end := start + hostarch.PageSize*uint64(1+r.IntN(20))
					ostart := start - min(start, hostarch.PageSize*uint64(r.IntN(20)))
					oend := end + hostarch.PageSize*uint64(r.IntN(40))
					write := r.IntN(3) == 0
					at := hostarch.Read
					if write {
						at = hostarch.ReadWrite
					}
					ts, err := c.Translate(context.Background(), memmap.MappableRange{Start: start, End: end}, memmap.MappableRange{Start: ostart, End: oend}, at)
					var parts []string
					for _, t := range ts {
						kind := "heap"
						if t.File == memmap.File(mem) && mem != nil {
							kind = "mem"
						}
						bs, merr := t.File.MapInternal(t.FileRange(), at)
						var hb []byte
						for !bs.IsEmpty() {
							hb = append(hb, bs.Head().ToSlice()...)
							bs = bs.Tail()
						}
						parts = append(parts, fmt.Sprintf("%d-%d:%s:%d:%s:%s:%s", t.Source.Start, t.Source.End, kind, t.Offset, t.Perms, chunkcacheErr(merr), chunkcacheHash(hb)))
					}
					line = fmt.Sprintf("translate %d %d %d %d %t => %s [%s]", start, end, ostart, oend, write, chunkcacheErr(err), strings.Join(parts, " "))
				case op < 11:
					si := r.IntN(2)
					npages := uint64(1 + r.IntN(40))
					arStart := hostarch.Addr(0x100000 * (1 + r.IntN(8)))
					ar := hostarch.AddrRange{Start: arStart, End: arStart + hostarch.Addr(npages*hostarch.PageSize)}
					off := pageIn(fsize)
					writable := r.IntN(2) == 0
					err := c.AddMapping(context.Background(), spaces[si], ar, off, writable)
					if err == nil {
						maps = append(maps, chunkcacheMapping{spaces[si], ar, off, writable})
					}
					line = fmt.Sprintf("addmap %d %d %d %d %t => %s", si, arStart, npages, off, writable, chunkcacheErr(err))
				case op < 13:
					if len(maps) == 0 {
						line = "skip"
						break
					}
					i := r.IntN(len(maps))
					m := maps[i]
					maps = append(maps[:i], maps[i+1:]...)
					c.RemoveMapping(context.Background(), m.ms, m.ar, m.off, m.writable)
					line = fmt.Sprintf("rmmap %d", i)
				case op < 15:
					off := int64(r.IntN(int(fsize) + 1))
					n := r.IntN(3 * chunkcache.ChunkSize)
					seed := uint64(r.IntN(1000))
					c.DataMu.Lock()
					c.CopyThroughLocked(off, patternBytes(n, seed))
					c.DataMu.Unlock()
					line = fmt.Sprintf("copythrough %d %d %d", off, n, seed)
				case op < 16:
					start := uint64(r.IntN(int(fsize) + 1))
					end := start + uint64(r.IntN(2*chunkcache.ChunkSize))
					if r.IntN(8) == 0 {
						end = start - min(start, 5)
					}
					c.DataMu.Lock()
					c.ZeroLocked(start, end)
					c.DataMu.Unlock()
					line = fmt.Sprintf("zero %d %d", start, end)
				case op < 17:
					off := uint64(r.IntN(int(fsize) + 1))
					n := uint64(1 + r.IntN(2*chunkcache.ChunkSize))
					c.Punched(off, n)
					line = fmt.Sprintf("punch %d %d", off, n)
				case op < 18:
					ns := uint64(r.IntN(int(fsize) + 1))
					c.DataMu.Lock()
					dropped := c.ShrinkLocked(ns)
					b.data = b.data[:ns]
					c.DataMu.Unlock()
					c.InvalidateShrink(ns, dropped)
					line = fmt.Sprintf("shrink %d => %d", ns, len(dropped))
				case op < 19:
					start := uint64(r.IntN(int(fsize) + 1))
					k := uint64(r.IntN(chunkcache.ChunkSize))
					fail := r.IntN(4) == 0
					ran := false
					err := c.ShiftFrom(start, func() error {
						ran = true
						if fail {
							return linuxerr.EINVAL
						}
						cut := min(k, uint64(len(b.data))-start)
						b.data = append(b.data[:start:start], b.data[start+cut:]...)
						return nil
					})
					line = fmt.Sprintf("shift %d %d %t => %s %t", start, k, fail, chunkcacheErr(err), ran)
				case op < 21:
					line = fmt.Sprintf("sync => %s", chunkcacheErr(c.SyncData()))
				case op < 22:
					start := uint64(r.IntN(int(fsize) + 1))
					end := start + uint64(r.IntN(3*chunkcache.ChunkSize))
					line = fmt.Sprintf("flushrange %d %d => %s", start, end, chunkcacheErr(c.FlushRange(start, end)))
				case op < 23:
					e := errs[1+r.IntN(2)]
					c.NoteWritebackErr(e)
					line = fmt.Sprintf("note %s", chunkcacheErr(e))
				case op < 24:
					line = fmt.Sprintf("take => %s", chunkcacheErr(c.TakeWritebackErr()))
				case op < 25:
					c.MapsMu.Lock()
					c.DataMu.Lock()
					err := c.FlushAndDropLocked()
					c.DataMu.Unlock()
					c.MapsMu.Unlock()
					line = fmt.Sprintf("flushdrop => %s", chunkcacheErr(err))
				case op < 26:
					c.MapsMu.Lock()
					c.DataMu.Lock()
					err := c.RearmMappedLocked(b)
					c.DataMu.Unlock()
					c.MapsMu.Unlock()
					line = fmt.Sprintf("rearm => %s", chunkcacheErr(err))
				case op < 27:
					line = fmt.Sprintf("invunsav => %s", chunkcacheErr(c.InvalidateUnsavable(context.Background())))
				case op < 28:
					c.DataMu.Lock()
					idx := uint64(r.IntN(7))
					ch, err := c.ChunkLocked(idx)
					c.DataMu.Unlock()
					desc := "nil"
					if ch != nil {
						desc = chunkcacheHash(ch.Buf)
					}
					line = fmt.Sprintf("chunk %d => %s %s", idx, chunkcacheErr(err), desc)
				case op < 29:
					c.DataMu.Lock()
					start := uint64(r.IntN(int(fsize) + 1))
					end := start + 1 + uint64(r.IntN(2*chunkcache.ChunkSize))
					c.MarkDirtyLocked(start, end)
					c.DataMu.Unlock()
					line = fmt.Sprintf("markdirty %d %d", start, end)
				default:
					kind := r.IntN(5)
					switch kind {
					case 0:
						b.prepErr = errs[r.IntN(len(errs))]
					case 1:
						b.readErr = r.IntN(8) - 1
					case 2:
						b.flushErr = errs[r.IntN(len(errs))]
					case 3:
						b.writable = !b.writable
					case 4:
						if mem != nil {
							mem.failAlloc = !mem.failAlloc
						}
					}
					line = fmt.Sprintf("set %d => %s %d %s %t", kind, chunkcacheErr(b.prepErr), b.readErr, chunkcacheErr(b.flushErr), b.writable)
					if mem != nil {
						line += fmt.Sprintf(" %t", mem.failAlloc)
					}
				}
				fmt.Fprintln(w, line)
				// State after the operation.
				var idxs []uint64
				for idx := range c.Chunks {
					idxs = append(idxs, idx)
				}
				slices.Sort(idxs)
				var cs []string
				for _, idx := range idxs {
					ch := c.Chunks[idx]
					cs = append(cs, fmt.Sprintf("%d:%t:%d:%s", idx, ch.Dirty, ch.FR.Start, chunkcacheHash(ch.Buf)))
				}
				sort.Strings(invals)
				held, notes := 0, ""
				if mem != nil {
					held = mem.held
					notes = strings.Join(mem.notes, ",")
					mem.notes = nil
				}
				fmt.Fprintf(w, "state %t %t [%s] %d %s %s %d %d [%s] [%s] [%s]\n", c.Active.Load(), c.Chunks == nil, strings.Join(cs, " "), c.WritableMaps,
					chunkcacheErr(c.WBErr), chunkcacheHash(b.data), len(b.data), held, strings.Join(invals, " "), notes, strings.Join(b.log, ","))
				invals = invals[:0]
				b.log = nil
			}
		}
	})
}
