package main

import (
	"bufio"
	"errors"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"slices"
	"strings"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

func init() { registerGolden("memmap", goldenMemmap) }

// mmSpace is a MappingSpace that logs invalidations.
type mmSpace struct {
	id  int
	log *[]string
}

func (s *mmSpace) Invalidate(ar hostarch.AddrRange, opts memmap.InvalidateOpts) {
	*s.log = append(*s.log, fmt.Sprintf("%d%v%t", s.id, ar, opts.InvalidatePrivate))
}

// mmFile is a File that prints as its name, so Translation errors are
// deterministic.
type mmFile struct{ name string }

func (f *mmFile) String() string                             { return f.name }
func (*mmFile) IncRef(memmap.FileRange, uint32)              {}
func (*mmFile) DecRef(memmap.FileRange)                      {}
func (*mmFile) MemoryType() hostarch.MemoryType              { return hostarch.MemoryTypeWriteBack }
func (*mmFile) BufferReadAt(uint64, []byte) (uint64, error)  { return 0, nil }
func (*mmFile) BufferWriteAt(uint64, []byte) (uint64, error) { return 0, nil }
func (*mmFile) DataFD(memmap.FileRange) (int, error)         { return -1, nil }
func (*mmFile) FD() int                                      { return -1 }
func (*mmFile) MapInternal(memmap.FileRange, hostarch.AccessType) (safemem.BlockSeq, error) {
	return safemem.BlockSeq{}, nil
}

// mmMapping is one live AddMapping call, possibly shrunk by removals.
type mmMapping struct {
	ms       *mmSpace
	ar       hostarch.AddrRange
	off      uint64
	writable bool
}

func mmRanges(rs []memmap.MappableRange) string {
	if len(rs) == 0 {
		return "-"
	}
	var parts []string
	for _, r := range rs {
		parts = append(parts, r.String())
	}
	return strings.Join(parts, " ")
}

// mmDump prints every segment with its mappings sorted.
func mmDump(s *memmap.MappingSet) string {
	var segs []string
	for seg := s.FirstSegment(); seg.Ok(); seg = seg.NextSegment() {
		var ms []string
		for m := range seg.Value() {
			w := "r"
			if m.Writable {
				w = "w"
			}
			ms = append(ms, fmt.Sprintf("%d@%v%s", m.MappingSpace.(*mmSpace).id, m.AddrRange, w))
		}
		slices.Sort(ms)
		segs = append(segs, fmt.Sprintf("%v{%s}", seg.Range(), strings.Join(ms, " ")))
	}
	if segs == nil {
		return "empty"
	}
	return strings.Join(segs, " ")
}

// mmCheck runs CheckTranslateResult and converts panics to text.
func mmCheck(required, optional memmap.MappableRange, at hostarch.AccessType, ts []memmap.Translation, terr error) (res string) {
	defer func() {
		if r := recover(); r != nil {
			res = fmt.Sprintf("panic %v", r)
		}
	}()
	if err := memmap.CheckTranslateResult(required, optional, at, ts, terr); err != nil {
		return "err " + err.Error()
	}
	return "ok"
}

// goldenMemmap writes:
//
// mappings.txt: MappingSet scripts. Each starts with "new". Lines are
// "add ms start end off w => mapped", "remove ms start end off w => unmapped",
// "inv start end private => sorted invalidations", "invall private => ...",
// and "dump => segments", where ms is a space index and w is true or false.
//
// translate.txt: "check req optional at terr ts => result", where ts is a
// list of "start:end:file:off:perms" (file - for nil) or "-".
func goldenMemmap(dir string) error {
	r := rand.New(rand.NewPCG(201, 202))
	const pg = hostarch.PageSize
	if err := createText(filepath.Join(dir, "mappings.txt"), func(wr *bufio.Writer) {
		for script := 0; script < 40; script++ {
			var log []string
			var spaces []*mmSpace
			var live []mmMapping
			var s memmap.MappingSet
			fmt.Fprintln(wr, "new")
			flush := func() string {
				slices.Sort(log)
				out := strings.Join(log, " ")
				log = log[:0]
				if out == "" {
					return "-"
				}
				return out
			}
			for step := 0; step < 150; step++ {
				switch op := r.IntN(10); {
				case op < 4 || len(live) == 0:
					var m mmMapping
					extended := false
					if len(live) > 0 && r.IntN(3) == 0 {
						// Extend a live mapping, so the new key merges with it.
						old := live[r.IntN(len(live))]
						m = mmMapping{ms: old.ms, writable: old.writable}
						m.ar.Start = old.ar.End
						m.ar.End = m.ar.Start + hostarch.Addr(uint64(1+r.IntN(4))*pg)
						m.off = old.off + uint64(old.ar.Length())
						extended = true
						for _, l := range live {
							if l.ms == m.ms && l.ar.Overlaps(m.ar) {
								extended = false
							}
						}
					}
					if !extended {
						sp := &mmSpace{id: len(spaces), log: &log}
						spaces = append(spaces, sp)
						start := hostarch.Addr(uint64(r.IntN(64)) * pg)
						m = mmMapping{
							ms:       sp,
							ar:       hostarch.AddrRange{Start: start, End: start + hostarch.Addr(uint64(1+r.IntN(8))*pg)},
							off:      uint64(r.IntN(32)) * pg,
							writable: r.IntN(2) == 0,
						}
					}
					live = append(live, m)
					mapped := s.AddMapping(m.ms, m.ar, m.off, m.writable)
					fmt.Fprintf(wr, "add %d %d %d %d %t => %s\n", m.ms.id, m.ar.Start, m.ar.End, m.off, m.writable, mmRanges(mapped))
				case op < 7:
					// Remove a page range of a live mapping.
					i := r.IntN(len(live))
					m := live[i]
					n := int(m.ar.Length() / pg)
					a := r.IntN(n)
					b := a + 1 + r.IntN(n-a)
					sub := mmMapping{ms: m.ms, writable: m.writable,
						ar:  hostarch.AddrRange{Start: m.ar.Start + hostarch.Addr(uint64(a)*pg), End: m.ar.Start + hostarch.Addr(uint64(b)*pg)},
						off: m.off + uint64(a)*pg}
					live = slices.Delete(live, i, i+1)
					if a > 0 {
						live = append(live, mmMapping{ms: m.ms, writable: m.writable, ar: hostarch.AddrRange{Start: m.ar.Start, End: sub.ar.Start}, off: m.off})
					}
					if sub.ar.End < m.ar.End {
						live = append(live, mmMapping{ms: m.ms, writable: m.writable, ar: hostarch.AddrRange{Start: sub.ar.End, End: m.ar.End}, off: sub.off + uint64(sub.ar.Length())})
					}
					unmapped := s.RemoveMapping(sub.ms, sub.ar, sub.off, sub.writable)
					fmt.Fprintf(wr, "remove %d %d %d %d %t => %s\n", sub.ms.id, sub.ar.Start, sub.ar.End, sub.off, sub.writable, mmRanges(unmapped))
				case op < 9:
					start := uint64(r.IntN(48)) * pg / uint64(1+r.IntN(2))
					end := start + uint64(r.IntN(10))*pg
					if r.IntN(8) == 0 {
						start, end = end, start
					}
					priv := r.IntN(2) == 0
					s.Invalidate(memmap.MappableRange{Start: start, End: end}, memmap.InvalidateOpts{InvalidatePrivate: priv})
					fmt.Fprintf(wr, "inv %d %d %t => %s\n", start, end, priv, flush())
				default:
					if r.IntN(4) == 0 {
						priv := r.IntN(2) == 0
						s.InvalidateAll(memmap.InvalidateOpts{InvalidatePrivate: priv})
						fmt.Fprintf(wr, "invall %t => %s\n", priv, flush())
					} else {
						fmt.Fprintf(wr, "dump => %s\n", mmDump(&s))
					}
				}
			}
			fmt.Fprintf(wr, "dump => %s\n", mmDump(&s))
		}
	}); err != nil {
		return err
	}
	return createText(filepath.Join(dir, "translate.txt"), func(wr *bufio.Writer) {
		files := []*mmFile{{"f0"}, {"f1"}}
		ats := []hostarch.AccessType{hostarch.NoAccess, hostarch.Read, hostarch.Write, hostarch.ReadWrite, hostarch.AnyAccess}
		pgv := func() uint64 {
			v := uint64(r.IntN(16)) * pg
			if r.IntN(12) == 0 {
				v += uint64(1 + r.IntN(int(pg-1)))
			}
			return v
		}
		for i := 0; i < 3000; i++ {
			req := memmap.MappableRange{Start: pgv(), End: pgv()}
			if r.IntN(4) != 0 && req.End <= req.Start {
				req.Start, req.End = req.End, req.Start+pg*uint64(1+r.IntN(3))
			}
			opt := req
			if r.IntN(6) != 0 {
				opt.Start -= min(opt.Start, uint64(r.IntN(3))*pg)
				opt.End += uint64(r.IntN(3)) * pg
			} else {
				opt = memmap.MappableRange{Start: pgv(), End: pgv()}
			}
			at := ats[r.IntN(len(ats))]
			var ts []memmap.Translation
			var tparts []string
			pos := req.Start
			if r.IntN(5) == 0 {
				pos = opt.Start
			}
			for k := r.IntN(4); k > 0; k-- {
				t := memmap.Translation{Source: memmap.MappableRange{Start: pos, End: pos + uint64(1+r.IntN(3))*pg}, Offset: uint64(r.IntN(8)) * pg, Perms: ats[1+r.IntN(len(ats)-1)]}
				switch r.IntN(12) {
				case 0:
					t.Source.End = t.Source.Start
				case 1:
					t.Source.Start += 8
				case 2:
					t.Offset += 1
				case 3:
					t.Source.Start, t.Source.End = t.Source.End, t.Source.Start
				case 4:
					t.Source = memmap.MappableRange{Start: pgv(), End: pgv() + pg}
				}
				fname := "-"
				if r.IntN(15) != 0 {
					f := files[r.IntN(2)]
					t.File = f
					fname = f.name
				}
				ts = append(ts, t)
				tparts = append(tparts, fmt.Sprintf("%d:%d:%s:%d:%v", t.Source.Start, t.Source.End, fname, t.Offset, t.Perms))
				pos = t.Source.End
			}
			var terr error
			if r.IntN(4) == 0 {
				terr = errors.New("x")
			}
			tsText := strings.Join(tparts, ",")
			if tsText == "" {
				tsText = "-"
			}
			fmt.Fprintf(wr, "check %d %d %d %d %v %t %s => %s\n", req.Start, req.End, opt.Start, opt.End, at, terr != nil, tsText,
				mmCheck(req, opt, at, ts, terr))
		}
	})
}
