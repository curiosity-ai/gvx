package main

import (
	"bufio"
	"fmt"
	"math"
	"math/rand/v2"
	"path/filepath"
	"strings"
)

func init() { registerGolden("segment", goldenSegment) }

// segGapFunctions and segNoFunctions parameterize the instantiations in
// segset_gen.go. Both use the idMap semantics: a value is the mapped start
// of its range, so adjacent ranges merge when their mappings are contiguous.
type segGapFunctions struct{}

func (segGapFunctions) MinKey() uint64       { return 0 }
func (segGapFunctions) MaxKey() uint64       { return math.MaxUint64 }
func (segGapFunctions) ClearValue(v *uint64) { *v = 0 }
func (segGapFunctions) Merge(r1 segGapRange, v1 uint64, _ segGapRange, v2 uint64) (uint64, bool) {
	if v1+r1.Length() != v2 {
		return 0, false
	}
	return v1, true
}
func (segGapFunctions) Split(r segGapRange, v uint64, split uint64) (uint64, uint64) {
	return v, v + (split - r.Start)
}

type segNoFunctions struct{}

func (segNoFunctions) MinKey() uint32     { return 0 }
func (segNoFunctions) MaxKey() uint32     { return math.MaxUint32 }
func (segNoFunctions) ClearValue(*uint32) {}
func (segNoFunctions) Merge(r1 segNoRange, v1 uint32, _ segNoRange, v2 uint32) (uint32, bool) {
	if v1+r1.Length() != v2 {
		return 0, false
	}
	return v1, true
}
func (segNoFunctions) Split(r segNoRange, v uint32, split uint32) (uint32, uint32) {
	return v, v + (split - r.Start)
}

// segPanic runs fn and returns its result, or "panic <message>".
func segPanic(fn func() string) (s string) {
	defer func() {
		if p := recover(); p != nil {
			s = fmt.Sprintf("panic %v", p)
		}
	}()
	return fn()
}

// segDriver applies one scripted operation to a set; keys and values are
// uint64 in the script and converted for the uint32 set.
type segDriver interface {
	apply(op string, a []uint64) string
	dump() string
}

type segGapDriver struct{ s *segGapSet }

func (d segGapDriver) dump() string { return d.s.String() }

func (d segGapDriver) apply(op string, a []uint64) string {
	s := d.s
	rg := func(i int) segGapRange { return segGapRange{a[i], a[i+1]} }
	segText := func(seg segGapIterator) string {
		if !seg.Ok() {
			return "none"
		}
		return fmt.Sprintf("%v=%d", seg.Range(), seg.Value())
	}
	gText := func(gap segGapGapIterator) string {
		if !gap.Ok() {
			return "none"
		}
		return fmt.Sprintf("%v", gap.Range())
	}
	switch op {
	case "ins":
		return segText(s.InsertRange(rg(0), a[2]))
	case "insnm":
		return segText(s.InsertWithoutMergingRange(rg(0), a[2]))
	case "tryins":
		return segText(s.TryInsertRange(rg(0), a[2]))
	case "trynm":
		return segText(s.TryInsertWithoutMergingRange(rg(0), a[2]))
	case "insgap":
		gap := s.FindGap(a[0])
		if !gap.Ok() {
			return "nogap"
		}
		return segText(s.Insert(gap, rg(1), a[3]))
	case "rm":
		return gText(s.RemoveRange(rg(0)))
	case "rmfull":
		return gText(s.RemoveFullRange(rg(0)))
	case "rmseg":
		seg := s.FindSegment(a[0])
		if !seg.Ok() {
			return "noseg"
		}
		return gText(s.Remove(seg))
	case "iso":
		seg := s.FindSegment(a[0])
		if !seg.Ok() {
			return "noseg"
		}
		return segText(s.Isolate(seg, rg(1)))
	case "split":
		seg := s.FindSegment(a[0])
		if !seg.Ok() {
			return "noseg"
		}
		l, r := s.Split(seg, a[1])
		return segText(l) + " " + segText(r)
	case "mergeall":
		s.MergeAll()
		return "ok"
	case "mergein":
		s.MergeInsideRange(rg(0))
		return "ok"
	case "mergeout":
		s.MergeOutsideRange(rg(0))
		return "ok"
	case "merge2":
		seg := s.FindSegment(a[0])
		if !seg.Ok() || !seg.NextSegment().Ok() {
			return "noseg"
		}
		return segText(s.Merge(seg, seg.NextSegment()))
	case "mutate":
		var seen []string
		s.MutateRange(rg(0), func(seg segGapIterator) bool {
			seen = append(seen, fmt.Sprintf("%v", seg.Range()))
			*seg.ValuePtr() += a[2]
			return seg.Value()%7 != 0
		})
		return strings.Join(seen, ";")
	case "visit":
		var seen []string
		s.VisitRange(rg(0), func(seg segGapIterator) bool {
			seen = append(seen, segText(seg))
			return len(seen) < 5
		})
		return strings.Join(seen, ";")
	case "find":
		seg, gap := s.Find(a[0])
		return segText(seg) + " " + gText(gap)
	case "bounds":
		return segText(s.LowerBoundSegment(a[0])) + " " + segText(s.UpperBoundSegment(a[0])) + " " +
			gText(s.LowerBoundGap(a[0])) + " " + gText(s.UpperBoundGap(a[0]))
	case "nonempty":
		seg := s.FindSegment(a[0])
		if !seg.Ok() {
			return "noseg"
		}
		ps, pg := seg.PrevNonEmpty()
		ns, ng := seg.NextNonEmpty()
		return segText(ps) + " " + gText(pg) + " " + segText(ns) + " " + gText(ng)
	case "span":
		return fmt.Sprintf("%d %d %t", s.Span(), s.SpanRange(rg(0)), s.IsEmptyRange(rg(0)))
	case "setstart":
		seg := s.FindSegment(a[0])
		if !seg.Ok() {
			return "noseg"
		}
		seg.SetStart(a[1])
		return segText(seg)
	case "setend":
		seg := s.FindSegment(a[0])
		if !seg.Ok() {
			return "noseg"
		}
		seg.SetEnd(a[1])
		return segText(seg)
	case "large":
		var parts []string
		parts = append(parts, gText(s.FirstLargeEnoughGap(a[1])), gText(s.LastLargeEnoughGap(a[1])),
			gText(s.LowerBoundLargeEnoughGap(a[0], a[1])), gText(s.UpperBoundLargeEnoughGap(a[0], a[1])))
		var chain []string
		for gap := s.FirstLargeEnoughGap(a[1]); gap.Ok() && len(chain) < 6; gap = gap.NextLargeEnoughGap(a[1]) {
			chain = append(chain, gText(gap))
		}
		for gap := s.LastLargeEnoughGap(a[1]); gap.Ok() && len(chain) < 12; gap = gap.PrevLargeEnoughGap(a[1]) {
			chain = append(chain, gText(gap))
		}
		return strings.Join(parts, " ") + " | " + strings.Join(chain, ";")
	case "move":
		var s2 segGapSet
		s2.MoveFrom(s)
		empty := s.IsEmpty()
		s.MoveFrom(&s2)
		return fmt.Sprintf("%t %t", empty, s2.IsEmpty())
	case "export":
		var parts []string
		for _, f := range s.ExportSlice() {
			parts = append(parts, fmt.Sprintf("%d-%d=%d", f.Start, f.End, f.Value))
		}
		var s2 segGapSet
		if err := s2.ImportSlice(s.ExportSlice()); err != nil {
			return "import " + err.Error()
		}
		return fmt.Sprintf("%d %s", s.countSegments(), strings.Join(parts, ","))
	case "clear":
		s.RemoveAll()
		return "ok"
	}
	panic("unknown op " + op)
}

type segNoDriver struct{ s *segNoSet }

func (d segNoDriver) dump() string { return d.s.String() }

func (d segNoDriver) apply(op string, a64 []uint64) string {
	s := d.s
	a := make([]uint32, len(a64))
	for i, v := range a64 {
		a[i] = uint32(v)
	}
	rg := func(i int) segNoRange { return segNoRange{a[i], a[i+1]} }
	segText := func(seg segNoIterator) string {
		if !seg.Ok() {
			return "none"
		}
		return fmt.Sprintf("%v=%d", seg.Range(), seg.Value())
	}
	gText := func(gap segNoGapIterator) string {
		if !gap.Ok() {
			return "none"
		}
		return fmt.Sprintf("%v", gap.Range())
	}
	switch op {
	case "ins":
		return segText(s.InsertRange(rg(0), a[2]))
	case "insnm":
		return segText(s.InsertWithoutMergingRange(rg(0), a[2]))
	case "tryins":
		return segText(s.TryInsertRange(rg(0), a[2]))
	case "trynm":
		return segText(s.TryInsertWithoutMergingRange(rg(0), a[2]))
	case "insgap":
		gap := s.FindGap(a[0])
		if !gap.Ok() {
			return "nogap"
		}
		return segText(s.Insert(gap, rg(1), a[3]))
	case "rm":
		return gText(s.RemoveRange(rg(0)))
	case "rmfull":
		return gText(s.RemoveFullRange(rg(0)))
	case "rmseg":
		seg := s.FindSegment(a[0])
		if !seg.Ok() {
			return "noseg"
		}
		return gText(s.Remove(seg))
	case "iso":
		seg := s.FindSegment(a[0])
		if !seg.Ok() {
			return "noseg"
		}
		return segText(s.Isolate(seg, rg(1)))
	case "split":
		seg := s.FindSegment(a[0])
		if !seg.Ok() {
			return "noseg"
		}
		l, r := s.Split(seg, a[1])
		return segText(l) + " " + segText(r)
	case "mergeall":
		s.MergeAll()
		return "ok"
	case "mergein":
		s.MergeInsideRange(rg(0))
		return "ok"
	case "mergeout":
		s.MergeOutsideRange(rg(0))
		return "ok"
	case "merge2":
		seg := s.FindSegment(a[0])
		if !seg.Ok() || !seg.NextSegment().Ok() {
			return "noseg"
		}
		return segText(s.Merge(seg, seg.NextSegment()))
	case "mutate":
		var seen []string
		s.MutateRange(rg(0), func(seg segNoIterator) bool {
			seen = append(seen, fmt.Sprintf("%v", seg.Range()))
			*seg.ValuePtr() += a[2]
			return seg.Value()%7 != 0
		})
		return strings.Join(seen, ";")
	case "visit":
		var seen []string
		s.VisitRange(rg(0), func(seg segNoIterator) bool {
			seen = append(seen, segText(seg))
			return len(seen) < 5
		})
		return strings.Join(seen, ";")
	case "find":
		seg, gap := s.Find(a[0])
		return segText(seg) + " " + gText(gap)
	case "bounds":
		return segText(s.LowerBoundSegment(a[0])) + " " + segText(s.UpperBoundSegment(a[0])) + " " +
			gText(s.LowerBoundGap(a[0])) + " " + gText(s.UpperBoundGap(a[0]))
	case "nonempty":
		seg := s.FindSegment(a[0])
		if !seg.Ok() {
			return "noseg"
		}
		ps, pg := seg.PrevNonEmpty()
		ns, ng := seg.NextNonEmpty()
		return segText(ps) + " " + gText(pg) + " " + segText(ns) + " " + gText(ng)
	case "span":
		return fmt.Sprintf("%d %d %t", s.Span(), s.SpanRange(rg(0)), s.IsEmptyRange(rg(0)))
	case "setstart":
		seg := s.FindSegment(a[0])
		if !seg.Ok() {
			return "noseg"
		}
		seg.SetStart(a[1])
		return segText(seg)
	case "setend":
		seg := s.FindSegment(a[0])
		if !seg.Ok() {
			return "noseg"
		}
		seg.SetEnd(a[1])
		return segText(seg)
	case "large":
		return segPanic(func() string { s.FirstLargeEnoughGap(a[1]); return "ok" })
	case "move":
		var s2 segNoSet
		s2.MoveFrom(s)
		empty := s.IsEmpty()
		s.MoveFrom(&s2)
		return fmt.Sprintf("%t %t", empty, s2.IsEmpty())
	case "export":
		var parts []string
		for _, f := range s.ExportSlice() {
			parts = append(parts, fmt.Sprintf("%d-%d=%d", f.Start, f.End, f.Value))
		}
		var s2 segNoSet
		if err := s2.ImportSlice(s.ExportSlice()); err != nil {
			return "import " + err.Error()
		}
		return fmt.Sprintf("%d %s", s.countSegments(), strings.Join(parts, ","))
	case "clear":
		s.RemoveAll()
		return "ok"
	}
	panic("unknown op " + op)
}

// segOpArgs is the number of arguments of each scripted operation.
var segOpArgs = map[string]int{
	"ins": 3, "insnm": 3, "tryins": 3, "trynm": 3, "insgap": 4, "rm": 2, "rmfull": 2, "rmseg": 1,
	"iso": 3, "split": 2, "mergeall": 0, "mergein": 2, "mergeout": 2, "merge2": 1, "mutate": 3,
	"visit": 2, "find": 1, "bounds": 1, "nonempty": 1, "span": 2, "setstart": 2, "setend": 2,
	"large": 2, "move": 0, "export": 0, "clear": 0,
}

var segOps = []string{
	"ins", "ins", "ins", "ins", "ins", "insnm", "insnm", "tryins", "trynm", "insgap", "insgap", "rm", "rmfull", "rmseg",
	"iso", "split", "mergeall", "mergein", "mergeout", "merge2", "mutate", "visit", "find", "find", "bounds",
	"nonempty", "span", "setstart", "setend", "large", "move", "export", "clear",
}

// goldenSegment writes gap.txt (segGap) and nogap.txt (segNo): scripted
// operations, one per line as "<op> <args...> => <result>", with "| "
// lines holding the tree dump after every eighth operation.
func goldenSegment(dir string) error {
	for _, c := range []struct {
		file string
		max  uint64
		seed uint64
		mk   func() segDriver
	}{
		{"gap.txt", math.MaxUint64, 91, func() segDriver { return segGapDriver{&segGapSet{}} }},
		{"nogap.txt", math.MaxUint32, 92, func() segDriver { return segNoDriver{&segNoSet{}} }},
	} {
		r := rand.New(rand.NewPCG(c.seed, c.seed+1))
		key := func() uint64 {
			switch r.IntN(20) {
			case 0:
				return c.max - uint64(r.IntN(8))
			case 1:
				return uint64(r.IntN(4))
			}
			return uint64(r.IntN(400))
		}
		err := createText(filepath.Join(dir, c.file), func(w *bufio.Writer) {
			for script := 0; script < 6; script++ {
				d := c.mk()
				fmt.Fprintln(w, "new")
				for i := 0; i < 700; i++ {
					op := segOps[r.IntN(len(segOps))]
					if op == "clear" && r.IntN(5) != 0 {
						op = "find"
					}
					args := make([]uint64, segOpArgs[op])
					for k := range args {
						args[k] = key()
					}
					// Ranges are mostly well formed and short.
					switch op {
					case "ins", "insnm", "tryins", "trynm", "rm", "rmfull", "mergein", "mergeout", "mutate", "visit", "span":
						if r.IntN(10) != 0 {
							args[1] = args[0] + uint64(1+r.IntN(12))
						}
					case "insgap", "iso":
						if r.IntN(10) != 0 {
							args[2] = args[1] + uint64(1+r.IntN(12))
						}
					case "large":
						args[1] = uint64(r.IntN(30))
					}
					if op == "ins" || op == "insnm" || op == "tryins" || op == "trynm" {
						if r.IntN(2) == 0 {
							args[2] = args[0] + 1000 // contiguous mappings merge
						}
					}
					var sargs []string
					for _, a := range args {
						sargs = append(sargs, fmt.Sprint(a))
					}
					res := segPanic(func() string { return d.apply(op, args) })
					fmt.Fprintf(w, "%s %s => %s\n", op, strings.Join(sargs, " "), res)
					if i%8 == 7 {
						for _, l := range strings.Split(strings.TrimSuffix(d.dump(), "\n"), "\n") {
							fmt.Fprintf(w, "| %s\n", l)
						}
					}
				}
			}
		})
		if err != nil {
			return err
		}
	}
	return nil
}
