package main

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strconv"

	"z.gfire.dev/gvx/pkg/sentry/hostmm"
	"z.gfire.dev/gvx/pkg/sentry/usage"
)

func init() { registerGolden("usage", goldenUsage) }

// goldenUsage writes:
//
// memory.txt: blocks of "inc|dec|move ..." operations on a fresh
// MemoryLocked; each line ends with Copy and CopyPerCg of cgroups 0 to 2
// and RTMapped. Decrements never exceed what was added.
//
// total.txt: "total min max memSize used => result" for usage.TotalMemory.
//
// thp.txt: "q => option" or "q => err msg" for hostmm.GetTransparentHugepageEnum,
// where q is the strconv.Quote of the input.
func goldenUsage(dir string) error {
	r := rand.New(rand.NewPCG(401, 402))
	if err := createText(filepath.Join(dir, "memory.txt"), func(wr *bufio.Writer) {
		for script := 0; script < 30; script++ {
			m := usage.NewMemoryLocked()
			// held[cg][kind] mirrors the counters so decrements stay valid.
			held := map[uint32]*[6]uint64{0: {}, 1: {}, 2: {}}
			fmt.Fprintln(wr, "new")
			for step := 0; step < 80; step++ {
				cg := uint32(r.IntN(3))
				kind := usage.MemoryKind(r.IntN(6))
				h := held[cg]
				var line string
				switch op := r.IntN(3); {
				case op == 0 || h[kind] == 0:
					v := uint64(1+r.IntN(64)) << 12
					m.Inc(v, kind, cg)
					h[kind] += v
					line = fmt.Sprintf("inc %d %d %d", v, kind, cg)
				case op == 1:
					v := uint64(1+r.IntN(int(h[kind]>>12))) << 12
					m.Dec(v, kind, cg)
					h[kind] -= v
					line = fmt.Sprintf("dec %d %d %d", v, kind, cg)
				default:
					to := usage.MemoryKind(r.IntN(6))
					v := uint64(1+r.IntN(int(h[kind]>>12))) << 12
					m.Move(v, to, kind, cg)
					h[kind] -= v
					h[to] += v
					line = fmt.Sprintf("move %d %d %d %d", v, to, kind, cg)
				}
				s, t := m.Copy()
				fmt.Fprintf(wr, "%s => %v %d", line, s, t)
				for c := uint32(0); c < 3; c++ {
					s, t := m.CopyPerCg(c)
					fmt.Fprintf(wr, " | %v %d %d", s, t, m.TotalPerCg(c))
				}
				fmt.Fprintf(wr, " | %d\n", m.RTMapped.Load())
			}
		}
	}); err != nil {
		return err
	}
	if err := createText(filepath.Join(dir, "total.txt"), func(wr *bufio.Writer) {
		vals := []uint64{0, 1, 4096, 1 << 30, 2 << 30, 3 << 30, 5<<30 + 7, 1 << 40, 1<<63 + 5, ^uint64(0)}
		for i := 0; i < 500; i++ {
			min, max := vals[r.IntN(len(vals))], vals[r.IntN(len(vals))]
			if r.IntN(3) == 0 {
				max = 0
			}
			memSize, used := vals[r.IntN(len(vals))], vals[r.IntN(len(vals))]
			if r.IntN(2) == 0 {
				used = r.Uint64() >> r.IntN(64)
			}
			usage.MinimumTotalMemoryBytes, usage.MaximumTotalMemoryBytes = min, max
			fmt.Fprintf(wr, "total %d %d %d %d => %d\n", min, max, memSize, used, usage.TotalMemory(memSize, used))
		}
		usage.MinimumTotalMemoryBytes, usage.MaximumTotalMemoryBytes = 2<<30, 0
	}); err != nil {
		return err
	}
	return createText(filepath.Join(dir, "thp.txt"), func(wr *bufio.Writer) {
		for _, in := range []string{
			"always [madvise] never\n", "[always] madvise never\n", "always madvise [never]\n",
			"always defer defer+madvise [madvise] never\n", "no selection\n", "", "[]", "[a]b]", "a[b\n]c] [d]",
			"[x\ny]", "\t[\"q\"]\x01", "x[",
		} {
			res, err := hostmm.GetTransparentHugepageEnum(in)
			if err != nil {
				fmt.Fprintf(wr, "%s => err %s\n", strconv.Quote(in), err)
			} else {
				fmt.Fprintf(wr, "%s => %s\n", strconv.Quote(in), strconv.Quote(res))
			}
		}
	})
}
