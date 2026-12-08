package main

import (
	"bufio"
	"cmp"
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/usage"
)

func init() { registerGolden("pgalloc", goldenPgalloc) }

// pgString returns f.String() with the subreleased lines, which Go prints
// in map order, sorted by offset.
func pgString(f *pgalloc.MemoryFile) string {
	s := f.String()
	i := strings.Index(s, "subreleased:\n")
	if i < 0 {
		return s
	}
	i += len("subreleased:\n")
	j := strings.Index(s, "memAcct:\n")
	lines := strings.Split(strings.TrimSuffix(s[i:j], "\n"), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return s
	}
	off := func(l string) uint64 {
		v, _ := strconv.ParseUint(strings.TrimPrefix(strings.Split(l, ":")[0], "- 0x"), 16, 64)
		return v
	}
	slices.SortFunc(lines, func(a, b string) int { return cmp.Compare(off(a), off(b)) })
	return s[:i] + strings.Join(lines, "\n") + "\n" + s[j:]
}

func pgAcct(m *usage.MemoryLocked) string {
	var parts []string
	for cg := uint32(0); cg < 3; cg++ {
		s, t := m.CopyPerCg(cg)
		parts = append(parts, fmt.Sprintf("%v %d", s, t))
	}
	return strings.Join(parts, " | ")
}

// goldenPgalloc writes scripts.txt: blocks "new huge" then operations on a
// MemoryFile backed by a memfd, one per line, "<op> <args> => <result> ;
// <accounting> ; <allocation stats>". After every DecRef the script waits
// for the releaser to go idle, so the results do not depend on timing.
// "dump" lines are followed by the String() output and a line "end".
func goldenPgalloc(dir string) error {
	r := rand.New(rand.NewPCG(501, 502))
	pg := uint64(hostarch.PageSize)
	hpg := uint64(hostarch.HugePageSize)
	var outErr error
	err := createText(filepath.Join(dir, "scripts.txt"), func(wr *bufio.Writer) {
		for script := 0; script < 20 && outErr == nil; script++ {
			huge := script%2 == 1
			fd, err := memutil.CreateMemFD("pgalloc-golden", 0)
			if err != nil {
				outErr = err
				return
			}
			acct := usage.NewMemoryLocked()
			f, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "pgalloc-golden"), pgalloc.MemoryFileOpts{
				DelayedEviction:      pgalloc.DelayedEvictionManual,
				DisableIMAWorkAround: true,
				ExpectHugepages:      huge,
				Accounting:           acct,
			})
			if err != nil {
				outErr = err
				return
			}
			var held []memmap.FileRange
			// pick returns a page-aligned subrange of a random held range and its index.
			pick := func() (int, memmap.FileRange) {
				i := r.IntN(len(held))
				h := held[i]
				n := h.Length() / pg
				a := uint64(r.IntN(int(n)))
				b := a + 1 + uint64(r.IntN(int(n-a)))
				if r.IntN(3) == 0 {
					a, b = 0, n
				}
				return i, memmap.FileRange{Start: h.Start + a*pg, End: h.Start + b*pg}
			}
			fmt.Fprintf(wr, "new %t\n", huge)
			for step := 0; step < 60; step++ {
				var line, res string
				dump := false
				switch op := r.IntN(10); {
				case op < 3 || len(held) == 0:
					opts := pgalloc.AllocOpts{
						Kind:    usage.MemoryKind(1 + r.IntN(5)),
						MemCgID: uint32(r.IntN(3)),
						Mode:    []pgalloc.AllocationMode{pgalloc.AllocateUncommitted, pgalloc.AllocateCallerIndirectCommit, pgalloc.AllocateAndCommit, pgalloc.AllocateAndWritePopulate}[r.IntN(4)],
						Huge:    r.IntN(3) == 0,
						Dir:     pgalloc.Direction(r.IntN(2)),
					}
					length := uint64(1+r.IntN(16)) * pg
					if opts.Huge {
						length = uint64(1+r.IntN(2)) * hpg
					}
					line = fmt.Sprintf("alloc %d %d %d %d %t %d", length, opts.Kind, opts.MemCgID, opts.Mode, opts.Huge, opts.Dir)
					fr, err := f.Allocate(length, opts)
					if err != nil {
						res = "err " + err.Error()
					} else {
						held = append(held, fr)
						res = fr.String()
					}
				case op < 4:
					_, fr := pick()
					line = fmt.Sprintf("incref %d %d", fr.Start, fr.End)
					f.IncRef(fr, 0)
					held = append(held, fr)
					res = "ok"
				case op < 6:
					i, fr := pick()
					h := held[i]
					held = slices.Delete(held, i, i+1)
					if h.Start < fr.Start {
						held = append(held, memmap.FileRange{Start: h.Start, End: fr.Start})
					}
					if fr.End < h.End {
						held = append(held, memmap.FileRange{Start: fr.End, End: h.End})
					}
					line = fmt.Sprintf("decref %d %d", fr.Start, fr.End)
					f.DecRef(fr)
					if err := f.WaitReleaserIdle(context.Background()); err != nil {
						outErr = err
						return
					}
					res = "ok"
				case op < 7:
					_, fr := pick()
					line = fmt.Sprintf("decommit %d %d", fr.Start, fr.End)
					f.Decommit(fr)
					res = "ok"
				case op < 8:
					_, fr := pick()
					line = fmt.Sprintf("refs %d %d", fr.Start, fr.End)
					sr, ok := f.FirstSharedRange(fr)
					res = fmt.Sprintf("%t %v %t", f.HasUniqueRef(fr), sr, ok)
				case op < 9:
					line = "scan"
					if err := f.UpdateUsage(map[uint32]struct{}{0: {}, 1: {}, 2: {}}); err != nil {
						res = "err " + err.Error()
						break
					}
					total, _ := f.TotalUsage()
					unacct, _ := f.UnaccountedUsage()
					res = fmt.Sprintf("%d %d", total, unacct)
				default:
					line = "dump"
					res = "ok"
					dump = true
				}
				st := f.AllocationStats()
				fmt.Fprintf(wr, "%s => %s ; %s ; %d %d %d\n", line, res, pgAcct(acct), st.AllocatedBytes, st.PendingReleaseBytes, f.TotalSize())
				if dump {
					fmt.Fprintf(wr, "%send\n", pgString(f))
				}
			}
			f.Destroy()
		}
	})
	if outErr != nil {
		return outErr
	}
	return err
}
