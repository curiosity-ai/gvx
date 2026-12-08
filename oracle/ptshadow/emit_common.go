//go:build ignore

// The emit_*.go files are not part of the oracle build. oracle/golden_pagetables.go
// copies them next to the sources of .references/pkg/ring0/pagetables into a
// temporary main package, once per architecture, so they reach the
// unexported PTE helpers and can pick the arm64 translation granule.

package main

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"os"
	"strings"

	"z.gfire.dev/gvx/pkg/hostarch"
)

// Synthetic "physical" addresses of page table pages, as the C# port's
// PteAddressSpace assigns them: ptBase + n*ptStride for the nth new page.
const (
	ptBase   = 0x10000000
	ptStride = 0x10000
)

// ptSpace maps synthetic physical addresses to page table pages.
type ptSpace struct {
	list []*PTEs
	phys map[*PTEs]uintptr
}

// ptAllocator is RuntimeAllocator over a ptSpace.
type ptAllocator struct {
	space *ptSpace
	pool  []*PTEs
	freed []*PTEs
}

func newPtAllocator() *ptAllocator {
	return &ptAllocator{space: &ptSpace{phys: map[*PTEs]uintptr{}}}
}

func (a *ptAllocator) NewPTEs() *PTEs {
	if len(a.pool) > 0 {
		p := a.pool[len(a.pool)-1]
		a.pool = a.pool[:len(a.pool)-1]
		return p
	}
	p := newPTEs()
	a.space.phys[p] = ptBase + uintptr(len(a.space.list))*ptStride
	a.space.list = append(a.space.list, p)
	return p
}

func (a *ptAllocator) PhysicalFor(p *PTEs) uintptr { return a.space.phys[p] }

func (a *ptAllocator) LookupPTEs(phys uintptr) *PTEs {
	return a.space.list[(phys-ptBase)/ptStride]
}

func (a *ptAllocator) FreePTEs(p *PTEs) { a.freed = append(a.freed, p) }

func (a *ptAllocator) Recycle() {
	a.pool = append(a.pool, a.freed...)
	a.freed = a.freed[:0]
}

// ptOpts encodes MapOpts: bit 0 read, 1 write, 2 execute, 3 global, 4 user,
// 5 and up the memory type.
func ptOpts(o MapOpts) int {
	v := 0
	if o.AccessType.Read {
		v |= 1
	}
	if o.AccessType.Write {
		v |= 2
	}
	if o.AccessType.Execute {
		v |= 4
	}
	if o.Global {
		v |= 8
	}
	if o.User {
		v |= 16
	}
	return v | int(o.MemoryType)<<5
}

func ptOptsFrom(v int) MapOpts {
	return MapOpts{
		AccessType: hostarch.AccessType{Read: v&1 != 0, Write: v&2 != 0, Execute: v&4 != 0},
		Global:     v&8 != 0,
		User:       v&16 != 0,
		MemoryType: hostarch.MemoryType(v >> 5),
	}
}

func ptCatch(f func() string) (ret string) {
	defer func() {
		if r := recover(); r != nil {
			ret = "panic " + fmt.Sprint(r)
		}
	}()
	return f()
}

func ptBool(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ptRegion is an address range that random operations target.
type ptRegion struct{ base, size uintptr }

// ptRun drives one configuration: random operations on a few PageTables
// sharing one allocator. arch hooks: regions, dump, regs.
func ptRun(w *bufio.Writer, r *rand.Rand, seqs, ops int, regions []ptRegion, huge []uintptr, upperStart uintptr) {
	page := PageSize()
	for seq := 0; seq < seqs; seq++ {
		a := newPtAllocator()
		fmt.Fprintln(w, "reset")
		var tables []*PageTables
		newTable := func() {
			var pt *PageTables
			// Some tables share a read-only upper half with table 0.
			if len(tables) > 0 && tables[0].readOnlyShared && upperStart != 0 && r.IntN(2) == 0 {
				pt = NewWithUpper(a, tables[0], upperStart)
				fmt.Fprintf(w, "new %d upper 0 %#x = %#x\n", len(tables), upperStart, pt.rootPhysical)
			} else {
				pt = New(a)
				fmt.Fprintf(w, "new %d = %#x\n", len(tables), pt.rootPhysical)
			}
			tables = append(tables, pt)
		}
		newTable()
		addr := func() uintptr {
			rg := regions[r.IntN(len(regions))]
			off := uintptr(r.Uint64N(uint64(rg.size/page))) * page
			if r.IntN(3) == 0 {
				h := huge[r.IntN(len(huge))]
				off &^= h - 1
			}
			return rg.base + off
		}
		length := func() uintptr {
			switch r.IntN(6) {
			case 0:
				h := huge[r.IntN(len(huge))]
				return h * uintptr(1+r.IntN(2))
			case 1:
				h := huge[r.IntN(len(huge))]
				return h + page*uintptr(r.IntN(4))
			default:
				return page * uintptr(1+r.IntN(40))
			}
		}
		for op := 0; op < ops; op++ {
			t := r.IntN(len(tables))
			if tables[0].readOnlyShared && len(tables) > 1 && r.IntN(8) != 0 {
				t = 1 + r.IntN(len(tables)-1)
			}
			pt := tables[t]
			switch k := r.IntN(40); {
			case k < 14:
				va, n := addr(), length()
				opts := r.IntN(1 << 7)
				if r.IntN(8) == 0 {
					opts &^= 7 // No access: Set clears.
				}
				phys := uintptr(r.Uint64N(1<<20)) * page
				if r.IntN(3) == 0 {
					h := huge[r.IntN(len(huge))]
					phys = uintptr(r.Uint64N(64)) * h
				}
				if r.IntN(40) == 0 {
					va |= page / 2 // Unaligned.
				}
				res := ptCatch(func() string { return fmt.Sprint(ptBool(pt.Map(hostarch.Addr(va), n, ptOptsFrom(opts), phys))) })
				fmt.Fprintf(w, "map %d %#x %#x %d %#x = %s\n", t, va, n, opts, phys, res)
			case k < 22:
				va, n := addr(), length()
				if r.IntN(30) == 0 {
					n = ^uintptr(0) - va + 1 + page // Overflows.
				}
				res := ptCatch(func() string { return fmt.Sprint(ptBool(pt.Unmap(hostarch.Addr(va), n))) })
				fmt.Fprintf(w, "unmap %d %#x %#x = %s\n", t, va, n, res)
			case k < 28:
				va := addr() + uintptr(r.IntN(int(page)))
				first := r.IntN(2) == 0
				res := ptCatch(func() string {
					v, p, s, o := pt.Lookup(hostarch.Addr(va), first)
					return fmt.Sprintf("%#x %#x %#x %d", uintptr(v), p, s, ptOpts(o))
				})
				fmt.Fprintf(w, "lookup %d %#x %d = %s\n", t, va, ptBool(first), res)
			case k < 31:
				va, n := addr(), length()
				res := ptCatch(func() string { return fmt.Sprint(ptBool(pt.IsEmpty(hostarch.Addr(va), n))) })
				fmt.Fprintf(w, "empty %d %#x %#x = %s\n", t, va, n, res)
			case k < 32:
				a.Recycle()
				fmt.Fprintln(w, "recycle")
			case k < 33:
				fmt.Fprintf(w, "alloc = %d %d %d\n", len(a.space.list), len(a.pool), len(a.freed))
			case k < 34:
				if len(tables) < 4 {
					newTable()
				} else {
					fmt.Fprintf(w, "alloc = %d %d %d\n", len(a.space.list), len(a.pool), len(a.freed))
				}
			case k < 35:
				if t == 0 && !pt.readOnlyShared && len(tables) == 1 && op > ops/3 {
					pt.MarkReadOnlyShared()
					fmt.Fprintf(w, "ro %d\n", t)
				} else {
					ptRegs(w, t, pt, r)
				}
			default:
				ptRegs(w, t, pt, r)
			}
		}
		for t, pt := range tables {
			fmt.Fprintf(w, "dump %d\n", t)
			ptDump(w, pt)
			fmt.Fprintln(w, "end")
		}
		fmt.Fprintf(w, "alloc = %d %d %d\n", len(a.space.list), len(a.pool), len(a.freed))
	}
}

// ptDumpTable prints the non-zero entries of a table page and recurses into
// next-level tables. leaf reports whether an entry maps memory rather than
// pointing to a table. Runs of entries that do not recurse and whose values
// grow by a constant step print as one line:
//
//	d <path> <value>                  one entry
//	r <path> <value> <count> <step>   count entries from path on
func ptDumpTable(w *bufio.Writer, a Allocator, entries []PTE, path string, depth, levels int, leaf func(e *PTE) bool) {
	recurse := func(e *PTE) bool { return e.Valid() && depth < levels-1 && !leaf(e) }
	for i := 0; i < len(entries); i++ {
		e := &entries[i]
		if *e == 0 {
			continue
		}
		p := strings.TrimPrefix(fmt.Sprintf("%s.%d", path, i), ".")
		if recurse(e) {
			fmt.Fprintf(w, "d %s %#x\n", p, uintptr(*e))
			ptDumpTable(w, a, ptEntries(a.LookupPTEs(e.Address())), p, depth+1, levels, leaf)
			continue
		}
		j := i + 1
		var step uintptr
		if j < len(entries) && entries[j] != 0 && !recurse(&entries[j]) {
			step = uintptr(entries[j]) - uintptr(*e)
			for j < len(entries) && entries[j] != 0 && !recurse(&entries[j]) && uintptr(entries[j])-uintptr(entries[j-1]) == step {
				j++
			}
		}
		if j-i == 1 {
			fmt.Fprintf(w, "d %s %#x\n", p, uintptr(*e))
		} else {
			fmt.Fprintf(w, "r %s %#x %d %#x\n", p, uintptr(*e), j-i, step)
		}
		i = j - 1
	}
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	ptEmit(w)
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
