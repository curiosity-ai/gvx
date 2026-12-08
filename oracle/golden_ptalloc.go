package main

// Golden data for hvcommon.PTAllocator (pkg/sentry/platform/hvcommon/
// pagetables.go) over a fake page pool, alone and under the real amd64
// pkg/ring0/pagetables walker. The C# replay is
// tests/Gvx.Tests/PTAllocatorGoldenTests.cs.

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"sort"
	"strings"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/ring0/pagetables"
	"z.gfire.dev/gvx/pkg/sentry/platform/hvcommon"
)

func init() { registerGolden("ptalloc", goldenPTAlloc) }

func goldenPTAlloc(dir string) error {
	r := rand.New(rand.NewPCG(1600, 9))
	return createText(filepath.Join(dir, "ptalloc.txt"), func(w *bufio.Writer) { goldenPTAllocText(w, r) })
}

// ptaPool hands out 4K pages with GPAs from 0x100000 up, failing after limit
// pages.
type ptaPool struct {
	next  uint64
	limit int
	pages map[uint64][]byte
	freed []uint64
}

func (p *ptaPool) AllocPage() ([]byte, uint64, error) {
	if len(p.pages) >= p.limit {
		return nil, 0, errors.New("pool exhausted")
	}
	gpa := 0x100000 + p.next*hvcommon.PageSize4K
	p.next++
	page := make([]byte, hvcommon.PageSize4K)
	p.pages[gpa] = page
	return page, gpa, nil
}

func (p *ptaPool) FreePage(page []byte, gpa uint64) {
	if &p.pages[gpa][0] != &page[0] {
		panic("wrong page")
	}
	delete(p.pages, gpa)
	p.freed = append(p.freed, gpa)
}

// dump prints the non-zero entries of every live page in GPA order.
func (p *ptaPool) dump() string {
	var gpas []uint64
	for g := range p.pages {
		gpas = append(gpas, g)
	}
	sort.Slice(gpas, func(i, j int) bool { return gpas[i] < gpas[j] })
	var out []string
	for _, g := range gpas {
		page := p.pages[g]
		for i := 0; i < len(page); i += 8 {
			if v := binary.LittleEndian.Uint64(page[i:]); v != 0 {
				out = append(out, fmt.Sprintf("%x[%d]=%x", g, i/8, v))
			}
		}
	}
	return strings.Join(out, ",")
}

func ptaRecover(fn func() string) (s string) {
	defer func() {
		if r := recover(); r != nil {
			s = fmt.Sprint(r)
			if strings.Contains(s, "does not belong") {
				s = "panic does not belong"
			} else {
				s = "panic " + s
			}
		}
	}()
	return fn()
}

func goldenPTAllocText(w *bufio.Writer, r *rand.Rand) {
	p := func(format string, v ...any) {
		fmt.Fprintf(w, format, v...)
		w.WriteByte('\n')
	}
	for sc := 0; sc < 30; sc++ {
		pool := &ptaPool{limit: 4 + r.IntN(20), pages: map[uint64][]byte{}}
		a := hvcommon.NewPTAllocator(pool)
		p("pool %d", pool.limit)
		var held []*pagetables.PTEs
		foreign := new(pagetables.PTEs)
		for k := 0; k < 25; k++ {
			switch op := r.IntN(9); op {
			case 0:
				n := r.IntN(6)
				err := a.Reserve(n)
				p("reserve %d => %v %d", n, err, len(a.Ready))
			case 1, 2:
				v, idx := r.Uint64(), r.IntN(512)
				out := ptaRecover(func() string {
					pt := a.NewPTEs()
					held = append(held, pt)
					pt[idx] = pagetables.PTE(v)
					return fmt.Sprintf("%x %d", a.PhysicalFor(pt), len(a.Ready))
				})
				p("new %d %x => %s", idx, v, out)
			case 3:
				if len(held) == 0 {
					continue
				}
				i := r.IntN(len(held))
				a.FreePTEs(held[i])
				held = append(held[:i], held[i+1:]...)
				p("free %d => %d", i, a.Quarantined())
			case 4:
				a.Recycle()
				p("recycle => %d %d %s", len(a.Ready), a.Quarantined(), pool.dump())
			case 5:
				gpa := 0x100000 + uint64(r.IntN(30))*hvcommon.PageSize4K
				p("lookup %x => %s", gpa, ptaRecover(func() string {
					pt := a.LookupPTEs(uintptr(gpa))
					return fmt.Sprintf("%x", a.PhysicalFor(pt))
				}))
			case 6:
				p("foreign => %s", ptaRecover(func() string { return fmt.Sprint(a.PhysicalFor(foreign)) }))
			case 7:
				n := uint64(r.IntN(1 << 20))
				p("reservemap %d => %d", n, hvcommon.ReserveForMap(n))
			default:
				p("dump => %s", pool.dump())
			}
		}
		a.Drain()
		sort.Slice(pool.freed, func(i, j int) bool { return pool.freed[i] < pool.freed[j] })
		p("drain => %x %d %d", pool.freed, len(pool.pages), len(a.Ready))
	}

	// The real walker over guest pages.
	pagetables.DisableLA57()
	opts := pagetables.MapOpts{AccessType: hostarch.ReadWrite, User: true}
	for sc := 0; sc < 10; sc++ {
		pool := &ptaPool{limit: 64, pages: map[uint64][]byte{}}
		a := hvcommon.NewPTAllocator(pool)
		pt := pagetables.New(a)
		p("walker %x", pt.CR3(false, 0))
		for k := 0; k < 12; k++ {
			va := uint64(r.IntN(1<<20)) << 12
			if r.IntN(3) == 0 {
				va |= 0x7f0000000000
			}
			size := uint64(1+r.IntN(600)) << 12
			phys := uint64(r.IntN(1<<20)) << 12
			if r.IntN(2) == 0 {
				p("map %x %x %x => %t", va, size, phys, pt.Map(hostarch.Addr(va), uintptr(size), opts, uintptr(phys)))
			} else {
				p("unmap %x %x => %t", va, size, pt.Unmap(hostarch.Addr(va), uintptr(size)))
			}
			look := hostarch.Addr(va + uint64(r.IntN(int(size))))
			v, ph, sz, _ := pt.Lookup(look, false)
			p("lookup %x => %x %x %x %d", look, v, ph, sz, a.Quarantined())
			if r.IntN(3) == 0 {
				a.Recycle()
				p("wrecycle")
			}
		}
		p("pages => %s", pool.dump())
	}
}
