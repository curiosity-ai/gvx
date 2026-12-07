package main

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strings"

	"z.gfire.dev/gvx/pkg/ilist"
)

func init() { registerGolden("ilist", goldenIlist) }

// ilistElem is an element that embeds ilist.Entry, the usual instantiation.
type ilistElem struct {
	ilist.Entry
	id int
}

func ilistIDs(l *ilist.List, forward bool) string {
	var ids []string
	if forward {
		for e := l.Front(); e != nil; e = e.Next() {
			ids = append(ids, fmt.Sprint(e.(*ilistElem).id))
		}
	} else {
		for e := l.Back(); e != nil; e = e.Prev() {
			ids = append(ids, fmt.Sprint(e.(*ilistElem).id))
		}
	}
	if len(ids) == 0 {
		return "-"
	}
	return strings.Join(ids, ",")
}

// goldenIlist writes trace.txt, a random operation trace over 32 elements:
//
//	pf <e> | pb <e> | ia <b> <e> | ib <a> <e> | rm <e> | reset
//	pfl <e,...> | pbl <e,...>     push a second list built with PushBack
//
// Each operation is followed by "= <Len> <Empty> <forward ids> <backward ids>".
// "rm" sometimes names an element outside the list, which Go tolerates.
func goldenIlist(dir string) error {
	r := rand.New(rand.NewPCG(81, 82))
	const n = 32
	elems := make([]*ilistElem, n)
	for i := range elems {
		elems[i] = &ilistElem{id: i}
	}
	return createText(filepath.Join(dir, "trace.txt"), func(w *bufio.Writer) {
		var l ilist.List
		in := make([]bool, n)
		members := func() []int {
			var m []int
			for i, ok := range in {
				if ok {
					m = append(m, i)
				}
			}
			return m
		}
		free := func() []int {
			var m []int
			for i, ok := range in {
				if !ok {
					m = append(m, i)
				}
			}
			return m
		}
		for step := 0; step < 20000; step++ {
			mem, fr := members(), free()
			k := r.IntN(100)
			switch {
			case k < 1:
				// Reset leaves stale links in the elements; clear them as a
				// caller would by discarding the elements.
				l.Reset()
				for i := range in {
					in[i] = false
					elems[i].SetNext(nil)
					elems[i].SetPrev(nil)
				}
				fmt.Fprintf(w, "reset\n")
			case k < 20 && len(fr) > 0:
				e := fr[r.IntN(len(fr))]
				l.PushFront(elems[e])
				in[e] = true
				fmt.Fprintf(w, "pf %d\n", e)
			case k < 40 && len(fr) > 0:
				e := fr[r.IntN(len(fr))]
				l.PushBack(elems[e])
				in[e] = true
				fmt.Fprintf(w, "pb %d\n", e)
			case k < 50 && len(fr) > 0 && len(mem) > 0:
				b, e := mem[r.IntN(len(mem))], fr[r.IntN(len(fr))]
				l.InsertAfter(elems[b], elems[e])
				in[e] = true
				fmt.Fprintf(w, "ia %d %d\n", b, e)
			case k < 60 && len(fr) > 0 && len(mem) > 0:
				a, e := mem[r.IntN(len(mem))], fr[r.IntN(len(fr))]
				l.InsertBefore(elems[a], elems[e])
				in[e] = true
				fmt.Fprintf(w, "ib %d %d\n", a, e)
			case k < 64 && len(fr) > 0:
				var m ilist.List
				var ids []string
				for j, c := 0, r.IntN(4); j < c && j < len(fr); j++ {
					e := fr[j]
					m.PushBack(elems[e])
					in[e] = true
					ids = append(ids, fmt.Sprint(e))
				}
				if len(ids) == 0 {
					ids = []string{"-"}
				}
				if r.IntN(2) == 0 {
					l.PushFrontList(&m)
					fmt.Fprintf(w, "pfl %s\n", strings.Join(ids, ","))
				} else {
					l.PushBackList(&m)
					fmt.Fprintf(w, "pbl %s\n", strings.Join(ids, ","))
				}
				if !m.Empty() {
					panic("ilist: pushed list not emptied")
				}
			case k < 67 && len(fr) > 0:
				e := fr[r.IntN(len(fr))]
				l.Remove(elems[e])
				fmt.Fprintf(w, "rm %d\n", e)
			case len(mem) > 0:
				e := mem[r.IntN(len(mem))]
				l.Remove(elems[e])
				in[e] = false
				fmt.Fprintf(w, "rm %d\n", e)
			default:
				fmt.Fprintf(w, "nop\n")
			}
			fmt.Fprintf(w, "= %d %t %s %s\n", l.Len(), l.Empty(), ilistIDs(&l, true), ilistIDs(&l, false))
		}
	})
}
