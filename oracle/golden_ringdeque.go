package main

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"path/filepath"

	"z.gfire.dev/gvx/pkg/ringdeque"
)

func init() { registerGolden("ringdeque", goldenRingdeque) }

// goldenRingdeque writes trace.txt, a random operation trace. Each operation
// line is followed by the state line "= <Len> <Empty> <PeekFront> <PeekBack>"
// ("-" for both peeks when empty). Pops print the removed value. "rb" adds 1
// through PeekBackPtr before RemoveBack.
func goldenRingdeque(dir string) error {
	r := rand.New(rand.NewPCG(31, 32))
	var d ringdeque.Deque[uint64]
	return createText(filepath.Join(dir, "trace.txt"), func(w *bufio.Writer) {
		for i := 0; i < 20000; i++ {
			// Phases bias toward growth or shrinkage so the ring wraps and expands.
			grow := (i/500)%3 != 2
			op := r.IntN(10)
			x := r.Uint64() >> uint(r.IntN(64))
			switch {
			case op < 3 || (grow && op < 6) || (d.Empty() && op < 9):
				if r.IntN(2) == 0 {
					d.PushFront(x)
					fmt.Fprintf(w, "pf %d\n", x)
				} else {
					d.PushBack(x)
					fmt.Fprintf(w, "pb %d\n", x)
				}
			case op == 9 && r.IntN(50) == 0:
				d.Clear()
				fmt.Fprintf(w, "clear\n")
			case d.Empty():
				fmt.Fprintf(w, "nop\n")
			case op < 6:
				fmt.Fprintf(w, "popf %d\n", d.PopFront())
			case op < 8:
				fmt.Fprintf(w, "popb %d\n", d.PopBack())
			case op == 8:
				*d.PeekFrontPtr() += 1
				d.RemoveFront()
				fmt.Fprintf(w, "rf\n")
			default:
				*d.PeekBackPtr() += 1
				d.RemoveBack()
				fmt.Fprintf(w, "rb\n")
			}
			if d.Empty() {
				fmt.Fprintf(w, "= %d %t - -\n", d.Len(), d.Empty())
			} else {
				fmt.Fprintf(w, "= %d %t %d %d\n", d.Len(), d.Empty(), d.PeekFront(), d.PeekBack())
			}
		}
	})
}
