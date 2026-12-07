package main

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strings"

	"z.gfire.dev/gvx/pkg/cleanup"
)

func init() { registerGolden("cleanup", goldenCleanup) }

// goldenCleanup writes trace.txt. Each scenario is one line listing the
// operations and the IDs of the cleaners in the order they ran:
//
//	<ops> => <ids, comma separated, or ->
//
// Operations: m<id> Make, a<id> Add, c Clean, r Release (the returned func is
// kept in a FIFO), x call the oldest kept func. A final Clean ends each line.
func goldenCleanup(dir string) error {
	r := rand.New(rand.NewPCG(61, 62))
	return createText(filepath.Join(dir, "trace.txt"), func(w *bufio.Writer) {
		for s := 0; s < 300; s++ {
			var ran []string
			mk := func(id int) func() { return func() { ran = append(ran, fmt.Sprint(id)) } }
			var ops []string
			var cu cleanup.Cleanup
			var released []func()
			id := 0
			if r.IntN(2) == 0 {
				cu = cleanup.Make(mk(id))
				ops = append(ops, fmt.Sprintf("m%d", id))
				id++
			}
			for n := r.IntN(10); n > 0; n-- {
				switch k := r.IntN(10); {
				case k < 6:
					cu.Add(mk(id))
					ops = append(ops, fmt.Sprintf("a%d", id))
					id++
				case k < 7:
					cu.Clean()
					ops = append(ops, "c")
				case k < 9:
					released = append(released, cu.Release())
					ops = append(ops, "r")
				default:
					if len(released) > 0 {
						released[0]()
						released = released[1:]
						ops = append(ops, "x")
					}
				}
			}
			cu.Clean()
			ops = append(ops, "c")
			if len(ran) == 0 {
				ran = []string{"-"}
			}
			fmt.Fprintf(w, "%s => %s\n", strings.Join(ops, " "), strings.Join(ran, ","))
		}
	})
}
