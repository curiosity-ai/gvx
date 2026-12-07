package main

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"path/filepath"

	"z.gfire.dev/gvx/pkg/pool"
)

func init() { registerGolden("pool", goldenPool) }

// goldenPool writes trace.txt:
//
//	new <Start> <Limit>
//	get <value> <ok>
//	put <value>
func goldenPool(dir string) error {
	r := rand.New(rand.NewPCG(41, 42))
	return createText(filepath.Join(dir, "trace.txt"), func(w *bufio.Writer) {
		for round := 0; round < 20; round++ {
			start := uint64(r.IntN(100))
			limit := start + uint64(r.IntN(40))
			if round == 0 {
				start, limit = 1<<64-3, 1<<64-1
			}
			p := &pool.Pool{Start: start, Limit: limit}
			fmt.Fprintf(w, "new %d %d\n", start, limit)
			var held []uint64
			for i := 0; i < 200; i++ {
				if len(held) > 0 && r.IntN(3) == 0 {
					j := r.IntN(len(held))
					v := held[j]
					held = append(held[:j], held[j+1:]...)
					p.Put(v)
					fmt.Fprintf(w, "put %d\n", v)
					continue
				}
				v, ok := p.Get()
				if ok {
					held = append(held, v)
				}
				fmt.Fprintf(w, "get %d %t\n", v, ok)
			}
		}
	})
}
