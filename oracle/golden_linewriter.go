package main

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"path/filepath"

	"z.gfire.dev/gvx/pkg/linewriter"
)

func init() { registerGolden("linewriter", goldenLinewriter) }

// goldenLinewriter writes trace.txt. "w <hex>" is a Write call ("w -" when
// empty); each line it emits follows as "e <hex>" ("e -" when empty), then
// "n <returned count>".
func goldenLinewriter(dir string) error {
	r := rand.New(rand.NewPCG(51, 52))
	alphabet := []byte("ab\n\n\xff\x00z")
	return createText(filepath.Join(dir, "trace.txt"), func(w *bufio.Writer) {
		lw := linewriter.NewWriter(func(p []byte) {
			if len(p) == 0 {
				fmt.Fprintf(w, "e -\n")
				return
			}
			fmt.Fprintf(w, "e %x\n", p)
		})
		for i := 0; i < 2000; i++ {
			b := make([]byte, r.IntN(24))
			for j := range b {
				b[j] = alphabet[r.IntN(len(alphabet))]
			}
			if len(b) == 0 {
				fmt.Fprintf(w, "w -\n")
			} else {
				fmt.Fprintf(w, "w %x\n", b)
			}
			n, err := lw.Write(b)
			if err != nil {
				panic(err)
			}
			fmt.Fprintf(w, "n %d\n", n)
		}
	})
}
