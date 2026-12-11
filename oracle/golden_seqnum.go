package main

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"path/filepath"

	"z.gfire.dev/gvx/pkg/tcpip/seqnum"
)

func init() { registerGolden("seqnum", goldenSeqnum) }

// goldenSeqnum writes vectors.txt, one line per random tuple:
//
//	<v> <w> <a> <b> <size> <LessThan> <LessThanEq> <InRange> <InWindow> <Add> <Size> <UpdateForward>
func goldenSeqnum(dir string) error {
	r := rand.New(rand.NewPCG(11, 12))
	edges := []uint32{0, 1, 2, 0x7fffffff, 0x80000000, 0x80000001, 0xfffffffe, 0xffffffff}
	pick := func() uint32 {
		switch r.IntN(4) {
		case 0:
			return edges[r.IntN(len(edges))]
		case 1:
			return edges[r.IntN(len(edges))] + uint32(r.IntN(9)) - 4
		default:
			return r.Uint32()
		}
	}
	return createText(filepath.Join(dir, "vectors.txt"), func(w *bufio.Writer) {
		for i := 0; i < 4000; i++ {
			v, wv, a, b, s := seqnum.Value(pick()), seqnum.Value(pick()), seqnum.Value(pick()), seqnum.Value(pick()), seqnum.Size(pick())
			if i%5 == 0 {
				wv = v
			}
			u := v
			u.UpdateForward(s)
			fmt.Fprintf(w, "%d %d %d %d %d %t %t %t %t %d %d %d\n", v, wv, a, b, s,
				v.LessThan(wv), v.LessThanEq(wv), v.InRange(a, b), v.InWindow(a, s), v.Add(s), v.Size(wv), u)
		}
	})
}
