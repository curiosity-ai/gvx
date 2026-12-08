package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"path/filepath"

	gvxrand "z.gfire.dev/gvx/pkg/rand"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/port"
)

func init() { registerGolden("netlinkport", goldenNetlinkPort) }

// goldenNetlinkPort drives port.Manager with pkg/rand.Reader replaced by a
// fixed stream, which the file records.
func goldenNetlinkPort(dir string) error {
	stream := patternBytes(1<<17, 131)
	old := gvxrand.Reader
	gvxrand.Reader = bytes.NewReader(stream)
	defer func() { gvxrand.Reader = old }()
	return createText(filepath.Join(dir, "ports.txt"), func(w *bufio.Writer) {
		fmt.Fprintf(w, "stream %s\n", hex.EncodeToString(stream))
		m := port.New()
		r := rand.New(rand.NewPCG(131, 132))
		var held [][2]int64
		for i := 0; i < 400; i++ {
			proto := int64(r.IntN(3))
			if len(held) > 0 && r.IntN(4) == 0 {
				k := r.IntN(len(held))
				h := held[k]
				held = append(held[:k], held[k+1:]...)
				m.Release(int(h[0]), int32(h[1]))
				fmt.Fprintf(w, "release %d %d\n", h[0], h[1])
				continue
			}
			hint := []int32{0, 1, 5, -1, 100, -5000}[r.IntN(6)]
			p, ok := m.Allocate(int(proto), hint)
			fmt.Fprintf(w, "alloc %d %d %d %t\n", proto, hint, p, ok)
			if ok {
				held = append(held, [2]int64{proto, int64(p)})
			}
		}
		// Fill protocol 9 to its limit.
		last := int32(0)
		ok := true
		n := 0
		for ok {
			last, ok = m.Allocate(9, 7)
			n++
		}
		fmt.Fprintf(w, "fill %d %d %t\n", n, last, ok)
		for _, tc := range []struct{ proto, port int }{{42, 1}, {0, 123456}} {
			func() {
				defer func() { fmt.Fprintf(w, "panic %d %d %q\n", tc.proto, tc.port, fmt.Sprint(recover())) }()
				m.Release(tc.proto, int32(tc.port))
			}()
		}
	})
}
