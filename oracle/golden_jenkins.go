package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"

	"z.gfire.dev/gvx/pkg/tcpip/hash/jenkins"
)

func init() { registerGolden("jenkins", goldenJenkins) }

// goldenJenkins writes input.bin and vectors.txt:
//
//	<off> <split,...> <Sum32> <hex of Sum("ab")>
//
// The hash reads input[off:] in chunks of the listed lengths ("-" for no
// chunk). Sum appends to the two-byte prefix "ab".
func goldenJenkins(dir string) error {
	input := patternBytes(4096, 21)
	if err := os.WriteFile(filepath.Join(dir, "input.bin"), input, 0o644); err != nil {
		return err
	}
	r := rand.New(rand.NewPCG(21, 22))
	return createText(filepath.Join(dir, "vectors.txt"), func(w *bufio.Writer) {
		for i := 0; i < 600; i++ {
			off := r.IntN(1024)
			n := 1 + r.IntN(5)
			if i == 0 {
				n = 0
			}
			var s jenkins.Sum32
			var splits []string
			total := 0
			for j := 0; j < n; j++ {
				k := r.IntN(400)
				if r.IntN(3) == 0 {
					k = r.IntN(4)
				}
				s.Write(input[off+total : off+total+k])
				total += k
				splits = append(splits, fmt.Sprint(k))
			}
			if len(splits) == 0 {
				splits = []string{"-"}
			}
			h := jenkins.New32()
			h.Write(input[off : off+total])
			if h.Sum32() != s.Sum32() {
				panic("jenkins: New32 and Sum32 disagree")
			}
			fmt.Fprintf(w, "%d %s %d %s\n", off, strings.Join(splits, ","), s.Sum32(), hex.EncodeToString(s.Sum([]byte("ab"))))
		}
	})
}
