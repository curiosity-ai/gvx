package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strings"

	"z.gfire.dev/gvx/pkg/fspath"
)

func init() { registerGolden("fspath", goldenFspath) }

// hexOrDash encodes s as hex, or "-" when s is empty.
func hexOrDash(s string) string {
	if s == "" {
		return "-"
	}
	return hex.EncodeToString([]byte(s))
}

// goldenFspath writes parse.txt and builder.txt.
//
// parse.txt, one line per pathname:
//
//	<pathname> <Absolute> <Dir> <HasComponents> <components> <NextOk flags> <String()>
//
// Strings are hex ("-" when empty); components and flags are comma separated.
//
// builder.txt is an operation trace; each operation is followed by
// "= <Len> <String()>":
//
//	pc <hex>   PrependComponent
//	ps <hex>   PrependString
//	pb <byte>  PrependByte
//	as <hex>   AppendString
//	reset      Reset
func goldenFspath(dir string) error {
	r := rand.New(rand.NewPCG(71, 72))
	alphabet := "//ab.\xffc"
	randStr := func(n int) string {
		var sb strings.Builder
		for i := 0; i < n; i++ {
			sb.WriteByte(alphabet[r.IntN(len(alphabet))])
		}
		return sb.String()
	}
	if err := createText(filepath.Join(dir, "parse.txt"), func(w *bufio.Writer) {
		fixed := []string{"", "/", "//", "a", "/a", "a/", "/a/", "a//b", "///a///b///", ".", "..", "/../a/./b", "foo/bar/baz"}
		for i := 0; i < 3000; i++ {
			var p string
			if i < len(fixed) {
				p = fixed[i]
			} else {
				p = randStr(r.IntN(20))
			}
			pp := fspath.Parse(p)
			var comps, oks []string
			for it := pp.Begin; it.Ok(); it = it.Next() {
				comps = append(comps, hexOrDash(it.String()))
				oks = append(oks, fmt.Sprint(it.NextOk()))
			}
			if len(comps) == 0 {
				comps, oks = []string{"-"}, []string{"-"}
			}
			fmt.Fprintf(w, "%s %t %t %t %s %s %s\n", hexOrDash(p), pp.Absolute, pp.Dir, pp.HasComponents(),
				strings.Join(comps, ","), strings.Join(oks, ","), hexOrDash(pp.String()))
		}
	}); err != nil {
		return err
	}
	return createText(filepath.Join(dir, "builder.txt"), func(w *bufio.Writer) {
		var b fspath.Builder
		for i := 0; i < 3000; i++ {
			switch k := r.IntN(20); {
			case k == 0:
				b.Reset()
				fmt.Fprintf(w, "reset\n")
			case k < 9:
				s := randStr(r.IntN(12))
				b.PrependComponent(s)
				fmt.Fprintf(w, "pc %s\n", hexOrDash(s))
			case k < 13:
				// Long strings force grow past the doubled capacity.
				n := r.IntN(10)
				if r.IntN(10) == 0 {
					n = 100 + r.IntN(300)
				}
				s := randStr(n)
				b.PrependString(s)
				fmt.Fprintf(w, "ps %s\n", hexOrDash(s))
			case k < 16:
				c := alphabet[r.IntN(len(alphabet))]
				b.PrependByte(c)
				fmt.Fprintf(w, "pb %d\n", c)
			default:
				s := randStr(r.IntN(12))
				b.AppendString(s)
				fmt.Fprintf(w, "as %s\n", hexOrDash(s))
			}
			// String shares the buffer; copy before later operations mutate it.
			fmt.Fprintf(w, "= %d %s\n", b.Len(), hexOrDash(strings.Clone(b.String())))
		}
	})
}
