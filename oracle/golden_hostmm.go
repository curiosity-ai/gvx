package main

// Golden data for pkg/sentry/hostmm.GetTransparentHugepageEnum.
//
//	thp.txt: <hex data> | ok <hex option> | err <message>

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"path/filepath"

	"z.gfire.dev/gvx/pkg/sentry/hostmm"
)

func init() { registerGolden("hostmm", goldenHostmm) }

func goldenHostmm(dir string) error {
	inputs := []string{
		"always [madvise] never\n",
		"[always] madvise never\n",
		"always defer defer+madvise [madvise] never\n",
		"always within_size advise [never] deny force\n",
		"",
		"always madvise never\n",
		"[]\n",
		"a [b] c [d] e\n",
		"a [b\n] c\n",
		"a [b\nc] d\n",
		"x ] [y\n",
		"x [y\n[z]\n",
		"[a]]\n",
		"[[a]\n",
		"\n\n[q]\n",
		"[a\r]\n",
		"[\xff]",
		"no newline [end]",
		"tab\t[\"quoted\"]\n",
	}
	return createText(filepath.Join(dir, "thp.txt"), func(w *bufio.Writer) {
		for _, in := range inputs {
			opt, err := hostmm.GetTransparentHugepageEnum(in)
			if err != nil {
				fmt.Fprintf(w, "%s | err %s\n", hex.EncodeToString([]byte(in)), err)
			} else {
				fmt.Fprintf(w, "%s | ok %s\n", hex.EncodeToString([]byte(in)), hex.EncodeToString([]byte(opt)))
			}
		}
	})
}
