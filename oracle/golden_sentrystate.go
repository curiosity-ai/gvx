package main

// Golden data for pkg/sentry/state.
//
// reader.txt opens every state file of tests/golden/statefile (written by
// the Go statefile package in the statefile step) with
// sentrystate.NewStatefileReader, with and without the compressio key, and
// records the metadata, the error text, the data length and hash, the
// Verify result, and previousMetadata after the call.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	_ "unsafe" // for go:linkname

	sentrystate "z.gfire.dev/gvx/pkg/sentry/state"
)

func init() { registerGolden("sentrystate", goldenSentryState) }

//go:linkname sentryStatePreviousMetadata z.gfire.dev/gvx/pkg/sentry/state.previousMetadata
var sentryStatePreviousMetadata map[string]string

func sentryStateMapText(m map[string]string) string {
	if m == nil {
		return "nil"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%q=%q", k, m[k])
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// goldenSentryState writes reader.txt:
//
//	<file> <keyed> <metadata> <error> <data length> <data sha256> <verify error> <previousMetadata>
//
// fields separated by tabs, "-" for none.
func goldenSentryState(dir string) error {
	src := filepath.Join("..", "tests", "golden", "statefile")
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	var names []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".bin") || strings.HasSuffix(e.Name(), ".bin.gz") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	var ferr error
	err = createText(filepath.Join(dir, "reader.txt"), func(w *bufio.Writer) {
		sentryStatePreviousMetadata = nil
		for _, name := range names {
			b, err := os.ReadFile(filepath.Join(src, name))
			if err != nil {
				ferr = err
				return
			}
			if strings.HasSuffix(name, ".gz") {
				zr, err := gzip.NewReader(bytes.NewReader(b))
				if err != nil {
					ferr = err
					return
				}
				if b, err = io.ReadAll(zr); err != nil {
					ferr = err
					return
				}
			}
			for _, key := range [][]byte{nil, compressioKey32} {
				r, m, err := sentrystate.NewStatefileReader(io.NopCloser(bytes.NewReader(b)), key)
				meta, errText, n, sum, verify := "-", "-", "-", "-", "-"
				if err != nil {
					errText = err.Error()
				} else {
					meta = sentryStateMapText(m)
					data, rerr := io.ReadAll(r)
					if rerr != nil {
						errText = "read: " + rerr.Error()
					}
					n = fmt.Sprint(len(data))
					sum = fmt.Sprintf("%x", sha256.Sum256(data))[:16]
					if verr := r.Verify(); verr != nil {
						verify = verr.Error()
					}
				}
				fmt.Fprintf(w, "%s\t%t\t%s\t%s\t%s\t%s\t%s\t%s\n", name, key != nil, meta, errText, n, sum, verify, sentryStateMapText(sentryStatePreviousMetadata))
			}
		}
	})
	if err != nil {
		return err
	}
	return ferr
}
