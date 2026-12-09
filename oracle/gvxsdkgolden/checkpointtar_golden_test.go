package gvxsdkgolden

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	_ "unsafe"
)

//go:linkname writeCheckpointTar z.gfire.dev/gvx/pkg/gvx.writeCheckpointTar
func writeCheckpointTar(dst io.Writer, manifestBytes, stateBytes, pagesMetaBytes, pagesBytes []byte) error

// TestGoldenGvxCheckpointTar writes checkpointtar.txt: the checkpoint
// bundle tar streams of writeCheckpointTar for several inputs, as hex in
// 64-byte lines. It runs in a synctest bubble, so time.Now gives every
// header the bubble's start time.
func TestGoldenGvxCheckpointTar(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_GVXSDK")
	if dir == "" {
		t.Skip("GVX_GOLDEN_GVXSDK is not set")
	}
	cases := []struct {
		name                           string
		manifest, state, meta, pages []byte
	}{
		{"empty", nil, nil, nil, nil},
		{"small", []byte(`{"version":1}`), []byte("state"), []byte{1, 2, 3}, bytes.Repeat([]byte{0xab}, 600)},
		{"block", bytes.Repeat([]byte{'m'}, 512), bytes.Repeat([]byte{'s'}, 1024), []byte{}, bytes.Repeat([]byte{0}, 513)},
	}
	var sb strings.Builder
	synctest.Test(t, func(t *testing.T) {
		for _, c := range cases {
			var b bytes.Buffer
			err := writeCheckpointTar(&b, c.manifest, c.state, c.meta, c.pages)
			fmt.Fprintf(&sb, "case %s err=%v len=%d\n", c.name, err, b.Len())
			h := hex.EncodeToString(b.Bytes())
			for len(h) > 0 {
				n := min(len(h), 128)
				sb.WriteString(h[:n] + "\n")
				h = h[n:]
			}
		}
	})
	if err := os.WriteFile(filepath.Join(dir, "checkpointtar.txt"), []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}
