package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"z.gfire.dev/gvx/pkg/state/statefile"
)

// statefileCase is one state file written by statefile.NewWriter.
type statefileCase struct {
	name   string
	key    []byte
	meta   map[string]string // nil passes a nil map
	sleep  time.Duration     // advances the synctest clock before writing
	seed   uint64
	n      int
	writes int
}

func statefileCases() []statefileCase {
	k := compressioKey32
	return []statefileCase{
		{"none-nokey", nil, map[string]string{"a": "b"}, 0, 50, 30000, 7000},
		{"none-key", k, nil, 0, 51, 1200000, 100000},
		{"none-explicit", k, map[string]string{"compression": "none", "z": "é<>"}, 0, 52, 5000, 5000},
		{"flate-key", k, map[string]string{"compression": "flate-best-speed", "x": "y"}, 0, 53, 1200000, 300000},
		{"flate-nokey", nil, map[string]string{"compression": "flate-best-speed"}, 0, 54, 5000, 1000},
		{"empty", k, map[string]string{}, 0, 55, 0, 1},
		{"empty-nokey", nil, map[string]string{"compression": ""}, 0, 56, 0, 1},
		{"time", k, map[string]string{"t": "1"}, 1234567800 * time.Nanosecond, 57, 10, 10},
		{"time-whole", nil, nil, 3 * time.Hour, 58, 10, 10},
		{"bad-key", k, map[string]string{"_x": "1", "a": "b"}, 0, 59, 10, 10},
		{"bad-compression", k, map[string]string{"compression": "zstd"}, 0, 60, 10, 10},
	}
}

func copyMeta(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	c := make(map[string]string, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

// TestGoldenStatefile writes the statefile golden data when
// GVX_GOLDEN_STATEFILE names a directory (see goldenStatefile).
//
// statefiles.txt, tab separated:
//
//	<name> <key> <metadata in> <sleep ns> <seed> <len> <write size> <metadata after> <error> <metadata read> <file>
//
// metadata_errors.txt, tab separated:
//
//	<name> <key> <mode> <hex input> <metadata> <error>
//
// mode is "safe" (Metadata), "unsafe" (MetadataUnsafe), "onebyte" (Metadata
// over a one-byte reader), or "reader" (NewReader).
func TestGoldenStatefile(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_STATEFILE")
	if dir == "" {
		t.Skip("GVX_GOLDEN_STATEFILE is not set")
	}
	files := map[string][]byte{}
	err := createText(filepath.Join(dir, "statefiles.txt"), func(w *bufio.Writer) {
		for _, c := range statefileCases() {
			var out bytes.Buffer
			meta := copyMeta(c.meta)
			var werr error
			synctest.Test(t, func(t *testing.T) {
				time.Sleep(c.sleep)
				sw, err := statefile.NewWriter(&out, c.key, meta)
				if err != nil {
					werr = err
					return
				}
				data := stateData(c.n, c.seed)
				for off := 0; off < len(data); off += c.writes {
					if _, err := sw.Write(data[off:min(off+c.writes, len(data))]); err != nil {
						t.Fatal(err)
					}
				}
				if err := sw.Close(); err != nil {
					t.Fatal(err)
				}
			})
			files[c.name] = out.Bytes()
			readMeta := "-"
			if werr == nil {
				r, m, err := statefile.NewReader(io.NopCloser(bytes.NewReader(out.Bytes())), c.key)
				if err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(r)
				if err != nil || !bytes.Equal(got, stateData(c.n, c.seed)) {
					t.Fatalf("%s: read back: %v", c.name, err)
				}
				if err := r.Verify(); err != nil {
					t.Fatal(err)
				}
				readMeta = mapText(m)
			}
			file, err := writeStream(dir, c.name, out.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d\t%d\t%d\t%s\t%s\t%s\t%s\n", c.name, keyText(c.key), mapText(c.meta), int64(c.sleep),
				c.seed, c.n, c.writes, mapText(meta), errText(werr), readMeta, file)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	err = createText(filepath.Join(dir, "metadata_errors.txt"), func(w *bufio.Writer) {
		k := compressioKey32
		magic := []byte("gVisorSF")
		be := func(v uint64) []byte {
			b := make([]byte, 8)
			for i := range b {
				b[i] = byte(v >> (56 - 8*i))
			}
			return b
		}
		cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
		withJSON := func(s string) []byte { return cat(magic, be(uint64(len(s))), []byte(s)) }
		empty := files["empty"]       // keyed, flate-free, no data
		plain := files["empty-nokey"] // unkeyed
		// The keyed metadata ends 32 bytes after the JSON.
		jsonEnd := 16 + int(empty[15]) + int(empty[14])<<8
		hashFlip := bytes.Clone(empty)
		hashFlip[jsonEnd+3] ^= 1
		jsonFlip := bytes.Clone(empty)
		jsonFlip[16] ^= 1
		type mcase struct {
			name string
			key  []byte
			mode string
			in   []byte
		}
		cases := []mcase{
			{"empty", nil, "safe", nil},
			{"magic-only", nil, "safe", magic},
			{"short-magic", nil, "safe", magic[:5]},
			{"bad-magic", nil, "safe", cat([]byte("gVisorSX"), be(2), []byte("{}"))},
			{"short-len", nil, "safe", cat(magic, []byte{0, 0, 1})},
			{"huge-len", nil, "safe", cat(magic, be(16<<20+1))},
			{"max-len-short", nil, "safe", cat(magic, be(16<<20))},
			{"top-bit-len", nil, "safe", cat(magic, be(1<<63))},
			{"short-json", nil, "safe", cat(magic, be(10), []byte("{}"))},
			{"zero-len", nil, "safe", cat(magic, be(0))},
			{"json-empty", nil, "safe", withJSON("{}")},
			{"json-null", nil, "safe", withJSON("null")},
			{"json-bad", nil, "safe", withJSON(`{"a":1}`)},
			{"json-syntax", nil, "safe", withJSON(`{"a"`)},
			{"keyed", k, "safe", empty},
			{"keyed-unsafe", nil, "unsafe", empty},
			{"keyed-wrong-key", []byte("other"), "safe", empty},
			{"keyed-no-hash", k, "safe", empty[:jsonEnd]},
			{"keyed-short-hash", k, "safe", empty[:jsonEnd+5]},
			{"keyed-hash-flip", k, "safe", hashFlip},
			{"keyed-json-flip", k, "safe", jsonFlip},
			{"keyed-json-flip-unsafe", nil, "unsafe", jsonFlip},
			{"unkeyed", nil, "safe", plain},
			{"unkeyed-with-key", k, "safe", plain},
			{"onebyte", nil, "onebyte", plain},
			{"reader-plain", nil, "reader", plain},
			{"reader-keyed", k, "reader", empty},
			{"reader-no-compression", nil, "reader", withJSON(`{"a":"b"}`)},
			{"reader-bad-compression", nil, "reader", withJSON(`{"compression":"zstd"}`)},
			{"reader-flate", nil, "reader", withJSON(`{"compression":"flate-best-speed"}`)},
			{"reader-flate-short", nil, "reader", cat(withJSON(`{"compression":"flate-best-speed"}`), []byte{0, 0})},
			{"reader-flate-header", nil, "reader", cat(withJSON(`{"compression":"flate-best-speed"}`), []byte{0, 0, 2, 0})},
			{"reader-null", nil, "reader", withJSON("null")},
			{"reader-bad-magic", nil, "reader", cat([]byte("gVisorSX"), be(2), []byte("{}"))},
		}
		for _, c := range cases {
			var m map[string]string
			var err error
			func() {
				defer func() {
					if p := recover(); p != nil {
						err = fmt.Errorf("panic: %v", p)
					}
				}()
				switch c.mode {
				case "safe":
					m, err = statefile.Metadata(bytes.NewReader(c.in), c.key)
				case "unsafe":
					m, err = statefile.MetadataUnsafe(bytes.NewReader(c.in))
				case "onebyte":
					m, err = statefile.Metadata(iotest.OneByteReader(bytes.NewReader(c.in)), c.key)
				case "reader":
					_, m, err = statefile.NewReader(io.NopCloser(bytes.NewReader(c.in)), c.key)
				}
			}()
			if err != nil {
				m = nil
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%x\t%s\t%s\n", c.name, keyText(c.key), c.mode, c.in, mapText(m), errText(err))
		}
	})
	if err != nil {
		t.Fatal(err)
	}
}
