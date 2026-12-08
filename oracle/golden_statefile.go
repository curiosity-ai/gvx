package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

func init() { registerGolden("statefile", goldenStatefile) }

// goldenStatefile writes the encoding/json vectors for statefile metadata,
// then runs TestGoldenStatefile (statefile_golden_test.go) for the state
// files themselves. statefile.NewWriter stamps time.Now into the metadata;
// the test runs it inside a testing/synctest bubble, whose clock starts at
// 2000-01-01 00:00:00 UTC, so the files are deterministic.
func goldenStatefile(dir string) error {
	if err := createText(filepath.Join(dir, "json_marshal.txt"), jsonMarshalVectors); err != nil {
		return err
	}
	if err := createText(filepath.Join(dir, "json_unmarshal.txt"), jsonUnmarshalVectors); err != nil {
		return err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenStatefile$", ".")
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_STATEFILE="+abs)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}

// mapText renders a map as sorted hex(key)=hex(value) pairs joined by ",",
// "{}" when empty, and "nil" for a nil map.
func mapText(m map[string]string) string {
	if m == nil {
		return "nil"
	}
	if len(m) == 0 {
		return "{}"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = hex.EncodeToString([]byte(k)) + "=" + hex.EncodeToString([]byte(m[k]))
	}
	return strings.Join(parts, ",")
}

// jsonMarshalVectors writes <map> <hex of json.Marshal>. Keys and values are
// valid UTF-8 so that C# strings hold them.
func jsonMarshalVectors(w *bufio.Writer) {
	maps := []map[string]string{
		{},
		{"a": "b"},
		{"compression": "none", "_timestamp": "2000-01-01 00:00:00 +0000 UTC"},
		{"<a&b>": "\u2028x\u2029\x01\x7f\b\f\n\r\t\"\\/", "z": "é😀"},
		{"￿": "1", "\U0001F600": "2", "é": "3", "e": "4", "": ""},
		{"ctl": "\x00\x1f\x0b\u0085\ufeff"},
		{"html": "</script><!-- & -->"},
	}
	var all strings.Builder
	for i := 0; i < 128; i++ {
		all.WriteRune(rune(i))
	}
	maps = append(maps, map[string]string{"ascii": all.String()})
	for _, m := range maps {
		b, err := json.Marshal(m)
		if err != nil {
			panic(err)
		}
		fmt.Fprintf(w, "%s\t%x\n", mapText(m), b)
	}
}

// jsonUnmarshalVectors writes <hex input> <map or "nil"> <error or "-">.
// The map is the result statefile.metadata would see: nil on any error.
func jsonUnmarshalVectors(w *bufio.Writer) {
	inputs := []string{
		`{}`, `{"a":"b"}`, ` { "a" : "b" , "c":"d" } `, `null`, ` null `, `{"a":null}`,
		`{"a":"1","a":"2"}`, `{"a":"é😀\ud800x\udc00A"}`, `{"a":"\"\\\/\b\f\n\r\t"}`,
		"{\"a\":\"x\xffy\xe2\x82z\"}", "{\"\xc3\xa9\":\"\xf0\x9f\x98\x80\"}", "{\"a\":\"\xed\xa0\x80\"}",
		`{"a":1}`, `{"a":{"b":"c"}}`, `[1]`, `"x"`, `1`, `true`, `{"a":true}`, `{"a":[1,2]}`,
		`{"a":1,"b":true}`, `{"b":"x","a":false}`, `{"a.b":1}`, `{"":1}`, `{"a\"b":1}`,
		`{"a":"b",}`, `{"a" "b"}`, `{"a":"b"`, ``, ` `, `{"a":"b"} x`, `{"a":"b"}}`, `{"a":tru}`, `{"a":nul}`,
		"{\"a\":\"\x01\"}", `{"a":"\q"}`, `{"a":"\u12x4"}`, `{"a":"\u12"}`, `{"a":01}`, `{"a":-}`, `{"a":1.}`,
		`{"a":1e}`, `{"a":-0.5e+10}`, "\xef\xbb\xbf{}", `{1:2}`, `{"a"}`, `{"a":}`, `{,}`, `{"a":"b" "c":"d"}`,
		`[1 2]`, `[1,]`, `{"a":[1,]}`, `{"a":[1 2]}`, `x`, `{"a":"b"}` + "\x00", "{\"a\":\"\xff\"} \xff",
		`{"a":"\`, `{"a":"\u`, `{"a`, `{`, `{"a":1e5`, `{"a":"b"}   `, "\t\r\n{}\n", `{"a":"\uD800A"}`,
		`{"a":"\uDC00\uD800"}`, `{"a":"😀\uD83D"}`, `{"a":"\uD800\\"}`, `{"a":"\uD800\u12"}`,
		`{"a":"\uD800\uZZZZ"}`, `{"a":"x`, `{"a":"x"`, `{"a":"x",`, `{"a":"x","`, `{"a":0}`, `{"a":-1}`,
		`{"a":tr`, `{"a":t`, `{"a":f}`, `{"a":falsey}`, `{"a":"\U0041"}`, "{\"a\":\"\x7f\"}", `{"a":"x"}x`,
		`{"a/b":1}`, `{"a~b":1}`, `{"12":1}`, `{"a.5":true}`, `{"\u00e9":1}`, `{"a":"1","b":2,"c":[}`,
		"{\"a\":\"\xe2", "{\"a\":\"\xe2\x82", "{\"a\":\"\xe2\"}", "{\"a\":\"\xf0\x9f\x98\"}", `{"a":"\u12\n4"}`,
		`{"a":"\u` + "\x01" + `234"}`, `{"a":"\uD800`, `{"a":"\uD800\`, `{"a":"\uD800\uD`, `{"a":"\u0000"}`,
		`{"a":-01}`, `{"a":+1}`, `{"a":.5}`, `{"a":1.5e+}`, `{"a":1E5}`, `{"a":"b"}` + "\v", "\u00a0{}", `{"a":"b"` + "\t\r\n}",
		`{"a":{"b":1}}`, `{"a":[{"b":[}`, `{"a":{"b":"c",}}`, `[]`, `{"a":"b","b":"c","a":"d"}`, `{"":"x"}`,
	}
	// Nesting limit: 10000 containers are allowed, 10001 are not.
	inputs = append(inputs,
		`{"a":`+strings.Repeat("[", 9999)+strings.Repeat("]", 9999)+`}`,
		`{"a":`+strings.Repeat("[", 10000)+strings.Repeat("]", 10000)+`}`,
		strings.Repeat("[", 10000)+strings.Repeat("]", 10000),
		strings.Repeat("[", 10001)+strings.Repeat("]", 10001),
		strings.Repeat("[", 10001))
	for _, in := range inputs {
		var m map[string]string
		err := json.Unmarshal([]byte(in), &m)
		if err != nil {
			m = nil
		}
		fmt.Fprintf(w, "%x\t%s\t%s\n", in, mapText(m), errText(err))
	}
}
