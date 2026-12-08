//go:build ignore

// The emit_*.go files are not part of the oracle build. oracle/golden_cpuid.go
// copies them next to the sources of .references/pkg/cpuid into a temporary
// main package, so they reach the unexported helpers of the package.

package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/log"
)

// cpuinfoPath replaces the literal "/proc/cpuinfo" in the copied sources.
var cpuinfoPath = "/proc/cpuinfo"

// logCapture records the formatted messages that the package logs.
type logCapture struct{ msgs []string }

func (c *logCapture) Emit(_ int, level log.Level, _ time.Time, format string, v ...any) {
	c.msgs = append(c.msgs, fmt.Sprintf("%v %s", level, fmt.Sprintf(format, v...)))
}

var captured = &logCapture{}

// takeLogs returns and clears the captured messages.
func takeLogs() []string {
	m := captured.msgs
	captured.msgs = nil
	return m
}

var out *bufio.Writer

func emit(format string, v ...any) {
	fmt.Fprintf(out, format, v...)
	out.WriteByte('\n')
}

// emitLogs writes one "log" line per captured message.
func emitLogs() {
	for _, m := range takeLogs() {
		emit("log %q", m)
	}
}

// pickRuns is how often pick repeats an operation at least, to check that
// the preferred outcome is unique. pickMaxRuns bounds the search for it: some
// outcomes need a rare map order, and a fixed 200 runs missed them now and
// then, which made gen.sh flaky.
const (
	pickRuns    = 200
	pickMaxRuns = 200000
)

// pick runs op repeatedly. Some operations iterate a Go map whose order
// changes the result (see docs/port/divergences.md). op reports whether its
// result is the outcome that the C# port reproduces. pick returns that
// outcome and fails if it never shows or if it is not unique.
func pick(what string, op func() (string, bool)) string {
	var want string
	found := false
	for i := 0; i < pickMaxRuns && (i < pickRuns || !found); i++ {
		s, ok := op()
		if !ok {
			continue
		}
		if found && s != want {
			panic(fmt.Sprintf("%s: preferred outcome is not unique:\n%s\n%s", what, want, s))
		}
		want, found = s, true
	}
	if !found {
		panic(fmt.Sprintf("%s: preferred outcome never showed in %d runs", what, pickMaxRuns))
	}
	return want
}

// catch returns the panic message of fn, or "" when fn returns.
func catch(fn func()) (msg string) {
	defer func() {
		if r := recover(); r != nil {
			msg = fmt.Sprint(r)
		}
	}()
	fn()
	return ""
}

func errString(err error) string {
	if err == nil {
		return "ok"
	}
	return "err " + err.Error()
}

// auxv returns an auxiliary vector with the given tag and value pairs.
func auxv(pairs ...uint64) []byte {
	b := make([]byte, 0, len(pairs)*8)
	for _, p := range pairs {
		b = binary.LittleEndian.AppendUint64(b, p)
	}
	return b
}

// emitReadHWCap writes "auxv" lines for readHWCap over fixed vectors.
func emitReadHWCap(tmp string) {
	r := rand.New(rand.NewPCG(31, 32))
	vecs := [][]byte{
		nil,
		auxv(16, 0x1234, 26, 0x5678, 0, 0),
		auxv(33, 7, 16, 0xff, 6, 4096, 26, 0, 16, 0xee, 0, 0),
		auxv(26, 3, 16, 9, 16, 10),
		append(auxv(16, 1, 26, 2), 1, 2, 3),
		auxv(16, 0, 26, 0),
	}
	for i := 0; i < 20; i++ {
		n := r.IntN(12)
		var pairs []uint64
		for j := 0; j < n; j++ {
			tags := []uint64{16, 26, 0, 6, 33, r.Uint64()}
			pairs = append(pairs, tags[r.IntN(len(tags))], r.Uint64()>>(r.IntN(4)*16))
		}
		vecs = append(vecs, auxv(pairs...))
	}
	p := filepath.Join(tmp, "auxv")
	for _, v := range vecs {
		if err := os.WriteFile(p, v, 0o644); err != nil {
			panic(err)
		}
		c, err := readHWCap(p)
		emit("auxv %x %x %x %s", v, c.hwCap1, c.hwCap2, errString(err))
	}
	c, err := readHWCap(filepath.Join(tmp, "missing"))
	emit("auxvmissing %x %x %s", c.hwCap1, c.hwCap2, strings.ReplaceAll(errString(err), tmp, "TMP"))
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	out = bufio.NewWriter(f)
	log.SetTarget(captured)
	log.SetLevel(log.Debug)
	tmp, err := os.MkdirTemp("", "cpuidgolden")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(tmp)
	emitArch(tmp)
	if err := out.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
