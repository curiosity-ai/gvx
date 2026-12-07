package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/time/rate"
	"z.gfire.dev/gvx/pkg/log"
)

func init() { registerGolden("log", goldenLog) }

// scriptedWriter fails the Next.Write calls whose script entry is true.
type scriptedWriter struct {
	out    bytes.Buffer
	script []bool
	calls  int
}

func (s *scriptedWriter) Write(p []byte) (int, error) {
	fail := s.calls < len(s.script) && s.script[s.calls]
	s.calls++
	if fail {
		return 0, errors.New("scripted failure")
	}
	return s.out.Write(p)
}

var logMessages = []string{
	"", "plain", "tab\there", "line\nbreak", "quote \" and \\ backslash", "<html> & 'amp'",
	"ctl \x00\x01\x08\x0c\x1f\x7f", "unicode é ü 日本 😀", "seps    ", "� replacement",
	"cr\r", "trailing newline\n",
}

// goldenLog drives the pkg/log emitters, Writer, Level JSON methods, and the
// rate limiter behind RateLimitedLogger.
func goldenLog(dir string) error {
	r := rand.New(rand.NewPCG(41, 42))
	return createText(filepath.Join(dir, "vectors.txt"), func(w *bufio.Writer) {
		for l := log.Level(0); l < 5; l++ {
			j, err := l.MarshalJSON()
			fmt.Fprintf(w, "lv %d %x %x %s\n", l, l.String(), j, usermemErr(err))
		}
		for _, in := range []string{"0", "1", "2", "3", `"warning"`, `"info"`, `"debug"`, `"Info"`, `x`, ``} {
			var l log.Level = 7
			err := l.UnmarshalJSON([]byte(in))
			fmt.Fprintf(w, "lu %x %d %s\n", in, l, usermemErr(err))
		}
		zones := []int{0, 3600, -7 * 3600, 5*3600 + 1800, -(3*3600 + 2700)}
		for i := 0; i < 60; i++ {
			lvl := log.Level(r.IntN(4))
			sec := int64(r.IntN(2_000_000_000))
			nsec := int64(r.IntN(1_000_000_000))
			if i%2 == 0 {
				nsec -= nsec % 100
			}
			if i%7 == 0 {
				nsec = 0
			}
			zone := zones[r.IntN(len(zones))]
			ts := time.Unix(sec, nsec).In(time.FixedZone("", zone))
			msg := logMessages[r.IntN(len(logMessages))]
			for _, kind := range []string{"g", "j", "k"} {
				out := &scriptedWriter{}
				wr := &log.Writer{Next: out}
				switch kind {
				case "g":
					log.GoogleEmitter{Writer: wr}.Emit(0, lvl, ts, "%s", msg)
					// The line holds the process id; pin it so reruns match.
					b := bytes.Replace(out.out.Bytes(), []byte(fmt.Sprintf("% 7d ", os.Getpid())), []byte(fmt.Sprintf("% 7d ", 4242)), 1)
					out.out.Reset()
					out.out.Write(b)
				case "j":
					if nsec%100 != 0 || lvl > log.Debug {
						continue
					}
					log.JSONEmitter{Writer: wr}.Emit(0, lvl, ts, "%s", msg)
				case "k":
					if nsec%100 != 0 || lvl > log.Debug {
						continue
					}
					log.K8sJSONEmitter{Writer: wr}.Emit(0, lvl, ts, "%s", msg)
				}
				fmt.Fprintf(w, "%s %d %d %d %d %x %x\n", kind, lvl, sec, nsec, zone, msg, out.out.Bytes())
			}
		}
		chunks := []string{"abc", "abc\n", "", "x\ny", "\n"}
		for i := 0; i < 40; i++ {
			out := &scriptedWriter{}
			for j := 0; j < 30; j++ {
				out.script = append(out.script, r.IntN(4) == 0)
			}
			wr := &log.Writer{Next: out}
			fmt.Fprintf(w, "w %s", scriptString(out.script))
			for j := r.IntN(6) + 1; j > 0; j-- {
				c := chunks[r.IntN(len(chunks))]
				n, err := wr.Write([]byte(c))
				fmt.Fprintf(w, " %x:%d:%t", c, n, err != nil)
			}
			fmt.Fprintf(w, " = %x\n", out.out.Bytes())
		}
		base := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
		for _, every := range []time.Duration{0, -1, 1, time.Millisecond, 333 * time.Microsecond, time.Second, 3 * time.Second} {
			for k := 0; k < 4; k++ {
				lim := rate.NewLimiter(rate.Every(every), 1)
				t := base
				fmt.Fprintf(w, "r %d", every)
				for j := 0; j < 25; j++ {
					var step time.Duration
					switch r.IntN(4) {
					case 0:
						step = time.Duration(r.IntN(2000)) * time.Microsecond
					case 1:
						step = time.Duration(r.IntN(4000)) * time.Millisecond
					case 2:
						step = -time.Duration(r.IntN(1000)) * time.Millisecond
					case 3:
						step = time.Duration(r.IntN(1000))
					}
					t = t.Add(step)
					fmt.Fprintf(w, " %d:%t", t.Sub(base), lim.AllowN(t, 1))
				}
				fmt.Fprintln(w)
			}
		}
	})
}

func scriptString(s []bool) string {
	b := make([]byte, len(s))
	for i, f := range s {
		b[i] = '0'
		if f {
			b[i] = '1'
		}
	}
	return string(b)
}
