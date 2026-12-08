package main

import (
	"bufio"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/gomaxprocs"
	"z.gfire.dev/gvx/pkg/log"
)

func init() { registerGolden("gomaxprocs", goldenGomaxprocs) }

// gomaxprocsCapture keeps the first line of each warning; tracebacks add a
// stack after it.
type gomaxprocsCapture struct{ msgs []string }

func (c *gomaxprocsCapture) Emit(_ int, level log.Level, _ time.Time, format string, v ...any) {
	if level != log.Warning {
		return
	}
	m := fmt.Sprintf(format, v...)
	if i := strings.Index(m, ":\n"); i >= 0 {
		m = m[:i]
	}
	c.msgs = append(c.msgs, m)
}

// goldenGomaxprocs runs a fixed sequence of SetBase and Add calls with the
// runtime at 4 and writes Base, the runtime value, and the warnings after
// each call. The package state starts at zero, as no other step uses it.
func goldenGomaxprocs(dir string) error {
	old := runtime.GOMAXPROCS(4)
	defer runtime.GOMAXPROCS(old)
	capture := &gomaxprocsCapture{}
	oldTarget := log.Log().Emitter
	log.SetTarget(capture)
	defer log.SetTarget(oldTarget)
	return createText(filepath.Join(dir, "ops.txt"), func(w *bufio.Writer) {
		ops := []struct {
			op string
			n  int
		}{
			{"base", 0}, {"add", 2}, {"add", -1}, {"setbase", 0}, {"setbase", 3}, {"add", 2}, {"add", -5},
			{"setbase", 6}, {"external", 5}, {"add", 1}, {"add", -3}, {"setbase", 1}, {"base", 0},
		}
		for _, o := range ops {
			switch o.op {
			case "add":
				gomaxprocs.Add(o.n)
			case "setbase":
				gomaxprocs.SetBase(o.n)
			case "external":
				runtime.GOMAXPROCS(o.n)
			}
			fmt.Fprintf(w, "%s %d %d %d %q\n", o.op, o.n, gomaxprocs.Base(), runtime.GOMAXPROCS(0), capture.msgs)
			capture.msgs = nil
		}
	})
}
