//go:build ignore

package main

// Emitter of the gvxhost golden step for pkg/gvx/tty_windows.go. The shadow
// replaces "windows." with "fwin_", so the console calls reach the scripted
// consoles below; the step generates the fwin_ constants from
// golang.org/x/sys/windows. Each stream is an *os.File over /dev/null whose
// descriptor keys a fake console. See tests/Gvx.Tests/GvxHostShadowTests.cs.
//
//	setup <label> console=<bool> mode=<x> rect=<l>,<t>,<r>,<b> infoerr=<bool> setfail=<bool>
//	case <name> in=<label> out=<label>
//	isterm <in> <out> calls=<...>
//	path <q> calls=<...>
//	size <rows> <cols> <ok> calls=<...>
//	raw <active> calls=<...>
//	state <label> mode=<x>
//	restore calls=<...>
//	watch calls=<...>

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
)

type fwin_Handle uintptr

type fwin_Coord struct {
	X int16
	Y int16
}

type fwin_SmallRect struct {
	Left   int16
	Top    int16
	Right  int16
	Bottom int16
}

type fwin_ConsoleScreenBufferInfo struct {
	Size              fwin_Coord
	CursorPosition    fwin_Coord
	Attributes        uint16
	Window            fwin_SmallRect
	MaximumWindowSize fwin_Coord
}

type fakeConsole struct {
	label   string
	console bool
	mode    uint32
	rect    fwin_SmallRect
	infoErr bool
	setFail bool
}

var (
	fakes = map[fwin_Handle]*fakeConsole{}
	calls []string
)

func fakeOf(h fwin_Handle) *fakeConsole {
	c, ok := fakes[h]
	if !ok {
		panic(fmt.Sprintf("no fake for handle %d", h))
	}
	return c
}

// errInvalidHandle is ERROR_INVALID_HANDLE, which a pipe gives.
var errInvalidHandle = syscall.Errno(6)

func fwin_GetConsoleMode(h fwin_Handle, mode *uint32) error {
	c := fakeOf(h)
	calls = append(calls, "getmode("+c.label+")")
	if !c.console {
		return errInvalidHandle
	}
	*mode = c.mode
	return nil
}

func fwin_SetConsoleMode(h fwin_Handle, mode uint32) error {
	c := fakeOf(h)
	calls = append(calls, fmt.Sprintf("setmode(%s,%#x)", c.label, mode))
	if !c.console {
		return errInvalidHandle
	}
	if c.setFail {
		return syscall.Errno(87)
	}
	c.mode = mode
	return nil
}

func fwin_GetConsoleScreenBufferInfo(h fwin_Handle, info *fwin_ConsoleScreenBufferInfo) error {
	c := fakeOf(h)
	calls = append(calls, "getinfo("+c.label+")")
	if !c.console || c.infoErr {
		return errInvalidHandle
	}
	*info = fwin_ConsoleScreenBufferInfo{Size: fwin_Coord{X: 9999, Y: 9999}, Window: c.rect}
	return nil
}

type consoleSpec struct {
	label            string
	console          bool
	mode             uint32
	rect             fwin_SmallRect
	infoErr, setFail bool
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	specs := []consoleSpec{
		{label: "conin", console: true, mode: 0x1f7, rect: fwin_SmallRect{0, 0, 119, 29}},
		{label: "conout", console: true, mode: 0x3, rect: fwin_SmallRect{0, 100, 79, 124}},
		{label: "pipe"},
		{label: "stuckout", console: true, mode: 0x3, rect: fwin_SmallRect{0, 0, 9, 4}, setFail: true},
		{label: "stuckin", console: true, mode: 0x7, rect: fwin_SmallRect{0, 0, 9, 4}, setFail: true},
		{label: "noinfo", console: true, mode: 0x207, infoErr: true},
		{label: "inverted", console: true, mode: 0x7, rect: fwin_SmallRect{50, 10, 10, 5}},
		{label: "wrap", console: true, mode: 0x7, rect: fwin_SmallRect{-32768, -32768, 32767, 32767}},
		{label: "huge", console: true, mode: 0x7, rect: fwin_SmallRect{-20000, 0, 20000, 0}},
	}
	files := map[string]*os.File{}
	for _, s := range specs {
		fd, err := os.Open("/dev/null")
		if err != nil {
			panic(err)
		}
		files[s.label] = fd
		fakes[fwin_Handle(fd.Fd())] = &fakeConsole{label: s.label, console: s.console, mode: s.mode, rect: s.rect, infoErr: s.infoErr, setFail: s.setFail}
		fmt.Fprintf(w, "setup %s console=%t mode=%#x rect=%d,%d,%d,%d infoerr=%t setfail=%t\n",
			s.label, s.console, s.mode, s.rect.Left, s.rect.Top, s.rect.Right, s.rect.Bottom, s.infoErr, s.setFail)
	}
	stream := func(label string) any {
		switch label {
		case "reader":
			return strings.NewReader("x")
		case "nilfile":
			return (*os.File)(nil)
		case "none":
			return nil
		}
		return files[label]
	}
	reader := func(label string) io.Reader {
		if s, ok := stream(label).(io.Reader); ok {
			return s
		}
		return nil
	}
	writer := func(label string) io.Writer {
		if s, ok := stream(label).(io.Writer); ok {
			return s
		}
		return nil
	}
	modeOf := func(label string) string {
		if fi, ok := stream(label).(*os.File); ok && fi != nil {
			return fmt.Sprintf("state %s mode=%#x", label, fakes[fwin_Handle(fi.Fd())].mode)
		}
		return ""
	}
	cases := [][3]string{
		{"normal", "conin", "conout"},
		{"outsetfail", "conin", "stuckout"},
		{"insetfail", "stuckin", "conout"},
		{"pipein", "pipe", "conout"},
		{"pipeout", "conin", "pipe"},
		{"noinfo", "conin", "noinfo"},
		{"inverted", "inverted", "pipe"},
		{"wrap", "wrap", "huge"},
		{"nonfile", "reader", "nilfile"},
		{"none", "conin", "none"},
	}
	for _, c := range cases {
		in, out := reader(c[1]), writer(c[2])
		fmt.Fprintf(w, "case %s in=%s out=%s\n", c[0], c[1], c[2])
		calls = nil
		fmt.Fprintf(w, "isterm %t %t calls=%s\n", isHostTerminal(stream(c[1])), isHostTerminal(stream(c[2])), strings.Join(calls, ","))
		calls = nil
		fmt.Fprintf(w, "path %q calls=%s\n", hostTerminalPath(in, out), strings.Join(calls, ","))
		calls = nil
		rows, cols, ok := hostTerminalSize(in, out)
		fmt.Fprintf(w, "size %d %d %t calls=%s\n", rows, cols, ok, strings.Join(calls, ","))
		calls = nil
		restore, active := enterHostRawMode(in, out)
		fmt.Fprintf(w, "raw %t calls=%s\n", active, strings.Join(calls, ","))
		for _, l := range []string{c[1], c[2]} {
			if s := modeOf(l); s != "" {
				fmt.Fprintln(w, s)
			}
		}
		calls = nil
		restore()
		fmt.Fprintf(w, "restore calls=%s\n", strings.Join(calls, ","))
		for _, l := range []string{c[1], c[2]} {
			if s := modeOf(l); s != "" {
				fmt.Fprintln(w, s)
			}
		}
		calls = nil
		stop := watchHostWinch(context.Background(), in, out, func(uint16, uint16) {})
		stop()
		fmt.Fprintf(w, "watch calls=%s\n", strings.Join(calls, ","))
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
