//go:build ignore

package main

// Emitter of the gvxhost golden step for pkg/gvx/tty_darwin.go. The shadow
// replaces "unix." with "dunix_", so the terminal calls reach the scripted
// descriptors below; the step generates the dunix_ constants from
// internal/xsys/unix for darwin. Each stream is an *os.File over /dev/null
// whose descriptor keys a fake terminal. See tests/Gvx.Tests/GvxHostShadowTests.cs.
//
//	setup <label> tty=<bool> iflag=<x> oflag=<x> cflag=<x> lflag=<x> cc=<hex> ws=<rows>x<cols> wserr=<bool> path=<q> patherr=<bool> setfail=<bool>
//	case <name> in=<label> out=<label>
//	isterm <in> <out>
//	path <q>
//	size <rows> <cols> <ok>
//	raw <active> calls=<...>
//	state <label> iflag=<x> oflag=<x> cflag=<x> lflag=<x> cc=<hex>
//	restore calls=<...>
//	watch calls=<...>

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

type dunix_Termios struct {
	Iflag     uint64
	Oflag     uint64
	Cflag     uint64
	Lflag     uint64
	Cc        [20]uint8
	Pad_cgo_0 [4]byte
	Ispeed    uint64
	Ospeed    uint64
}

type dunix_Winsize struct {
	Row    uint16
	Col    uint16
	Xpixel uint16
	Ypixel uint16
}

type fakeTerm struct {
	label   string
	tty     bool
	t       dunix_Termios
	ws      dunix_Winsize
	wsErr   bool
	path    string
	pathErr bool
	setFail bool
}

var (
	fakes = map[int]*fakeTerm{}
	calls []string
)

func fakeOf(fd int) *fakeTerm {
	t, ok := fakes[fd]
	if !ok {
		panic(fmt.Sprintf("no fake for fd %d", fd))
	}
	return t
}

func dunix_IoctlGetTermios(fd int, req uint) (*dunix_Termios, error) {
	t := fakeOf(fd)
	calls = append(calls, fmt.Sprintf("getattr(%s,%#x)", t.label, req))
	if req != dunix_TIOCGETA || !t.tty {
		return nil, syscall.ENOTTY
	}
	c := t.t
	return &c, nil
}

func dunix_IoctlSetTermios(fd int, req uint, v *dunix_Termios) error {
	t := fakeOf(fd)
	calls = append(calls, fmt.Sprintf("setattr(%s,%#x)", t.label, req))
	if req != dunix_TIOCSETA || !t.tty {
		return syscall.ENOTTY
	}
	if t.setFail {
		return syscall.EIO
	}
	t.t = *v
	return nil
}

func dunix_IoctlGetWinsize(fd int, req uint) (*dunix_Winsize, error) {
	t := fakeOf(fd)
	calls = append(calls, fmt.Sprintf("getwinsz(%s,%#x)", t.label, req))
	if req != dunix_TIOCGWINSZ || !t.tty || t.wsErr {
		return nil, syscall.ENOTTY
	}
	w := t.ws
	return &w, nil
}

func dunix_Syscall(trap, a1, a2, a3 uintptr) (uintptr, uintptr, syscall.Errno) {
	t := fakeOf(int(a1))
	calls = append(calls, fmt.Sprintf("fcntl(%s,%d)", t.label, a2))
	if trap != dunix_SYS_FCNTL || a2 != dunix_F_GETPATH {
		return 0, 0, syscall.EINVAL
	}
	if t.pathErr {
		return 0, 0, syscall.EBADF
	}
	buf := unsafe.Slice((*byte)(unsafe.Pointer(a3)), dunix_PathMax)
	copy(buf, t.path)
	return 0, 0, 0
}

func dunix_ByteSliceToString(s []byte) string {
	for i, b := range s {
		if b == 0 {
			return string(s[:i])
		}
	}
	return string(s)
}

func termState(t *fakeTerm) string {
	return fmt.Sprintf("iflag=%#x oflag=%#x cflag=%#x lflag=%#x cc=%s", t.t.Iflag, t.t.Oflag, t.t.Cflag, t.t.Lflag, hex.EncodeToString(t.t.Cc[:]))
}

type termSpec struct {
	label                         string
	tty, wsErr, pathErr, setFail  bool
	iflag, oflag, cflag, lflag    uint64
	rows, cols                    uint16
	path                          string
}

func cooked() [20]uint8 {
	var cc [20]uint8
	for i := range cc {
		cc[i] = uint8(i*7 + 3)
	}
	return cc
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	specs := []termSpec{
		{label: "term1", tty: true, iflag: 0xffff00000000ab02, oflag: 0x8000000000000003, cflag: 0x4b00, lflag: 0x200005cb, rows: 24, cols: 80, path: "/nonexistent-gvx/ttys001"},
		{label: "term2", tty: true, iflag: 0x2b02, oflag: 0x3, cflag: 0x4b00, lflag: 0x5cb, rows: 50, cols: 132, path: "/dev/null"},
		{label: "pipe"},
		{label: "flat", tty: true, iflag: 0x2b02, oflag: 0x3, cflag: 0x4b00, lflag: 0x5cb, rows: 0, cols: 80, path: ""},
		{label: "stuck", tty: true, iflag: 0x2b02, oflag: 0x3, cflag: 0x4b00, lflag: 0x5cb, rows: 30, cols: 100, setFail: true, pathErr: true},
		{label: "nows", tty: true, iflag: 0x1, oflag: 0x0, cflag: 0x0, lflag: 0x0, wsErr: true, path: "/nonexistent-gvx/ttys009"},
	}
	files := map[string]*os.File{}
	for _, s := range specs {
		fd, err := os.Open("/dev/null")
		if err != nil {
			panic(err)
		}
		files[s.label] = fd
		t := &fakeTerm{label: s.label, tty: s.tty, wsErr: s.wsErr, path: s.path, pathErr: s.pathErr, setFail: s.setFail}
		t.t = dunix_Termios{Iflag: s.iflag, Oflag: s.oflag, Cflag: s.cflag, Lflag: s.lflag, Cc: cooked(), Ispeed: 38400, Ospeed: 38400}
		t.ws = dunix_Winsize{Row: s.rows, Col: s.cols}
		fakes[int(fd.Fd())] = t
		fmt.Fprintf(w, "setup %s tty=%t %s ws=%dx%d wserr=%t path=%q patherr=%t setfail=%t\n",
			s.label, s.tty, termState(t), s.rows, s.cols, s.wsErr, s.path, s.pathErr, s.setFail)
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
	cases := [][3]string{
		{"normal", "term1", "term2"},
		{"pipein", "pipe", "term2"},
		{"flatsize", "flat", "pipe"},
		{"setfail", "stuck", "term1"},
		{"nopath", "stuck", "flat"},
		{"nonfile", "reader", "nilfile"},
		{"devnull", "term2", "none"},
		{"wserr", "nows", "term1"},
		{"bothpipe", "pipe", "pipe"},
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
		if fi, ok := in.(*os.File); ok && fi != nil {
			fmt.Fprintf(w, "state %s %s\n", c[1], termState(fakes[int(fi.Fd())]))
		}
		calls = nil
		restore()
		fmt.Fprintf(w, "restore calls=%s\n", strings.Join(calls, ","))
		if fi, ok := in.(*os.File); ok && fi != nil {
			fmt.Fprintf(w, "state %s %s\n", c[1], termState(fakes[int(fi.Fd())]))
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
