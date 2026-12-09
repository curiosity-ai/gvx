//go:build ignore

package main

// Emitter for the log_windows.go shadow build of internal/gvxshim
// (oracle/golden_gvxshim.go, winlog.txt). openLog, the only host call, is
// dropped; the sink serves a Unix socket listener in place of the protected
// named pipe, so the scenario runs on Linux. It drives the reader rules:
// writes go to diagnostics.log without a reader, to the one reader that
// holds the connection, back to diagnostics.log when the reader stalls
// past the write deadline, leaves, or sends a byte, and fail after Close.
// tests/Gvx.Tests/GvxshimWinLogGoldenTests.cs replays it with WinLogSink.

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"
)

func main() {
	var lines []string
	emit := func(format string, a ...any) { lines = append(lines, fmt.Sprintf(format, a...)) }
	dir, err := os.MkdirTemp("", "gvxshimwinlog")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "log.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		panic(err)
	}
	diagPath := filepath.Join(dir, "diagnostics.log")
	diag, err := os.OpenFile(diagPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		panic(err)
	}
	s := &windowsLogSink{listener: ln, diagnostics: diag, timeout: 200 * time.Millisecond, done: make(chan struct{}), abandoned: make(chan struct{})}
	go s.accept()
	connected := func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.connection != nil
	}
	waitFor := func(want bool) {
		for connected() != want {
			time.Sleep(time.Millisecond)
		}
	}
	dial := func() net.Conn {
		c, err := net.Dial("unix", sock)
		if err != nil {
			panic(err)
		}
		return c
	}

	n, err := s.Write([]byte("first\n"))
	emit("write unconnected %d %v", n, err)

	c1 := dial()
	waitFor(true)
	n, err = s.Write([]byte("to reader\n"))
	buf := make([]byte, 10)
	_, rerr := io.ReadFull(c1, buf)
	emit("write connected %d %v %v %q", n, err, rerr, buf)

	c2 := dial()
	_, err = c2.Read(make([]byte, 1))
	emit("second reader eof %t", err == io.EOF)
	c2.Close()

	big := bytes.Repeat([]byte("x"), 8<<20)
	n, err = s.Write(big)
	emit("write stalled %d %v connected=%t", n, err, connected())
	_, err = io.Copy(io.Discard, c1)
	emit("stalled reader drained %v", err)
	c1.Close()

	c3 := dial()
	waitFor(true)
	c3.Close()
	waitFor(false)
	n, err = s.Write([]byte("after reader\n"))
	emit("write after reader %d %v", n, err)

	c4 := dial()
	waitFor(true)
	_, err = c4.Write([]byte{1})
	waitFor(false)
	_, rerr = c4.Read(make([]byte, 1))
	emit("unexpected byte %v eof=%t", err, rerr == io.EOF)
	c4.Close()

	emit("close %v", s.Close())
	emit("close again %v", s.Close())
	n, err = s.Write([]byte("closed\n"))
	emit("write closed %d %v", n, err)
	_, err = net.Dial("unix", sock)
	emit("dial closed %t", err != nil)

	b, err := os.ReadFile(diagPath)
	if err != nil {
		panic(err)
	}
	emit("diagnostics %d %q %q", len(b), b[:6], b[len(b)-13:])

	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	for _, l := range lines {
		fmt.Fprintln(w, l)
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
