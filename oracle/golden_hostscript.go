package main

// A small script interpreter for the host I/O packages (pkg/fd, pkg/rawfile,
// pkg/memutil, pkg/fdnotifier, pkg/fsutil, pkg/fdchannel). Their behavior is
// host behavior, so the golden data records the observable results of fixed
// operation sequences on real pipes, socketpairs, temporary files, and memfds.
// tests/Gvx.Tests/HostScript.cs runs the same scripts against the C# port on
// the test host and compares every result line.
//
// Each output line is "<op> <args...> | <result>". Descriptors live in named
// slots, so no host-specific number reaches the golden file. Errors print as
// the decimal Linux errno, "EOF" for io.EOF, or "0" for nil.

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"z.gfire.dev/gvx/pkg/fd"
)

// hostOp runs one script operation and returns its result text.
type hostOp func(s *hostState, args []string) string

// hostOps holds the operations of every host package. Each golden_<pkg>.go
// file adds its own from init.
var hostOps = map[string]hostOp{}

type hostState struct {
	dir   string
	fds   map[string]*fd.FD
	extra map[string]any
}

func newHostState() *hostState {
	dir, err := os.MkdirTemp("", "gvx-oracle-host-")
	if err != nil {
		panic(err)
	}
	return &hostState{dir: dir, fds: map[string]*fd.FD{}, extra: map[string]any{}}
}

func (s *hostState) close() {
	names := make([]string, 0, len(s.fds))
	for n := range s.fds {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		s.fds[n].Close()
	}
	for _, v := range s.extra {
		if c, ok := v.(interface{ hostCleanup() }); ok {
			c.hostCleanup()
		}
	}
	os.RemoveAll(s.dir)
}

func (s *hostState) fd(name string) *fd.FD {
	f, ok := s.fds[name]
	if !ok {
		// An empty slot acts as a closed descriptor.
		return fd.New(-1)
	}
	return f
}

func (s *hostState) raw(name string) int { return s.fd(name).FD() }

func (s *hostState) put(name string, fdv int) {
	if old, ok := s.fds[name]; ok {
		old.Close()
	}
	s.fds[name] = fd.New(fdv)
}

// hostErr formats an error as described in the file comment.
func hostErr(err error) string {
	if err == nil {
		return "0"
	}
	if err == io.EOF {
		return "EOF"
	}
	var e syscall.Errno
	if errors.As(err, &e) {
		return strconv.Itoa(int(e))
	}
	return "error: " + err.Error()
}

// hostPattern returns n deterministic bytes; HostScript.Pattern matches it.
func hostPattern(n int, seed int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(seed*131 + i*7 + i>>8)
	}
	return b
}

// hostDigest returns the first 8 bytes of the SHA-256 of b in hex.
func hostDigest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:8])
}

func hostAtoi(s string) int {
	if strings.HasPrefix(s, "0x") {
		v, err := strconv.ParseInt(s[2:], 16, 64)
		if err != nil {
			panic(err)
		}
		return int(v)
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		panic(err)
	}
	return v
}

// runHostScript runs script and writes one result line per operation.
func runHostScript(path, script string) error {
	return createText(path, func(w *bufio.Writer) {
		s := newHostState()
		defer func() { s.close() }()
		for _, line := range strings.Split(script, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			f := strings.Fields(line)
			if f[0] == "reset" {
				s.close()
				s = newHostState()
				fmt.Fprintf(w, "reset | 0\n")
				continue
			}
			op, ok := hostOps[f[0]]
			if !ok {
				panic("unknown host op " + f[0])
			}
			fmt.Fprintf(w, "%s | %s\n", strings.Join(f, " "), op(s, f[1:]))
		}
	})
}

func init() {
	hostOps["pipe"] = func(s *hostState, a []string) string {
		flags := syscall.O_CLOEXEC
		if len(a) > 2 && a[2] == "nb" {
			flags |= syscall.O_NONBLOCK
		}
		var p [2]int
		if err := syscall.Pipe2(p[:], flags); err != nil {
			return hostErr(err)
		}
		s.put(a[0], p[0])
		s.put(a[1], p[1])
		return "0"
	}
	hostOps["spair"] = func(s *hostState, a []string) string {
		typ := map[string]int{"stream": syscall.SOCK_STREAM, "dgram": syscall.SOCK_DGRAM, "seqpacket": syscall.SOCK_SEQPACKET}[a[2]]
		typ |= syscall.SOCK_CLOEXEC
		if len(a) > 3 && a[3] == "nb" {
			typ |= syscall.SOCK_NONBLOCK
		}
		p, err := syscall.Socketpair(syscall.AF_UNIX, typ, 0)
		if err != nil {
			return hostErr(err)
		}
		s.put(a[0], p[0])
		s.put(a[1], p[1])
		return "0"
	}
	hostOps["setnb"] = func(s *hostState, a []string) string {
		return hostErr(syscall.SetNonblock(s.raw(a[0]), true))
	}
	hostOps["shutdown"] = func(s *hostState, a []string) string {
		how := map[string]int{"rd": syscall.SHUT_RD, "wr": syscall.SHUT_WR, "rdwr": syscall.SHUT_RDWR}[a[1]]
		return hostErr(syscall.Shutdown(s.raw(a[0]), how))
	}
	// mkfile <name> <seed> <len> creates a file in the scratch directory.
	hostOps["mkfile"] = func(s *hostState, a []string) string {
		return hostErr(os.WriteFile(filepath.Join(s.dir, a[0]), hostPattern(hostAtoi(a[2]), hostAtoi(a[1])), 0o644))
	}
	hostOps["mkdir"] = func(s *hostState, a []string) string {
		return hostErr(os.Mkdir(filepath.Join(s.dir, a[0]), 0o755))
	}
	// exists <name> reports whether a scratch path exists.
	hostOps["exists"] = func(s *hostState, a []string) string {
		_, err := os.Lstat(filepath.Join(s.dir, a[0]))
		return strconv.FormatBool(err == nil)
	}
}
