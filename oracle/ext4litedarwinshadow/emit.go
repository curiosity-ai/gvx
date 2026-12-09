//go:build ignore

package main

// Emitter for the macOS storage goldens of ext4lite. It runs inside a copy of
// storage_darwin.go (see golden_ext4litedarwin.go) whose host calls reach the
// scripted fake below. Each case prints its script, the host calls in order,
// and the result, so tests/Gvx.Tests/Ext4liteDarwinStorageTests.cs replays
// the script against the C# port without a Mac.

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"

	"z.gfire.dev/gvx/internal/xsys/unix"
)

const (
	e4dFPreallocate    = 42
	e4dFAllocateContig = 0x2
	e4dFAllocateAll    = 0x4
	e4dFPeofPosmode    = 3
)

// e4dFstore mirrors the Darwin fstore_t.
type e4dFstore struct {
	Flags      uint32
	Posmode    int32
	Offset     int64
	Length     int64
	Bytesalloc int64
}

type e4dStat struct {
	size, blocks int64
	errno        int
}

// e4dScript holds the results that the fake returns, call by call. An empty
// queue means success (fstat then reports the last size).
type e4dScript struct {
	name     string
	op       string
	off, n   int64
	page     int64
	avail    uint64
	availErr int
	fstat    []e4dStat
	fcntl    []int
	ftrunc   []int
	falloc   []int
	write    []int
}

var (
	e4dCur   *e4dScript
	e4dTrace []string
)

func e4dPop(q *[]int) syscall.Errno {
	if len(*q) == 0 {
		return 0
	}
	v := (*q)[0]
	*q = (*q)[1:]
	return syscall.Errno(v)
}

func e4dErr(e syscall.Errno) error {
	if e == 0 {
		return nil
	}
	return e
}

func e4dFstat(fd int, st *unix.Stat_t) error {
	e4dTrace = append(e4dTrace, "fstat")
	s := e4dCur.fstat[0]
	if len(e4dCur.fstat) > 1 {
		e4dCur.fstat = e4dCur.fstat[1:]
	}
	if s.errno != 0 {
		return syscall.Errno(s.errno)
	}
	st.Size = s.size
	st.Blocks = s.blocks
	return nil
}

func e4dFtruncate(fd int, size int64) error {
	e4dTrace = append(e4dTrace, fmt.Sprintf("ftruncate %d", size))
	return e4dErr(e4dPop(&e4dCur.ftrunc))
}

func e4dFallocate(fd int, mode uint32, off, length int64) error {
	e4dTrace = append(e4dTrace, fmt.Sprintf("fallocate %d %d %d", mode, off, length))
	return e4dErr(e4dPop(&e4dCur.falloc))
}

func e4dPagesize() int { return int(e4dCur.page) }

func e4dWriteAt(f *os.File, p []byte, off int64) (int, error) {
	e4dTrace = append(e4dTrace, fmt.Sprintf("write %d %d", off, len(p)))
	for _, b := range p {
		if b != 0 {
			panic("nonzero write")
		}
	}
	if e := e4dPop(&e4dCur.write); e != 0 {
		return 0, &os.PathError{Op: "write", Path: "volume", Err: e}
	}
	return len(p), nil
}

func e4dFcntl(fd, cmd, arg uintptr) (uintptr, uintptr, syscall.Errno) {
	fs := (*e4dFstore)(unsafe.Pointer(arg))
	e4dTrace = append(e4dTrace, fmt.Sprintf("fcntl %d %d %d %d %d", cmd, fs.Flags, fs.Posmode, fs.Offset, fs.Length))
	return 0, 0, e4dPop(&e4dCur.fcntl)
}

func availBytes(f *os.File) (uint64, error) {
	e4dTrace = append(e4dTrace, "avail")
	if e4dCur.availErr != 0 {
		return 0, syscall.Errno(e4dCur.availErr)
	}
	return e4dCur.avail, nil
}

func e4dErrno(err error) int {
	if err == nil {
		return 0
	}
	var e syscall.Errno
	if errors.As(err, &e) {
		return int(e)
	}
	return -1
}

func e4dInts(q []int) string {
	if len(q) == 0 {
		return "-"
	}
	s := make([]string, len(q))
	for i, v := range q {
		s[i] = fmt.Sprint(v)
	}
	return strings.Join(s, ",")
}

func (s *e4dScript) line() string {
	fst := "-"
	if len(s.fstat) > 0 {
		parts := make([]string, len(s.fstat))
		for i, v := range s.fstat {
			parts[i] = fmt.Sprintf("%d:%d:%d", v.size, v.blocks, v.errno)
		}
		fst = strings.Join(parts, ",")
	}
	return fmt.Sprintf("case %s %s off=%d n=%d page=%d avail=%d:%d fstat=%s fcntl=%s ftruncate=%s fallocate=%s write=%s",
		s.name, s.op, s.off, s.n, s.page, s.avail, s.availErr, fst, e4dInts(s.fcntl), e4dInts(s.ftrunc), e4dInts(s.falloc), e4dInts(s.write))
}

const (
	kib = 1 << 10
	mib = 1 << 20
)

func e4dCases() []*e4dScript {
	big := uint64(1) << 40
	st := func(size, blocks int64) []e4dStat { return []e4dStat{{size, blocks, 0}} }
	return []*e4dScript{
		{name: "grow-ok", op: "grow", off: mib, n: 4 * mib, page: 16 * kib},
		{name: "grow-contig-fails", op: "grow", off: 0, n: 16 * mib, page: 16 * kib, fcntl: []int{28, 0}},
		{name: "grow-both-fail", op: "grow", off: 0, n: 16 * mib, page: 16 * kib, fcntl: []int{28, 28}},
		{name: "grow-notsup", op: "grow", off: 0, n: 16 * mib, page: 16 * kib, fcntl: []int{45, 45}},
		{name: "grow-einval", op: "grow", off: 4 * mib, n: mib, page: 16 * kib, fcntl: []int{22, 22}},
		{name: "grow-fcntl-eintr", op: "grow", off: 0, n: mib, page: 16 * kib, fcntl: []int{4, 0}},
		{name: "grow-ftruncate-eintr", op: "grow", off: 0, n: mib, page: 16 * kib, ftrunc: []int{4, 4, 0}},
		{name: "grow-ftruncate-eio", op: "grow", off: 0, n: mib, page: 16 * kib, ftrunc: []int{5}},
		{name: "alloc-dense", op: "alloc", off: 0, n: mib, page: 16 * kib, avail: big, fstat: st(8*mib, 8*mib/512)},
		{name: "alloc-dense-overblocked", op: "alloc", off: 4 * mib, n: 4 * mib, page: 16 * kib, avail: big, fstat: st(8*mib, 9*mib/512)},
		{name: "alloc-past-end", op: "alloc", off: 7 * mib, n: 2 * mib, page: 16 * kib, avail: big, fstat: st(8*mib, 8*mib/512)},
		{name: "alloc-sparse", op: "alloc", off: mib, n: mib, page: 16 * kib, avail: big, fstat: st(8*mib, 2*mib/512)},
		{name: "alloc-sparse-small", op: "alloc", off: 4096, n: 1000, page: 16 * kib, avail: big, fstat: st(8*mib, 0)},
		{name: "alloc-sparse-odd", op: "alloc", off: 0, n: 300 * kib, page: 16 * kib, avail: big, fstat: st(8*mib, 0)},
		{name: "alloc-no-space", op: "alloc", off: 0, n: mib, page: 16 * kib, avail: mib - 1, fstat: st(8*mib, 0)},
		{name: "alloc-exact-space", op: "alloc", off: 0, n: 512 * kib, page: 16 * kib, avail: 512 * kib, fstat: st(8*mib, 0)},
		{name: "alloc-avail-fails", op: "alloc", off: 0, n: 512 * kib, page: 16 * kib, availErr: 5, fstat: st(8*mib, 0)},
		{name: "alloc-write-fails", op: "alloc", off: 0, n: mib, page: 16 * kib, avail: big, fstat: st(8*mib, 0), write: []int{0, 28}},
		{name: "alloc-fstat-eintr", op: "alloc", off: 0, n: mib, page: 16 * kib, avail: big, fstat: []e4dStat{{0, 0, 4}, {8 * mib, 8 * mib / 512, 0}}},
		{name: "alloc-fstat-fails", op: "alloc", off: 0, n: mib, page: 16 * kib, avail: big, fstat: []e4dStat{{0, 0, 9}}},
		{name: "punch-4k-page", op: "punch", off: 4096, n: 64 * kib, page: 4 * kib, fstat: st(mib, 0)},
		{name: "punch-16k-page", op: "punch", off: 16 * kib, n: 64 * kib, page: 16 * kib, fstat: st(mib, 0)},
		{name: "punch-64k-page", op: "punch", off: 16 * kib, n: 256 * kib, page: 64 * kib, fstat: st(mib, 0)},
		{name: "punch-past-size", op: "punch", off: mib, n: 64 * kib, page: 16 * kib, fstat: st(mib, 0)},
		{name: "punch-clamped", op: "punch", off: 960 * kib, n: mib, page: 16 * kib, fstat: st(mib+4096, 0)},
		{name: "punch-too-small", op: "punch", off: 1000, n: 20000, page: 16 * kib, fstat: st(mib, 0)},
		{name: "punch-one-block", op: "punch", off: 16 * kib, n: 4096, page: 16 * kib, fstat: st(mib, 0)},
		{name: "punch-eintr", op: "punch", off: 0, n: 32 * kib, page: 16 * kib, fstat: st(mib, 0), falloc: []int{4, 0}},
		{name: "punch-notsup", op: "punch", off: 0, n: 32 * kib, page: 16 * kib, fstat: st(mib, 0), falloc: []int{45}},
		{name: "punch-fstat-fails", op: "punch", off: 0, n: 32 * kib, page: 16 * kib, fstat: []e4dStat{{0, 0, 5}}},
		{name: "gran-4k", op: "gran", page: 4 * kib},
		{name: "gran-16k", op: "gran", page: 16 * kib},
		{name: "gran-64k", op: "gran", page: 64 * kib},
	}
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	defer w.Flush()
	for _, c := range e4dCases() {
		fmt.Fprintln(w, c.line())
		e4dCur = c
		e4dTrace = nil
		var res string
		switch c.op {
		case "grow":
			res = fmt.Sprintf("err=%d", e4dErrno(osNativeGrow(nil, c.off, c.n)))
		case "alloc":
			res = fmt.Sprintf("err=%d", e4dErrno(osNativeAllocateRange(nil, c.off, c.n)))
		case "punch":
			lo, length, err := osNativePunch(nil, c.off, c.n)
			res = fmt.Sprintf("lo=%d len=%d err=%d", lo, length, e4dErrno(err))
		case "gran":
			res = fmt.Sprintf("gran=%d", platformPunchGranularity())
		}
		tr := strings.Join(e4dTrace, ";")
		if tr == "" {
			tr = "-"
		}
		fmt.Fprintf(w, "trace %s\n", tr)
		fmt.Fprintf(w, "result %s\n", res)
	}
	// The error classes, with Darwin errno values.
	for _, e := range []int{0, 4, 5, 9, 22, 28, 45, 78, 102} {
		fmt.Fprintf(w, "class %d native=%t punch=%t\n", e, nativeUnsupported(e4dErr(syscall.Errno(e))), punchUnsupported(e4dErr(syscall.Errno(e))))
	}
}
