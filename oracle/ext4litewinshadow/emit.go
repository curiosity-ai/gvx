//go:build ignore

package main

// Emitter for the Windows storage goldens of ext4lite. It runs on Linux
// inside a copy of storage_windows.go (see golden_ext4litewin.go) in which
// every windows.X name reads e4w_X, so the calls reach the scripted fake
// below. Each case prints its script, the host calls in order, and the
// result; tests/Gvx.Tests/Ext4liteWindowsStorageTests.cs replays the script
// against the C# port on any host.

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

var errVolumeInUse = errors.New("ext4lite: the volume file is in use by another sandbox")

type e4w_Handle uintptr

type e4w_NTStatus uint32

func (s e4w_NTStatus) Error() string { return fmt.Sprintf("ntstatus 0x%08x", uint32(s)) }

const (
	e4w_ERROR_INVALID_FUNCTION       = syscall.Errno(1)
	e4w_ERROR_FILE_NOT_FOUND         = syscall.Errno(2)
	e4w_ERROR_PATH_NOT_FOUND         = syscall.Errno(3)
	e4w_ERROR_SHARING_VIOLATION      = syscall.Errno(32)
	e4w_ERROR_LOCK_VIOLATION         = syscall.Errno(33)
	e4w_ERROR_NOT_SUPPORTED          = syscall.Errno(50)
	e4w_ERROR_INVALID_PARAMETER      = syscall.Errno(87)
	e4w_ERROR_DISK_FULL              = syscall.Errno(112)
	e4w_ERROR_FILE_SYSTEM_LIMITATION = syscall.Errno(665)

	e4w_STATUS_SUCCESS       e4w_NTStatus = 0
	e4w_STATUS_NOT_SUPPORTED e4w_NTStatus = 0xC00000BB

	e4w_FileDispositionInfo = 4
	e4w_FileAllocationInfo  = 5
	e4w_FileEndOfFileInfo   = 6

	e4w_FILE_ATTRIBUTE_NORMAL      = 0x80
	e4w_FILE_ATTRIBUTE_SPARSE_FILE = 0x200
	e4w_FSCTL_SET_SPARSE           = 0x0900C4
	e4w_FSCTL_SET_ZERO_DATA        = 0x0980C8
	e4w_LOCKFILE_FAIL_IMMEDIATELY  = 0x1
	e4w_LOCKFILE_EXCLUSIVE_LOCK    = 0x2
	e4w_DELETE                     = 0x00010000
	e4w_OPEN_EXISTING              = 3
)

type e4w_ByHandleFileInformation struct {
	FileAttributes     uint32
	CreationTime       [2]uint32
	LastAccessTime     [2]uint32
	LastWriteTime      [2]uint32
	VolumeSerialNumber uint32
	FileSizeHigh       uint32
	FileSizeLow        uint32
	NumberOfLinks      uint32
	FileIndexHigh      uint32
	FileIndexLow       uint32
}

type e4w_Overlapped struct {
	Internal     uintptr
	InternalHigh uintptr
	Offset       uint32
	OffsetHigh   uint32
	HEvent       e4w_Handle
}

type e4w_SecurityAttributes struct{}

type e4w_IO_STATUS_BLOCK struct {
	Status      e4w_NTStatus
	Information uintptr
}

type e4wInfo struct {
	attrs uint32
	size  int64
	err   int
}

type e4wVol struct {
	status   uint32
	caller   int64
	spu, bps uint32
}

// e4wScript holds the results that the fake returns, call by call. An empty
// queue means success; info and vol repeat their last entry.
type e4wScript struct {
	name   string
	op     string
	off, n int64
	info   []e4wInfo
	vol    []e4wVol
	set    []int
	ioctl  []int
	lock   []int
	unlock []int
	create []int
	close  []int
	write  []int
}

var (
	e4wCur   *e4wScript
	e4wTrace []string
)

func e4wAdd(format string, a ...any) { e4wTrace = append(e4wTrace, fmt.Sprintf(format, a...)) }

func e4wPop(q *[]int) error {
	if len(*q) == 0 {
		return nil
	}
	v := (*q)[0]
	*q = (*q)[1:]
	if v == 0 {
		return nil
	}
	return syscall.Errno(v)
}

func e4w_GetFileInformationByHandle(h e4w_Handle, info *e4w_ByHandleFileInformation) error {
	e4wAdd("info")
	s := e4wCur.info[0]
	if len(e4wCur.info) > 1 {
		e4wCur.info = e4wCur.info[1:]
	}
	if s.err != 0 {
		return syscall.Errno(s.err)
	}
	info.FileAttributes = s.attrs
	info.FileSizeHigh = uint32(s.size >> 32)
	info.FileSizeLow = uint32(s.size)
	return nil
}

func e4w_SetFileInformationByHandle(h e4w_Handle, class uint32, buf *byte, size uint32) error {
	var v int64
	switch size {
	case 1:
		v = int64(*buf)
	case 8:
		v = *(*int64)(unsafe.Pointer(buf))
	}
	e4wAdd("set %d %d %d", class, size, v)
	return e4wPop(&e4wCur.set)
}

func e4w_DeviceIoControl(h e4w_Handle, code uint32, in *byte, inSize uint32, out *byte, outSize uint32, returned *uint32, ov *e4w_Overlapped) error {
	if in != nil {
		p := (*[2]int64)(unsafe.Pointer(in))
		e4wAdd("ioctl %#x %d %d %d", code, inSize, p[0], p[1])
	} else {
		e4wAdd("ioctl %#x %d", code, inSize)
	}
	return e4wPop(&e4wCur.ioctl)
}

func e4w_LockFileEx(h e4w_Handle, flags, reserved, low, high uint32, ol *e4w_Overlapped) error {
	e4wAdd("lock %d %#x %#x", flags, low, high)
	return e4wPop(&e4wCur.lock)
}

func e4w_UnlockFileEx(h e4w_Handle, reserved, low, high uint32, ol *e4w_Overlapped) error {
	e4wAdd("unlock %#x %#x", low, high)
	return e4wPop(&e4wCur.unlock)
}

func e4w_UTF16PtrFromString(s string) (*uint16, error) {
	p := make([]uint16, len(s)+1)
	for i := range s {
		p[i] = uint16(s[i])
	}
	return &p[0], nil
}

func e4w_CreateFile(name *uint16, access, share uint32, sa *e4w_SecurityAttributes, disposition, attrs uint32, template e4w_Handle) (e4w_Handle, error) {
	e4wAdd("create %#x %d %d %#x", access, share, disposition, attrs)
	if err := e4wPop(&e4wCur.create); err != nil {
		return 0, err
	}
	return 7, nil
}

func e4w_CloseHandle(h e4w_Handle) error {
	e4wAdd("close")
	return e4wPop(&e4wCur.close)
}

type e4wProc struct{}

func (e4wProc) Call(a ...uintptr) (uintptr, uintptr, error) {
	e4wAdd("ntqueryvolume %d %d", a[3], a[4])
	v := e4wCur.vol[0]
	if len(e4wCur.vol) > 1 {
		e4wCur.vol = e4wCur.vol[1:]
	}
	if v.status == 0 {
		p := (*[3]int64)(unsafe.Pointer(a[2]))
		p[1] = v.caller
		q := (*[2]uint32)(unsafe.Pointer(a[2] + 24))
		q[0] = v.spu
		q[1] = v.bps
	}
	return uintptr(v.status), 0, nil
}

type e4wDLL struct{}

func (e4wDLL) NewProc(string) e4wProc { return e4wProc{} }

func e4w_NewLazySystemDLL(string) e4wDLL { return e4wDLL{} }

func e4wWriteAt(f *os.File, p []byte, off int64) (int, error) {
	e4wAdd("write %d %d", off, len(p))
	for _, b := range p {
		if b != 0 {
			panic("nonzero write")
		}
	}
	if err := e4wPop(&e4wCur.write); err != nil {
		return 0, &os.PathError{Op: "write", Path: "volume", Err: err}
	}
	return len(p), nil
}

// e4wErr prints an error as a class or as its host codes.
func e4wErr(err error) string {
	if err == nil {
		return "nil"
	}
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		var parts []string
		for _, e := range j.Unwrap() {
			parts = append(parts, e4wErr(e))
		}
		return strings.Join(parts, "+")
	}
	if err == errVolumeInUse {
		return "inuse"
	}
	if err == os.ErrNotExist {
		return "notexist"
	}
	var s e4w_NTStatus
	if errors.As(err, &s) {
		return fmt.Sprintf("s%#x", uint32(s))
	}
	var e syscall.Errno
	if errors.As(err, &e) {
		return fmt.Sprintf("e%d", int(e))
	}
	return "other"
}

func e4wInts(q []int) string {
	if len(q) == 0 {
		return "-"
	}
	s := make([]string, len(q))
	for i, v := range q {
		s[i] = fmt.Sprint(v)
	}
	return strings.Join(s, ",")
}

func (s *e4wScript) line() string {
	info := "-"
	if len(s.info) > 0 {
		var p []string
		for _, v := range s.info {
			p = append(p, fmt.Sprintf("%d:%d:%d", v.attrs, v.size, v.err))
		}
		info = strings.Join(p, ",")
	}
	vol := "-"
	if len(s.vol) > 0 {
		var p []string
		for _, v := range s.vol {
			p = append(p, fmt.Sprintf("%d:%d:%d:%d", v.status, v.caller, v.spu, v.bps))
		}
		vol = strings.Join(p, ",")
	}
	return fmt.Sprintf("case %s %s off=%d n=%d info=%s vol=%s set=%s ioctl=%s lock=%s unlock=%s create=%s close=%s write=%s",
		s.name, s.op, s.off, s.n, info, vol, e4wInts(s.set), e4wInts(s.ioctl), e4wInts(s.lock), e4wInts(s.unlock),
		e4wInts(s.create), e4wInts(s.close), e4wInts(s.write))
}

const (
	kib = 1 << 10
	mib = 1 << 20
)

func e4wCases() []*e4wScript {
	dense := func(size int64) []e4wInfo { return []e4wInfo{{0x20, size, 0}} }
	sparse := func(size int64) []e4wInfo { return []e4wInfo{{0x220, size, 0}} }
	room := []e4wVol{{0, 1 << 30, 8, 512}}
	viol := []int{33, 33, 33, 33, 33, 33, 33, 33, 33, 33}
	return []*e4wScript{
		{name: "grow-ok", op: "grow", off: mib, n: 4 * mib},
		{name: "grow-alloc-fails", op: "grow", off: 0, n: 16 * mib, set: []int{112}},
		{name: "grow-alloc-unsupported", op: "grow", off: 0, n: 16 * mib, set: []int{50}},
		{name: "grow-eof-fails", op: "grow", off: 0, n: 16 * mib, set: []int{0, 87}},
		{name: "alloc-dense", op: "alloc", off: 0, n: mib, info: dense(8 * mib), vol: room},
		{name: "alloc-dense-past-end", op: "alloc", off: 7 * mib, n: 2 * mib, info: dense(8 * mib), vol: room},
		{name: "alloc-sparse", op: "alloc", off: mib, n: 600 * kib, info: sparse(8 * mib), vol: room},
		{name: "alloc-small", op: "alloc", off: 4096, n: 1000, info: sparse(8 * mib), vol: room},
		{name: "alloc-no-space", op: "alloc", off: 0, n: mib, info: sparse(8 * mib), vol: []e4wVol{{0, 255, 8, 512}}},
		{name: "alloc-exact-space", op: "alloc", off: 0, n: 512 * kib, info: sparse(8 * mib), vol: []e4wVol{{0, 128, 8, 512}}},
		{name: "alloc-avail-fails", op: "alloc", off: 0, n: 256 * kib, info: sparse(8 * mib), vol: []e4wVol{{0xC0000022, 0, 0, 0}}},
		{name: "alloc-write-fails", op: "alloc", off: 0, n: mib, info: sparse(8 * mib), vol: room, write: []int{0, 112}},
		{name: "alloc-info-fails", op: "alloc", off: 0, n: mib, info: []e4wInfo{{0, 0, 6}}, vol: room},
		{name: "punch-dense", op: "punch", off: 4096, n: 8192, info: dense(mib)},
		{name: "punch-sparse", op: "punch", off: 4096, n: 8192, info: sparse(mib)},
		{name: "punch-clamped", op: "punch", off: mib - 4096, n: 64 * kib, info: sparse(mib)},
		{name: "punch-past-size", op: "punch", off: mib, n: 4096, info: sparse(mib)},
		{name: "punch-big-file", op: "punch", off: 5 << 30, n: 4096, info: sparse(6 << 30)},
		{name: "punch-set-sparse-fails", op: "punch", off: 0, n: 4096, info: dense(mib), ioctl: []int{1}},
		{name: "punch-zero-fails", op: "punch", off: 0, n: 4096, info: sparse(mib), ioctl: []int{665}},
		{name: "punch-info-fails", op: "punch", off: 0, n: 4096, info: []e4wInfo{{0, 0, 5}}},
		{name: "lock-ok", op: "lock"},
		{name: "lock-retry", op: "lock", lock: []int{33, 33, 0}},
		{name: "lock-busy", op: "lock", lock: viol},
		{name: "lock-error", op: "lock", lock: []int{5}},
		{name: "lockshared-ok", op: "lockshared"},
		{name: "lockshared-busy", op: "lockshared", lock: viol},
		{name: "lockshared-retry-error", op: "lockshared", lock: []int{33, 6}},
		{name: "trylock-busy", op: "trylock", lock: []int{33}},
		{name: "trylock-error", op: "trylock", lock: []int{5}},
		{name: "trylockshared-ok", op: "trylockshared"},
		{name: "trylockshared-busy", op: "trylockshared", lock: []int{33}},
		{name: "unlock-ok", op: "unlock"},
		{name: "unlock-error", op: "unlock", unlock: []int{158}},
		{name: "remove-ok", op: "remove"},
		{name: "remove-set-fails", op: "remove", set: []int{5}},
		{name: "remove-both-fail", op: "remove", set: []int{5}, close: []int{6}},
		{name: "remove-sharing-retry", op: "remove", create: []int{32, 33, 0}},
		{name: "remove-busy", op: "remove", create: []int{32, 32, 32, 32, 32}},
		{name: "remove-missing", op: "remove", create: []int{2}},
		{name: "remove-missing-path", op: "remove", create: []int{3}},
		{name: "remove-denied", op: "remove", create: []int{5}},
		{name: "avail-ok", op: "avail", vol: room},
		{name: "avail-negative", op: "avail", vol: []e4wVol{{0, -5, 8, 512}}},
		{name: "avail-status", op: "avail", vol: []e4wVol{{0xC0000008, 0, 0, 0}}},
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
	for _, c := range e4wCases() {
		fmt.Fprintln(w, c.line())
		e4wCur = c
		e4wTrace = nil
		var res string
		switch c.op {
		case "grow":
			res = "err=" + e4wErr(osNativeGrow(nil, c.off, c.n))
		case "alloc":
			res = "err=" + e4wErr(osNativeAllocateRange(nil, c.off, c.n))
		case "punch":
			lo, length, err := osNativePunch(nil, c.off, c.n)
			res = fmt.Sprintf("lo=%d len=%d err=%s", lo, length, e4wErr(err))
		case "lock":
			res = "err=" + e4wErr(lockFile(nil))
		case "lockshared":
			res = "err=" + e4wErr(lockFileShared(nil))
		case "trylock":
			res = "err=" + e4wErr(tryLockExclusive(nil))
		case "trylockshared":
			res = "err=" + e4wErr(tryLockShared(nil))
		case "unlock":
			res = "err=" + e4wErr(unlockFile(nil))
		case "remove":
			res = "err=" + e4wErr(removeVolumeFile("vol"))
		case "avail":
			a, err := availBytes(nil)
			res = fmt.Sprintf("avail=%d err=%s", a, e4wErr(err))
		}
		tr := strings.Join(e4wTrace, ";")
		if tr == "" {
			tr = "-"
		}
		fmt.Fprintf(w, "trace %s\n", tr)
		fmt.Fprintf(w, "result %s\n", res)
	}
	errs := []error{nil, e4w_ERROR_INVALID_FUNCTION, e4w_ERROR_ACCESS_DENIED, e4w_ERROR_LOCK_VIOLATION, e4w_ERROR_NOT_SUPPORTED,
		e4w_ERROR_INVALID_PARAMETER, e4w_ERROR_DISK_FULL, e4w_ERROR_FILE_SYSTEM_LIMITATION, e4w_STATUS_NOT_SUPPORTED}
	for _, e := range errs {
		fmt.Fprintf(w, "class %s native=%t punch=%t\n", e4wErr(e), nativeUnsupported(e), punchUnsupported(e))
	}
}

const e4w_ERROR_ACCESS_DENIED = syscall.Errno(5)

// The package names that storage_windows.go uses from other files.
type storageTier int32

const (
	tierWindows storageTier = 1
	blockSize               = 4096
)
