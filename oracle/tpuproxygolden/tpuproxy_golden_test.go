//go:build ignore

// This file is not part of the oracle build. oracle/golden_tpuproxy.go copies
// it, with the kernel fixture of kernelgolden, into a temporary package, and
// writes shadow copies of pkg/sentry/devices/tpuproxy/{util,accel,vfio}
// beside it whose host calls go through replaceable functions. A scripted
// host answers the proxies' calls; each prints an "  h" line with the
// parameters the proxy passed, with host pointers replaced by their pointees
// and host fds by names. tests/Gvx.Tests/TpuproxyGoldenTests.cs replays it.

package kernelgolden

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unsafe"

	"bufio"

	"golang.org/x/sys/unix"

	"z.gfire.dev/gvx/pkg/abi/gasket"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/devutil"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/rand"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"

	"gvx.oracle/statecanon"
	"gvx.oracle/TPUTMP/tpuproxy/accel"
	"gvx.oracle/TPUTMP/tpuproxy/util"
	"gvx.oracle/TPUTMP/tpuproxy/vfio"
)

// System call numbers of the extra handlers.
const (
	tpSysOpen   = 1000
	tpSysIoctl  = 1001
	tpSysIoctlV = 1002
	tpSysPread  = 1003
	tpSysPwrite = 1004
)

func tpU32(b []byte, off int) uint32 { return binary.LittleEndian.Uint32(b[off:]) }
func tpU64(b []byte, off int) uint64 { return binary.LittleEndian.Uint64(b[off:]) }

// tpOut formats bytes, replacing 8-byte scratch addresses with "[+OFF]".
func tpOut(b []byte, scratch uint64) string {
	var sb strings.Builder
	for i := 0; i < len(b); {
		if i%8 == 0 && i+8 <= len(b) {
			v := tpU64(b, i)
			if v >= scratch && v < scratch+2*hostarch.PageSize {
				fmt.Fprintf(&sb, "[+%d]", v-scratch)
				i += 8
				continue
			}
		}
		fmt.Fprintf(&sb, "%02x", b[i])
		i++
	}
	return sb.String()
}

func tpData(b []byte, scratch uint64) string {
	t := tpOut(b, scratch)
	if len(b) <= 64 {
		return t
	}
	h := fnv.New32a()
	h.Write([]byte(t))
	return fmt.Sprintf("len=%d,fnv=%08x", len(b), h.Sum32())
}

// tpHost is the scripted host.
type tpHost struct {
	mu      sync.Mutex
	names   map[int]string
	opens   map[string]int
	log     []string
	replies []tpReply
	openErr unix.Errno
	scratch uint64
}

type tpReply struct {
	errno   unix.Errno
	ret     int64
	hasRet  bool
	patches []tpPatch
}

type tpPatch struct {
	off  int
	data []byte
}

func (h *tpHost) logf(format string, args ...any) {
	h.log = append(h.log, fmt.Sprintf(format, args...))
}

// fdName names a host fd: a scripted host's own fds by name, negative
// values as numbers, and any other host fd (a sentry eventfd's) as "hostfd".
func (h *tpHost) fdName(fd int64) string {
	if n, ok := h.names[int(fd)]; ok {
		return n
	}
	if fd < 0 {
		return strconv.FormatInt(fd, 10)
	}
	return "hostfd"
}

func (h *tpHost) newFD(base string) int {
	fd, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		panic(err)
	}
	h.opens[base]++
	h.names[fd] = fmt.Sprintf("%s#%d", base, h.opens[base])
	return fd
}

func (h *tpHost) openat(dirfd int, path string, flags int, mode uint32) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.openErr != 0 {
		err := h.openErr
		h.openErr = 0
		h.logf("open %s flags=%#x = %d", path, flags, -int(err))
		return -1, err
	}
	fd := h.newFD(filepath.Base(path))
	h.logf("open %s flags=%#x = %s", path, flags, h.names[fd])
	return fd, nil
}

func (h *tpHost) goferOpenAt(ctx context.Context, name string, flags uint32) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.openErr != 0 {
		err := h.openErr
		h.openErr = 0
		h.logf("gofer open %s flags=%#x = %d", name, flags, -int(err))
		return -1, err
	}
	fd := h.newFD(filepath.Base(name))
	h.logf("gofer open %s flags=%#x = %s", name, flags, h.names[fd])
	return fd, nil
}

func (h *tpHost) close(fd int) error {
	h.mu.Lock()
	h.logf("close %s", h.fdName(int64(fd)))
	delete(h.names, fd)
	h.mu.Unlock()
	return unix.Close(fd)
}

func tpMem(p uint64, n int) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(uintptr(p))), n)
}

// describe formats the parameters of a host ioctl, or "" for one that
// takes a value.
func (h *tpHost) describe(cmd uint32, arg uint64) (string, []byte, bool) {
	ptr := func(name string, p uint64, n int) string {
		if p == 0 {
			return " " + name + "=nil"
		}
		return " " + name + "=" + tpData(tpMem(p, n), h.scratch)
	}
	switch {
	case cmd == uint32(gasket.GASKET_IOCTL_MAP_BUFFER) || cmd == uint32(gasket.GASKET_IOCTL_UNMAP_BUFFER):
		b := tpMem(arg, 32)
		c := append([]byte(nil), b...)
		copy(c[16:], make([]byte, 8))
		return tpData(c, h.scratch) + ptr("p16", tpU64(b, 16), int(tpU64(b, 8))), b, true
	case cmd == uint32(gasket.GASKET_IOCTL_REGISTER_INTERRUPT):
		b := tpMem(arg, 32)
		c := append([]byte(nil), b...)
		copy(c[8:], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
		return tpData(c, h.scratch) + " fd8=" + h.fdName(int64(tpU64(b, 8))), b, true
	case cmd == linux.VFIO_IOMMU_MAP_DMA:
		b := tpMem(arg, 32)
		c := append([]byte(nil), b...)
		copy(c[8:], make([]byte, 8))
		return tpData(c, h.scratch) + ptr("p8", tpU64(b, 8), int(tpU64(b, 24))), b, true
	case cmd == linux.VFIO_IOMMU_UNMAP_DMA:
		b := tpMem(arg, 24)
		return tpData(b, h.scratch), b, true
	case cmd == linux.VFIO_GROUP_SET_CONTAINER:
		b := tpMem(arg, 4)
		return "fd0=" + h.fdName(int64(int32(tpU32(b, 0)))), b, true
	case cmd == linux.VFIO_GROUP_GET_DEVICE_FD:
		n := 0
		for *(*byte)(unsafe.Pointer(uintptr(arg) + uintptr(n))) != 0 {
			n++
		}
		return fmt.Sprintf("%q", string(tpMem(arg, n))), tpMem(arg, n+1), true
	case cmd == linux.VFIO_DEVICE_GET_INFO || cmd == linux.VFIO_DEVICE_GET_REGION_INFO:
		b := tpMem(arg, int(tpU32(tpMem(arg, 4), 0)))
		return tpData(b, h.scratch), b, true
	case cmd == linux.VFIO_DEVICE_GET_IRQ_INFO:
		b := tpMem(arg, 16)
		return tpData(b, h.scratch), b, true
	case cmd == linux.VFIO_DEVICE_SET_IRQS:
		hd := tpMem(arg, 20)
		flags, count := tpU32(hd, 4), tpU32(hd, 16)
		switch flags & linux.VFIO_IRQ_SET_DATA_TYPE_MASK {
		case linux.VFIO_IRQ_SET_DATA_BOOL:
			b := tpMem(arg, 20+int(count))
			return tpData(b, h.scratch), b, true
		case linux.VFIO_IRQ_SET_DATA_EVENTFD:
			b := tpMem(arg, 20+4*int(count))
			var fds []string
			for i := 0; i < int(count); i++ {
				fds = append(fds, h.fdName(int64(int32(tpU32(b, 20+4*i)))))
			}
			return tpData(hd, h.scratch) + " fds=" + strings.Join(fds, ","), b, true
		}
		return tpData(hd, h.scratch), hd, true
	}
	return fmt.Sprintf("arg=%#x", arg), nil, false
}

func (h *tpHost) ioctl(fd, cmd, arg uintptr) (uintptr, uintptr, unix.Errno) {
	h.mu.Lock()
	defer h.mu.Unlock()
	desc, b, _ := h.describe(uint32(cmd), uint64(arg))
	line := fmt.Sprintf("ioctl %s %#x %s", h.fdName(int64(int32(fd))), uint32(cmd), desc)
	var r tpReply
	if len(h.replies) > 0 {
		r = h.replies[0]
		h.replies = h.replies[1:]
	}
	if r.errno != 0 {
		h.logf("%s = %d", line, -int(r.errno))
		return ^uintptr(0), 0, r.errno
	}
	for _, pt := range r.patches {
		copy(b[pt.off:], pt.data)
	}
	ret := r.ret
	if uint32(cmd) == linux.VFIO_GROUP_GET_DEVICE_FD && !r.hasRet {
		nfd := h.newFD("pcidev")
		h.logf("%s = %s", line, h.names[nfd])
		return uintptr(nfd), 0, 0
	}
	h.logf("%s = %d", line, ret)
	return uintptr(ret), 0, 0
}

func (h *tpHost) syscall(trap, a1, a2, a3 uintptr) (uintptr, uintptr, unix.Errno) {
	switch trap {
	case unix.SYS_IOCTL:
		return h.ioctl(a1, a2, a3)
	case unix.SYS_MUNMAP:
		h.mu.Lock()
		h.logf("munmap len=%#x", a2)
		h.mu.Unlock()
	}
	return unix.RawSyscall(trap, a1, a2, a3)
}

func (h *tpHost) syscall6(trap, a1, a2, a3, a4, a5, a6 uintptr) (uintptr, uintptr, unix.Errno) {
	h.mu.Lock()
	switch trap {
	case unix.SYS_MMAP:
		h.logf("mmap len=%#x prot=%#x flags=%#x fd=%s", a2, a3, a4, h.fdName(int64(int(a5))))
	case unix.SYS_MREMAP:
		h.logf("mremap len=%#x flags=%#x", a3, a4)
	}
	h.mu.Unlock()
	return unix.RawSyscall6(trap, a1, a2, a3, a4, a5, a6)
}

func (h *tpHost) pread(fd int, p []byte, offset int64) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := range p {
		p[i] = byte(int(offset) + i*3)
	}
	h.logf("pread %s off=%d len=%d", h.fdName(int64(fd)), offset, len(p))
	return len(p), nil
}

func (h *tpHost) pwrite(fd int, p []byte, offset int64) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.logf("pwrite %s off=%d data=%s", h.fdName(int64(fd)), offset, hex.EncodeToString(p))
	return len(p), nil
}

func (h *tpHost) drain() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	l := h.log
	h.log = nil
	return l
}

// tpState is the extra state of the tpuproxy golden.
type tpState struct {
	f       *kernelFixture
	host    *tpHost
	mu      sync.Mutex
	pending map[kernel.ThreadID]tpPending
	scratch map[any]hostarch.Addr
	opens   map[string]int
}

type tpPending struct {
	in     string
	outLen int
}

// tpPaths are the files the open handler opens; "efd" is a new eventfd.
var tpPaths = []string{"vfio", "tpu7", "accel0", "accel1", "efd"}

// tpParseIn lays out an input description: hex bytes, "[+OFF]" for the
// 8-byte address scratch+OFF, and "@OFF:" to continue at scratch+OFF.
func tpParseIn(in string, scratch uint64) []byte {
	if in == "-" {
		return nil
	}
	var buf []byte
	pos := 0
	put := func(b []byte) {
		for len(buf) < pos+len(b) {
			buf = append(buf, 0)
		}
		copy(buf[pos:], b)
		pos += len(b)
	}
	for i := 0; i < len(in); {
		switch in[i] {
		case '[':
			j := strings.IndexByte(in[i:], ']')
			off, _ := strconv.ParseUint(in[i+2:i+j], 10, 64)
			var a [8]byte
			binary.LittleEndian.PutUint64(a[:], scratch+off)
			put(a[:])
			i += j + 1
		case '@':
			j := strings.IndexByte(in[i:], ':')
			off, _ := strconv.Atoi(in[i+1 : i+j])
			pos = off
			i += j + 1
		default:
			b, err := hex.DecodeString(in[i : i+2])
			if err != nil {
				panic(err)
			}
			put(b)
			i += 2
		}
	}
	return buf
}

func (s *tpState) take(t *kernel.Task) tpPending {
	tid := s.f.k.TaskSet().Root.IDOfTask(t)
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.pending[tid]
	delete(s.pending, tid)
	return p
}

func (s *tpState) result(t *kernel.Task, text string) {
	f := s.f
	f.waitMu.Lock()
	f.waits[f.k.TaskSet().Root.IDOfTask(t)] = text
	f.waitMu.Unlock()
}

// scratchOf returns t's two-page scratch block.
func (s *tpState) scratchOf(t *kernel.Task) (hostarch.Addr, error) {
	mm := t.MemoryManager()
	s.mu.Lock()
	addr, ok := s.scratch[mm]
	s.mu.Unlock()
	if ok {
		return addr, nil
	}
	addr, err := mm.MMap(t, memmap.MMapOpts{Length: 2 * hostarch.PageSize, Private: true, Perms: hostarch.ReadWrite, MaxPerms: hostarch.AnyAccess})
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	s.scratch[mm] = addr
	s.mu.Unlock()
	return addr, nil
}

func (s *tpState) syscalls(f *kernelFixture, table map[uintptr]kernel.Syscall) {
	s.f = f
	name := func(file *vfs.FileDescription, base string) {
		s.mu.Lock()
		s.opens[base]++
		f.names[file] = fmt.Sprintf("%s#%d", base, s.opens[base])
		s.mu.Unlock()
	}
	table[tpSysOpen] = kernel.Syscall{Name: "tpopen", Fn: func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		p := tpPaths[a[0].Int()]
		var file *vfs.FileDescription
		var err error
		if p == "efd" {
			file, err = eventfd.New(t, t.Kernel().VFS(), 0, false, linux.O_RDWR)
		} else {
			root := t.FSContext().RootDirectory()
			defer root.DecRef(t)
			file, err = t.Kernel().VFS().OpenAt(t, t.Credentials(), &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/" + p)}, &vfs.OpenOptions{Flags: a[1].Uint()})
		}
		if err != nil {
			return 0, nil, err
		}
		defer file.DecRef(t)
		name(file, p)
		fd, err := t.NewFDFrom(0, file, kernel.FDFlags{})
		return uintptr(fd), nil, err
	}}
	ioctl := func(t *kernel.Task, a arch.SyscallArguments, byValue bool) (uintptr, *kernel.SyscallControl, error) {
		p := s.take(t)
		file := t.GetFile(a[0].Int())
		if file == nil {
			return 0, nil, linuxerr.EBADF
		}
		defer file.DecRef(t)
		addr, err := s.scratchOf(t)
		if err != nil {
			return 0, nil, err
		}
		if _, err := t.CopyOutBytes(addr, make([]byte, 2*hostarch.PageSize)); err != nil {
			return 0, nil, err
		}
		if _, err := t.CopyOutBytes(addr, tpParseIn(p.in, uint64(addr))); err != nil {
			return 0, nil, err
		}
		s.host.mu.Lock()
		s.host.scratch = uint64(addr)
		s.host.mu.Unlock()
		args := a
		if !byValue {
			args[2] = arch.SyscallArgument{Value: uintptr(addr)}
		}
		r, err := file.Ioctl(t, t.MemoryManager(), 16, args)
		if err == nil && p.outLen > 0 {
			out := make([]byte, p.outLen)
			if _, err := t.CopyInBytes(addr, out); err != nil {
				return 0, nil, err
			}
			s.result(t, "out="+tpOut(out, uint64(addr)))
		}
		if err == nil && !byValue && uint32(a[1].Uint()) == linux.VFIO_GROUP_GET_DEVICE_FD {
			if nf := t.GetFile(int32(r)); nf != nil {
				name(nf, "pci")
				nf.DecRef(t)
			}
		}
		return r, nil, err
	}
	table[tpSysIoctl] = kernel.Syscall{Name: "tpioctl", Fn: func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		return ioctl(t, a, false)
	}}
	table[tpSysIoctlV] = kernel.Syscall{Name: "tpioctlv", Fn: func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		return ioctl(t, a, true)
	}}
	table[tpSysPread] = kernel.Syscall{Name: "tppread", Fn: func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		file := t.GetFile(a[0].Int())
		if file == nil {
			return 0, nil, linuxerr.EBADF
		}
		defer file.DecRef(t)
		buf := make([]byte, a[2].Int())
		n, err := file.PRead(t, usermem.BytesIOSequence(buf), a[1].Int64(), vfs.ReadOptions{})
		if err == nil {
			s.result(t, "data="+hex.EncodeToString(buf[:n]))
		}
		return uintptr(n), nil, err
	}}
	table[tpSysPwrite] = kernel.Syscall{Name: "tppwrite", Fn: func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		p := s.take(t)
		file := t.GetFile(a[0].Int())
		if file == nil {
			return 0, nil, linuxerr.EBADF
		}
		defer file.DecRef(t)
		data, _ := hex.DecodeString(p.in)
		n, err := file.PWrite(t, usermem.BytesIOSequence(data), a[1].Int64(), vfs.WriteOptions{})
		return uintptr(n), nil, err
	}}
}

func (s *tpState) op(t *testing.T, line string) {
	f := s.f
	fs := strings.Fields(line)
	n := func(i int) uint64 {
		v, err := strconv.ParseInt(fs[i], 0, 64)
		if err != nil {
			t.Fatalf("bad number %q in %q", fs[i], line)
		}
		return uint64(v)
	}
	tid := func() int { return int(n(1)) }
	queue := func(in string, outLen int) {
		s.mu.Lock()
		s.pending[kernel.ThreadID(tid())] = tpPending{in: in, outLen: outLen}
		s.mu.Unlock()
	}
	switch fs[0] {
	case "topen":
		// topen TID NAME FLAGS
		idx := -1
		for i, p := range tpPaths {
			if p == fs[2] {
				idx = i
			}
		}
		fmt.Fprintf(f.w, "> %s\n", line)
		f.syscall(tid(), tpSysOpen, uint64(idx), n(3))
		f.dump()
	case "tioctl":
		// tioctl TID FD CMD IN OUTLEN
		fmt.Fprintf(f.w, "> %s\n", line)
		outLen, _ := strconv.Atoi(fs[5])
		queue(fs[4], outLen)
		f.syscall(tid(), tpSysIoctl, n(2), n(3))
		f.dump()
	case "tioctlv":
		// tioctlv TID FD CMD VALUE
		fmt.Fprintf(f.w, "> %s\n", line)
		queue("-", 0)
		f.syscall(tid(), tpSysIoctlV, n(2), n(3), n(4))
		f.dump()
	case "tpread":
		// tpread TID FD OFF LEN
		fmt.Fprintf(f.w, "> %s\n", line)
		f.syscall(tid(), tpSysPread, n(2), n(3), n(4))
		f.dump()
	case "tpwrite":
		// tpwrite TID FD OFF HEX
		fmt.Fprintf(f.w, "> %s\n", line)
		queue(fs[4], 0)
		f.syscall(tid(), tpSysPwrite, n(2), n(3))
		f.dump()
	case "hreply":
		// hreply ERRNO [r=VALUE] [OFF:HEX ...]
		fmt.Fprintf(f.w, "> %s\n", line)
		r := tpReply{errno: unix.Errno(n(1))}
		for _, p := range fs[2:] {
			if strings.HasPrefix(p, "r=") {
				v, _ := strconv.ParseInt(p[2:], 0, 64)
				r.ret, r.hasRet = v, true
				continue
			}
			parts := strings.Split(p, ":")
			off, _ := strconv.Atoi(parts[0])
			b, _ := hex.DecodeString(parts[1])
			r.patches = append(r.patches, tpPatch{off: off, data: b})
		}
		s.host.mu.Lock()
		s.host.replies = append(s.host.replies, r)
		s.host.mu.Unlock()
	case "hopenfail":
		fmt.Fprintf(f.w, "> %s\n", line)
		s.host.mu.Lock()
		s.host.openErr = unix.Errno(n(1))
		s.host.mu.Unlock()
	default:
		f.op(line)
	}
	for _, l := range s.host.drain() {
		fmt.Fprintf(f.w, "  h %s\n", l)
	}
}

// setup registers the VFIO container, TPU group 7, and two accel devices
// (the second lite), and creates their nodes in the tmpfs root.
func (s *tpState) setup(t *testing.T) {
	f := s.f
	sctx := f.k.SupervisorContext()
	vfsObj := f.k.VFS()
	if err := vfio.Register(vfsObj, false); err != nil {
		t.Fatal(err)
	}
	if err := vfio.RegisterTPUDevice(vfsObj, 0, 7, false); err != nil {
		t.Fatal(err)
	}
	major, _ := vfio.GetTPUDeviceMajor(vfsObj)
	if err := accel.RegisterTPUDevice(vfsObj, 0, false); err != nil {
		t.Fatal(err)
	}
	if err := accel.RegisterTPUDevice(vfsObj, 1, true); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(f.w, "= drv register tpu=%d any=%v\n", major, vfio.AnyDevicesOpen(vfsObj))
	root := f.task(1).FSContext().RootDirectory()
	defer root.DecRef(sctx)
	for _, d := range []struct {
		path         string
		major, minor uint32
	}{
		{"/vfio", linux.MISC_MAJOR, vfio.VFIO_MINOR},
		{"/tpu7", major, 0},
		{"/accel0", linux.ACCEL_MAJOR, 0},
		{"/accel1", linux.ACCEL_MAJOR, 1},
	} {
		if err := vfsObj.MknodAt(sctx, f.creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(d.path)},
			&vfs.MknodOptions{Mode: linux.ModeCharacterDevice | 0o666, DevMajor: d.major, DevMinor: d.minor}); err != nil {
			t.Fatalf("MknodAt(%s): %v", d.path, err)
		}
	}
}

// setupVFIO registers the VFIO container and TPU group 7, and creates
// their nodes in the tmpfs root.
func (s *tpState) setupVFIO(t *testing.T) {
	f := s.f
	sctx := f.k.SupervisorContext()
	vfsObj := f.k.VFS()
	if err := vfio.Register(vfsObj, false); err != nil {
		t.Fatal(err)
	}
	if err := vfio.RegisterTPUDevice(vfsObj, 0, 7, false); err != nil {
		t.Fatal(err)
	}
	major, _ := vfio.GetTPUDeviceMajor(vfsObj)
	root := f.task(1).FSContext().RootDirectory()
	defer root.DecRef(sctx)
	for _, d := range []struct {
		path         string
		major, minor uint32
	}{
		{"/vfio", linux.MISC_MAJOR, vfio.VFIO_MINOR},
		{"/tpu7", major, 0},
	} {
		if err := vfsObj.MknodAt(sctx, f.creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(d.path)},
			&vfs.MknodOptions{Mode: linux.ModeCharacterDevice | 0o666, DevMajor: d.major, DevMinor: d.minor}); err != nil {
			t.Fatalf("MknodAt(%s): %v", d.path, err)
		}
	}
}

func tpHexOf(v interface {
	SizeBytes() int
	MarshalBytes([]byte) []byte
}) string {
	b := make([]byte, v.SizeBytes())
	v.MarshalBytes(b)
	return hex.EncodeToString(b)
}

func tpPtr(h string, off, target int) string {
	return h[:2*off] + fmt.Sprintf("[+%d]", target) + h[2*off+16:]
}

// tpScript builds the operations of tpuproxy.txt. fds: 0 vfio, 1 tpu7,
// 2 accel0, 3 accel1, 4 efd, then the PCI device.
func tpScript() []string {
	var l []string
	add := func(format string, args ...any) { l = append(l, fmt.Sprintf(format, args...)) }
	add("topen 1 vfio 0x2")
	add("topen 1 tpu7 0x2")
	add("topen 1 accel0 0x2")
	add("topen 1 accel1 0x0")
	add("topen 1 efd 0x2")
	add("hopenfail 13")
	add("topen 1 accel0 0x2")

	// The VFIO container.
	add("tioctlv 1 0 %#x %d", linux.VFIO_CHECK_EXTENSION, linux.VFIO_TYPE1v2_IOMMU)
	add("hreply 0 r=1")
	add("tioctlv 1 0 %#x %d", linux.VFIO_CHECK_EXTENSION, linux.VFIO_TYPE1_IOMMU)
	add("tioctlv 1 0 %#x %d", linux.VFIO_CHECK_EXTENSION, 99)
	add("hreply 22")
	add("tioctlv 1 0 %#x %d", linux.VFIO_CHECK_EXTENSION, linux.VFIO_TYPE1_IOMMU)
	add("tioctlv 1 0 %#x %d", linux.VFIO_SET_IOMMU, linux.VFIO_TYPE1v2_IOMMU)
	add("tioctlv 1 0 %#x %d", linux.VFIO_SET_IOMMU, 5)
	add("tioctlv 1 0 %#x 0", 0x3b99)
	// The group joins the container, and opens the PCI device.
	add("tioctl 1 1 %#x 00000000 4", linux.VFIO_GROUP_SET_CONTAINER)
	add("tioctl 1 1 %#x 02000000 4", linux.VFIO_GROUP_SET_CONTAINER)
	add("tioctl 1 1 %#x 09000000 4", linux.VFIO_GROUP_SET_CONTAINER)
	add("tioctl 1 1 %#x %s 0", linux.VFIO_GROUP_GET_DEVICE_FD, hex.EncodeToString([]byte("0000:00:04.0\x00")))
	add("hreply 19")
	add("tioctl 1 1 %#x %s 0", linux.VFIO_GROUP_GET_DEVICE_FD, hex.EncodeToString([]byte("0000:00:05.0\x00")))
	add("tioctlv 1 1 %#x 0", linux.VFIO_GROUP_UNSET_CONTAINER)
	add("tioctlv 1 1 %#x 0", 0x3b99)

	// The PCI device (fd 5).
	dim := linux.VFIODeviceInfoMin{Argsz: 32, Flags: linux.VFIO_DEVICE_FLAGS_PCI}
	add("hreply 0 8:06000000 12:05000000")
	add("tioctl 1 5 %#x %s 32", linux.VFIO_DEVICE_GET_INFO, tpHexOf(&dim))
	dim.Flags = 0x8000
	add("tioctl 1 5 %#x %s 32", linux.VFIO_DEVICE_GET_INFO, tpHexOf(&dim))
	dim.Argsz, dim.Flags = 8, 0
	add("tioctl 1 5 %#x %s 32", linux.VFIO_DEVICE_GET_INFO, tpHexOf(&dim))
	// A large argsz retries with the size the host asks for.
	dim.Argsz, dim.Flags = 2000, linux.VFIO_DEVICE_FLAGS_CAPS
	add("hreply 0 0:00050000 4:80000000")
	add("hreply 0 16:20000000")
	add("tioctl 1 5 %#x %s 64", linux.VFIO_DEVICE_GET_INFO, tpHexOf(&dim))
	ri := linux.VFIORegionInfo{Argsz: 32, Index: 0}
	add("hreply 0 24:00100000")
	add("tioctl 1 5 %#x %s 32", linux.VFIO_DEVICE_GET_REGION_INFO, tpHexOf(&ri))
	ri.Argsz, ri.Index = 2000, 1
	add("hreply 0 0:80040000 4:08000000")
	add("hreply 0 12:20000000 24:00200000")
	add("tioctl 1 5 %#x %s 64", linux.VFIO_DEVICE_GET_REGION_INFO, tpHexOf(&ri))
	ri.Argsz = 16
	add("tioctl 1 5 %#x %s 32", linux.VFIO_DEVICE_GET_REGION_INFO, tpHexOf(&ri))
	ii := linux.VFIOIrqInfo{Argsz: 16, Index: 2}
	add("hreply 0 12:08000000")
	add("tioctl 1 5 %#x %s 16", linux.VFIO_DEVICE_GET_IRQ_INFO, tpHexOf(&ii))
	ii.Argsz = 0
	add("tioctl 1 5 %#x %s 16", linux.VFIO_DEVICE_GET_IRQ_INFO, tpHexOf(&ii))
	is := linux.VFIOIrqSet{Argsz: 20, Flags: linux.VFIO_IRQ_SET_DATA_NONE | linux.VFIO_IRQ_SET_ACTION_TRIGGER, Index: 2, Count: 1}
	add("tioctl 1 5 %#x %s 20", linux.VFIO_DEVICE_SET_IRQS, tpHexOf(&is))
	is.Argsz, is.Flags, is.Count = 23, linux.VFIO_IRQ_SET_DATA_BOOL|linux.VFIO_IRQ_SET_ACTION_TRIGGER, 3
	add("tioctl 1 5 %#x %s010001 0", linux.VFIO_DEVICE_SET_IRQS, tpHexOf(&is))
	is.Argsz, is.Flags, is.Count = 28, linux.VFIO_IRQ_SET_DATA_EVENTFD|linux.VFIO_IRQ_SET_ACTION_TRIGGER, 2
	add("tioctl 1 5 %#x %s04000000ffffffff 0", linux.VFIO_DEVICE_SET_IRQS, tpHexOf(&is))
	add("tioctl 1 5 %#x %s0000000004000000 0", linux.VFIO_DEVICE_SET_IRQS, tpHexOf(&is))
	is.Argsz = 22
	add("tioctl 1 5 %#x %s04000000ffffffff 0", linux.VFIO_DEVICE_SET_IRQS, tpHexOf(&is))
	is.Argsz, is.Flags = 20, 0x10000
	add("tioctl 1 5 %#x %s 0", linux.VFIO_DEVICE_SET_IRQS, tpHexOf(&is))
	add("tioctlv 1 5 %#x 0", linux.VFIO_DEVICE_RESET)
	add("tpread 1 5 16 8")
	add("tpread 1 5 -1 8")
	add("tpwrite 1 5 32 a1b2c3")

	// DMA mappings pin and mirror the scratch block.
	dm := linux.VFIOIommuType1DmaMap{Argsz: 32, Flags: 3, IOVa: 0x100000, Size: 0x2000}
	add("tioctl 1 0 %#x %s 32", linux.VFIO_IOMMU_MAP_DMA, tpPtr(tpHexOf(&dm), 8, 0))
	dm.Size = 0x1001
	add("tioctl 1 0 %#x %s 32", linux.VFIO_IOMMU_MAP_DMA, tpPtr(tpHexOf(&dm), 8, 0))
	dm.Size = 0x1000
	add("tioctl 1 0 %#x %s 32", linux.VFIO_IOMMU_MAP_DMA, tpPtr(tpHexOf(&dm), 8, 8))
	du := linux.VFIOIommuType1DmaUnmap{Argsz: 24, IOVa: 0x100000, Size: 0x1000}
	add("hreply 0 16:0010000000000000")
	add("tioctl 1 0 %#x %s 24", linux.VFIO_IOMMU_UNMAP_DMA, tpHexOf(&du))
	add("hreply 1")
	add("tioctl 1 0 %#x %s 24", linux.VFIO_IOMMU_UNMAP_DMA, tpHexOf(&du))
	du.Flags = linux.VFIO_DMA_UNMAP_FLAG_GET_DIRTY_BITMAP
	add("tioctl 1 0 %#x %s 24", linux.VFIO_IOMMU_UNMAP_DMA, tpHexOf(&du))

	// accel: ownership, buffers, interrupts.
	add("tioctlv 1 2 %#x 1", uint32(gasket.GASKET_IOCTL_RESET))
	add("tioctlv 1 2 %#x 0", uint32(gasket.GASKET_IOCTL_NUMBER_PAGE_TABLES))
	add("tioctlv 1 2 %#x 0", uint32(gasket.GASKET_IOCTL_CLEAR_INTERRUPT_COUNTS))
	add("tioctlv 1 2 %#x 3", uint32(gasket.GASKET_IOCTL_UNREGISTER_INTERRUPT))
	add("tioctlv 1 2 %#x 0", 0xdc99)
	pt := gasket.GasketPageTableIoctl{PageTableIndex: 0, Size: 0x2000, DeviceAddress: 0x10000}
	add("tioctl 1 2 %#x %s 0", uint32(gasket.GASKET_IOCTL_MAP_BUFFER), tpPtr(tpHexOf(&pt), 16, 0))
	pt.PageTableIndex = 1
	add("tioctl 1 2 %#x %s 0", uint32(gasket.GASKET_IOCTL_MAP_BUFFER), tpPtr(tpHexOf(&pt), 16, 0))
	pt.PageTableIndex, pt.Size = 0, 0x800
	add("tioctl 1 2 %#x %s 0", uint32(gasket.GASKET_IOCTL_MAP_BUFFER), tpPtr(tpHexOf(&pt), 16, 0))
	pt.Size = 0x1000
	add("hreply 16")
	add("tioctl 1 2 %#x %s 0", uint32(gasket.GASKET_IOCTL_MAP_BUFFER), tpPtr(tpHexOf(&pt), 16, 4096))
	pt.Size, pt.DeviceAddress = 0x1000, 0x10000
	add("tioctl 1 2 %#x %s 0", uint32(gasket.GASKET_IOCTL_UNMAP_BUFFER), tpPtr(tpHexOf(&pt), 16, 0))
	im := gasket.GasketInterruptMapping{Interrupt: 3, EventFD: 4, BarIndex: 2, RegOffset: 0x15b0008}
	add("tioctl 1 2 %#x %s 32", uint32(gasket.GASKET_IOCTL_REGISTER_INTERRUPT), tpHexOf(&im))
	im.Interrupt = 99
	add("tioctl 1 2 %#x %s 32", uint32(gasket.GASKET_IOCTL_REGISTER_INTERRUPT), tpHexOf(&im))
	im.Interrupt, im.BarIndex = 0, 9
	add("tioctl 1 2 %#x %s 32", uint32(gasket.GASKET_IOCTL_REGISTER_INTERRUPT), tpHexOf(&im))
	im.BarIndex, im.RegOffset = 2, 0x46818
	add("tioctl 1 2 %#x %s 32", uint32(gasket.GASKET_IOCTL_REGISTER_INTERRUPT), tpHexOf(&im))
	im.RegOffset, im.EventFD = 0x15b0008, 0
	add("tioctl 1 2 %#x %s 32", uint32(gasket.GASKET_IOCTL_REGISTER_INTERRUPT), tpHexOf(&im))
	im.EventFD = 9
	add("tioctl 1 2 %#x %s 32", uint32(gasket.GASKET_IOCTL_REGISTER_INTERRUPT), tpHexOf(&im))
	// The lite device has its own interrupt table.
	im.EventFD = 4
	add("tioctl 1 3 %#x %s 32", uint32(gasket.GASKET_IOCTL_REGISTER_INTERRUPT), tpHexOf(&im))
	im.Interrupt, im.RegOffset = 36, 0x19b0020
	add("hreply 5")
	add("tioctl 1 3 %#x %s 32", uint32(gasket.GASKET_IOCTL_REGISTER_INTERRUPT), tpHexOf(&im))
	im.Interrupt = 37
	add("tioctl 1 3 %#x %s 32", uint32(gasket.GASKET_IOCTL_REGISTER_INTERRUPT), tpHexOf(&im))
	// A forked task's thread group does not own the device.
	add("fork 1")
	add("tioctlv 2 2 %#x 1", uint32(gasket.GASKET_IOCTL_RESET))
	add("exitgroup 2 0")
	add("wait 1 2 0x0")
	// The lite device was opened read-only; closing the writable accel FD
	// unmaps the remaining buffer.
	add("tioctlv 1 3 %#x 1", uint32(gasket.GASKET_IOCTL_RESET))
	add("close 1 2")
	add("close 1 3")
	add("close 1 5")
	add("close 1 1")
	add("close 1 0")
	add("close 1 4")
	add("killall 0")
	return l
}

// tpInstall installs a scripted host in the shadow packages and returns the
// golden's state.
func tpInstall() *tpState {
	host := &tpHost{names: make(map[int]string), opens: make(map[string]int)}
	for _, hooks := range []*struct {
		syscall  *func(trap, a1, a2, a3 uintptr) (uintptr, uintptr, unix.Errno)
		syscall6 *func(trap, a1, a2, a3, a4, a5, a6 uintptr) (uintptr, uintptr, unix.Errno)
		openat   *func(int, string, int, uint32) (int, error)
		close    *func(int) error
		pread    *func(int, []byte, int64) (int, error)
		pwrite   *func(int, []byte, int64) (int, error)
	}{
		{&util.HostSyscall, &util.HostSyscall6, &util.HostOpenat, &util.HostClose, &util.HostPread, &util.HostPwrite},
		{&accel.HostSyscall, &accel.HostSyscall6, &accel.HostOpenat, &accel.HostClose, &accel.HostPread, &accel.HostPwrite},
		{&vfio.HostSyscall, &vfio.HostSyscall6, &vfio.HostOpenat, &vfio.HostClose, &vfio.HostPread, &vfio.HostPwrite},
	} {
		*hooks.syscall, *hooks.syscall6, *hooks.openat, *hooks.close, *hooks.pread, *hooks.pwrite = host.syscall, host.syscall6, host.openat, host.close, host.pread, host.pwrite
	}
	accel.HostGoferClient = func(ctx context.Context) *devutil.GoferClient { return &devutil.GoferClient{} }
	accel.HostGoferOpenAt = func(_ *devutil.GoferClient, ctx context.Context, name string, flags uint32) (int, error) {
		return host.goferOpenAt(ctx, name, flags)
	}
	return &tpState{
		host:    host,
		pending: make(map[kernel.ThreadID]tpPending),
		scratch: make(map[any]hostarch.Addr),
		opens:   make(map[string]int),
	}
}

func TestGoldenTpuproxy(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_TPUPROXY")
	if dir == "" {
		t.Skip("GVX_GOLDEN_TPUPROXY is not set")
	}
	s := tpInstall()
	kernelExtraSyscalls = s.syscalls
	defer func() { kernelExtraSyscalls = nil }()
	file, err := os.Create(filepath.Join(dir, "tpuproxy.txt"))
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(file)
	f := newKernelFixture(t, w)
	s.setup(t)
	f.dump()
	for _, line := range tpScript() {
		s.op(t, line)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	file.Close()
}

// tpSaveScript opens the VFIO container, TPU group 7, and a PCI device, and
// maps DMA, before tpuproxysave's checkpoint. fds: 0 vfio, 1 tpu7, 2 the
// PCI device.
func tpSaveScript() []string {
	var l []string
	add := func(format string, args ...any) { l = append(l, fmt.Sprintf(format, args...)) }
	add("topen 1 vfio 0x2")
	add("topen 1 tpu7 0x2")
	add("tioctlv 1 0 %#x %d", linux.VFIO_SET_IOMMU, linux.VFIO_TYPE1v2_IOMMU)
	add("tioctl 1 1 %#x 00000000 4", linux.VFIO_GROUP_SET_CONTAINER)
	add("tioctl 1 1 %#x %s 0", linux.VFIO_GROUP_GET_DEVICE_FD, hex.EncodeToString([]byte("0000:00:05.0\x00")))
	dm := linux.VFIOIommuType1DmaMap{Argsz: 32, Flags: 3, IOVa: 0x100000, Size: 0x1000}
	add("tioctl 1 0 %#x %s 32", linux.VFIO_IOMMU_MAP_DMA, tpPtr(tpHexOf(&dm), 8, 0))
	add("fork 1")
	return l
}

// tpHostMask names the saved host fd numbers of VFIO files, which the
// scripted host's eventfds give.
func tpHostMask(typ, field string) bool {
	return field == "fd" && (typ == "pkg/sentry/fsutil.MmapNoInternalFile" || typ == "pkg/sentry/fsutil.MmapPreciseFile")
}

// tpWriteState writes state to dir/name, keeping the committed stream when
// it encodes the same graphs.
func tpWriteState(t *testing.T, dir, name string, state []byte) []byte {
	old, err := os.ReadFile(filepath.Join("..", "..", "tests", "golden", "tpuproxy", name))
	if err == nil && statecanon.SameGraphMasked(old, state, tpHostMask) {
		state = old
	}
	if err := os.WriteFile(filepath.Join(dir, name), state, 0o644); err != nil {
		t.Fatal(err)
	}
	return state
}

// TestGoldenTpuproxySave writes tpuproxysave.txt, the script and host calls
// of a checkpoint of open VFIO files, with tpuproxysave.state, the SaveTo
// output, and tpuproxysave.reload.state, the SaveTo output of its restore.
// The save releases the host files (beforeSave); the restore remaps TPU
// group 7 to group 9 and reopens the container and group files (afterLoad).
// The PCI device file has no afterLoad and stays without a host file. Save
// time host calls are sorted, because they follow the encoder's order.
func TestGoldenTpuproxySave(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_TPUPROXY")
	if dir == "" {
		t.Skip("GVX_GOLDEN_TPUPROXY is not set")
	}
	s := tpInstall()
	kernelExtraSyscalls = s.syscalls
	defer func() { kernelExtraSyscalls = nil }()
	kernelRestoreExtraContext = func(ctx context.Context) context.Context {
		return context.WithValue(ctx, vfio.CtxTPUDeviceRemapping, &vfio.TPUDeviceRemapping{NewGroupByOldGroup: map[uint32]uint32{7: 9}})
	}
	defer func() { kernelRestoreExtraContext = nil }()
	oldReader := rand.Reader
	rand.Reader = kernelZeroReader{}
	defer func() { rand.Reader = oldReader }()
	kernelStartFdnotifier(t)
	var out bytes.Buffer
	w := bufio.NewWriter(&out)
	hostLines := func(sorted bool) {
		l := s.host.drain()
		if sorted {
			sort.Strings(l)
		}
		for _, h := range l {
			fmt.Fprintf(w, "  h %s\n", h)
		}
	}
	kernelBubble(t, func(t *testing.T) {
		fs := procfsFeatureSet()
		f := newKernelFixtureOpts(t, w, kernelFixtureOpts{bubble: true, featureSet: &fs})
		s.setupVFIO(t)
		f.dump()
		for _, line := range tpSaveScript() {
			s.op(t, line)
		}
		f.quiesce()
		fmt.Fprintf(w, "> save\n")
		state := kernelSave(t, f)
		hostLines(true)
		state = tpWriteState(t, dir, "tpuproxysave.state", state)
		fmt.Fprintf(w, "> restore\n")
		r := kernelRestore(t, f, state)
		hostLines(false)
		fmt.Fprintf(w, "> resave\n")
		tpWriteState(t, dir, "tpuproxysave.reload.state", kernelSave(t, r))
		hostLines(true)
		// Go cannot save accel devices: accelDevice saves a sync.Mutex,
		// which does not implement SaverLoader.
		fmt.Fprintf(w, "> accel save\n")
		if err := accel.RegisterTPUDevice(f.k.VFS(), 0, false); err != nil {
			t.Fatal(err)
		}
		f.k.Pause()
		f.k.ReceiveTaskStates()
		var b bytes.Buffer
		graph := false
		err := f.k.SaveTo(f.k.SupervisorContext(), kernelNopWriteCloser{&b}, nil, nil, false, true, nil, vfs.PrepareSaveOptions{}, &graph)
		f.k.Unpause()
		if err == nil {
			t.Fatal("SaveTo with an accel device succeeded")
		}
		fmt.Fprintf(w, "= error %s\n", strings.SplitN(err.Error(), "\n", 2)[0])
		hostLines(true)
		fmt.Fprintf(w, "> killall\n")
		f.k.Kill(linux.WaitStatusExit(0))
		f.k.WaitExited()
		hostLines(false)
	})
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tpuproxysave.txt"), out.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}
