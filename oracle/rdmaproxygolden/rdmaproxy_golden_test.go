//go:build ignore

// This file is not part of the oracle build. oracle/golden_rdmaproxy.go copies
// it, with the kernel fixture of kernelgolden, into a temporary package, and
// writes shadow copies of pkg/sentry/devices/rdmaproxy and its vendor
// plug-ins beside it whose host calls go through replaceable functions. A
// scripted host answers the proxy's calls; each prints an "  h" line with the
// request the proxy forwarded, with sentry pointers replaced by their
// pointees and host fds by names. tests/Gvx.Tests/RdmaproxyGoldenTests.cs
// replays it.

package kernelgolden

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"z.gfire.dev/gvx/pkg/abi/ib"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/devutil"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"

	"gvx.oracle/RDMATMP/rdmaproxy"
	"gvx.oracle/RDMATMP/rdmaproxy/cxproxy"
	"gvx.oracle/RDMATMP/rdmaproxy/efaproxy"
	"gvx.oracle/RDMATMP/rdmaproxy/genericproxy"
)

// System call numbers of the extra handlers.
const (
	rdSysOpen  = 1000
	rdSysIoctl = 1001
	rdSysRead  = 1002
	rdSysWrite = 1003
)

// rdScratchPages is the size of each task's scratch block, in pages.
const rdScratchPages = 4

func rdU16(b []byte, off int) uint16 { return binary.LittleEndian.Uint16(b[off:]) }
func rdU32(b []byte, off int) uint32 { return binary.LittleEndian.Uint32(b[off:]) }
func rdU64(b []byte, off int) uint64 { return binary.LittleEndian.Uint64(b[off:]) }

// rdOut formats bytes, replacing 8-byte scratch addresses with "[+OFF]".
func rdOut(b []byte, scratch uint64) string {
	var sb strings.Builder
	for i := 0; i < len(b); {
		if i%8 == 0 && i+8 <= len(b) {
			v := rdU64(b, i)
			if v >= scratch && v < scratch+rdScratchPages*hostarch.PageSize {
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

func rdData(b []byte, scratch uint64) string {
	t := rdOut(b, scratch)
	if len(b) <= 64 {
		return t
	}
	h := fnv.New32a()
	h.Write([]byte(t))
	return fmt.Sprintf("len=%d,fnv=%08x", len(b), h.Sum32())
}

func rdMem(p uint64, n int) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(uintptr(p))), n)
}

// rdHost is the scripted host.
type rdHost struct {
	mu      sync.Mutex
	names   map[int]string
	opens   map[string]int
	log     []string
	replies []rdReply
	openErr unix.Errno
	scratch uint64
}

type rdReply struct {
	errno unix.Errno
	ret   int64
	items []string
}

func (h *rdHost) logf(format string, args ...any) {
	h.log = append(h.log, fmt.Sprintf(format, args...))
}

func (h *rdHost) fdName(fd int64) string {
	if n, ok := h.names[int(fd)]; ok {
		return n
	}
	if fd < 0 {
		return strconv.FormatInt(fd, 10)
	}
	return "hostfd"
}

func (h *rdHost) newFD(base string) int {
	fd, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		panic(err)
	}
	h.opens[base]++
	h.names[fd] = fmt.Sprintf("%s#%d", base, h.opens[base])
	return fd
}

func (h *rdHost) goferOpenAt(ctx context.Context, name string, flags uint32) (int, error) {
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

func (h *rdHost) close(fd int) error {
	h.mu.Lock()
	h.logf("close %s", h.fdName(int64(fd)))
	delete(h.names, fd)
	h.mu.Unlock()
	return unix.Close(fd)
}

// ptr formats an address the proxy forwarded: a scratch address as
// "[+OFF]", a sentry mirror as "m:" and n bytes of its contents.
func (h *rdHost) ptr(v uint64, n int) string {
	if v == 0 {
		return "0"
	}
	if v >= h.scratch && v < h.scratch+rdScratchPages*hostarch.PageSize {
		return fmt.Sprintf("[+%d]", v-h.scratch)
	}
	return "m:" + rdData(rdMem(v, n), h.scratch)
}

// describe formats a forwarded RDMA_VERBS_IOCTL request.
func (h *rdHost) describe(arg uint64) string {
	hd := rdMem(arg, int(ib.SizeofUverbsIoctlHdr))
	obj, meth, n := rdU16(hd, 2), rdU16(hd, 4), int(rdU16(hd, 6))
	attrs := rdMem(arg+uint64(ib.SizeofUverbsIoctlHdr), n*int(ib.SizeofUverbsAttr))
	var sb strings.Builder
	fmt.Fprintf(&sb, "obj=%d meth=%d len=%d", obj, meth, rdU16(hd, 0))
	var regLen uint64
	for i := 0; i < n; i++ {
		a := attrs[i*16:]
		if obj == ib.UVERBS_OBJECT_MR && meth == ib.UVERBS_METHOD_REG_MR && rdU16(a, 0) == ib.UVERBS_ATTR_REG_MR_LENGTH {
			regLen = rdU64(a, 8)
		}
	}
	for i := 0; i < n; i++ {
		a := attrs[i*16:]
		id, ln, fl, data := rdU16(a, 0), rdU16(a, 2), rdU16(a, 4), rdU64(a, 8)
		fmt.Fprintf(&sb, " %d/%d/%d=", id, ln, fl)
		typ, ok := rdmaproxy.AttrTypeForTest(obj, meth, id)
		switch {
		case !ok:
			fmt.Fprintf(&sb, "%#x", data)
		case obj == ib.UVERBS_OBJECT_MR && meth == ib.UVERBS_METHOD_REG_MR && id == ib.UVERBS_ATTR_REG_MR_ADDR:
			sb.WriteString(h.ptr(data, int(min(regLen, 64))))
		case typ == rdmaproxy.AttrFdIn || typ == rdmaproxy.AttrRawFd:
			sb.WriteString(h.fdName(int64(int32(data))))
		case (typ == rdmaproxy.AttrPtrIn && ln > 8) || (typ == rdmaproxy.AttrPtrOut && ln > 0):
			p := rdMem(data, int(ln))
			switch {
			case id == ib.UVERBS_ATTR_UHW_IN && ln >= 16 && (obj == ib.UVERBS_OBJECT_CQ || obj == ib.UVERBS_OBJECT_QP || obj == ib.UVERBS_OBJECT_SRQ):
				// The mlx5 create prefix: buffer and doorbell addresses.
				fmt.Fprintf(&sb, "*{buf=%s db=%s}%s", h.ptr(rdU64(p, 0), 64), h.ptr(rdU64(p, 8), 16), rdData(p[16:], h.scratch))
			case id == ib.UVERBS_ATTR_CORE_IN && meth == ib.UVERBS_METHOD_INVOKE_WRITE && ln >= 40 && rdU64(p, 16) != 0 && h.isRegMR(attrs, n):
				// ib_uverbs_reg_mr: start is the mirrored address.
				c := append([]byte(nil), p...)
				binary.LittleEndian.PutUint64(c[8:], 0)
				fmt.Fprintf(&sb, "*%s{start=%s}", rdData(c, h.scratch), h.ptr(rdU64(p, 8), int(min(rdU64(p, 16), 64))))
			default:
				sb.WriteString("*" + rdData(p, h.scratch))
			}
		default:
			fmt.Fprintf(&sb, "%#x", data)
		}
	}
	return sb.String()
}

func (h *rdHost) isRegMR(attrs []byte, n int) bool {
	for i := 0; i < n; i++ {
		if rdU16(attrs[i*16:], 0) == ib.UVERBS_ATTR_WRITE_CMD {
			return rdU64(attrs[i*16:], 8) == ib.IB_USER_VERBS_CMD_REG_MR
		}
	}
	return false
}

// attrOf returns the attribute with id in a forwarded request.
func rdAttrOf(arg uint64, id uint16) []byte {
	n := int(rdU16(rdMem(arg, 8), 6))
	attrs := rdMem(arg+uint64(ib.SizeofUverbsIoctlHdr), n*int(ib.SizeofUverbsAttr))
	for i := 0; i < n; i++ {
		if rdU16(attrs[i*16:], 0) == id {
			return attrs[i*16 : i*16+16]
		}
	}
	panic(fmt.Sprintf("no attr %d", id))
}

func (h *rdHost) ioctl(fd, cmd, arg uintptr) (uintptr, uintptr, unix.Errno) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if uint32(cmd) != ib.RDMAVerbsIoctl {
		h.logf("ioctl %s %#x arg=%#x = -25", h.fdName(int64(int32(fd))), uint32(cmd), arg)
		return ^uintptr(0), 0, unix.ENOTTY
	}
	line := fmt.Sprintf("ioctl %s %s", h.fdName(int64(int32(fd))), h.describe(uint64(arg)))
	var r rdReply
	if len(h.replies) > 0 {
		r = h.replies[0]
		h.replies = h.replies[1:]
	}
	if r.errno != 0 {
		h.logf("%s = %d", line, -int(r.errno))
		return ^uintptr(0), 0, r.errno
	}
	var made []string
	for _, it := range r.items {
		kind, rest, _ := strings.Cut(it, "=")
		switch {
		case strings.HasPrefix(kind, "of"):
			id, _ := strconv.Atoi(kind[2:])
			offs, name, _ := strings.Cut(rest, ":")
			off, _ := strconv.Atoi(offs)
			a := rdAttrOf(uint64(arg), uint16(id))
			nfd := h.newFD(name)
			made = append(made, h.names[nfd])
			binary.LittleEndian.PutUint32(rdMem(rdU64(a, 8)+uint64(off), 4), uint32(nfd))
		case kind[0] == 'o':
			id, _ := strconv.Atoi(kind[1:])
			a := rdAttrOf(uint64(arg), uint16(id))
			b, _ := hex.DecodeString(rest)
			copy(rdMem(rdU64(a, 8), int(rdU16(a, 2))), b)
		case kind[0] == 'd':
			id, _ := strconv.Atoi(kind[1:])
			v, _ := strconv.ParseUint(rest, 0, 64)
			binary.LittleEndian.PutUint64(rdAttrOf(uint64(arg), uint16(id))[8:], v)
		case kind[0] == 'f':
			id, _ := strconv.Atoi(kind[1:])
			nfd := h.newFD(rest)
			made = append(made, h.names[nfd])
			binary.LittleEndian.PutUint64(rdAttrOf(uint64(arg), uint16(id))[8:], uint64(nfd))
		}
	}
	if len(made) > 0 {
		line += " new=" + strings.Join(made, ",")
	}
	h.logf("%s = %d", line, r.ret)
	return uintptr(r.ret), 0, 0
}

func (h *rdHost) syscall(trap, a1, a2, a3 uintptr) (uintptr, uintptr, unix.Errno) {
	switch trap {
	case unix.SYS_IOCTL:
		return h.ioctl(a1, a2, a3)
	case unix.SYS_MUNMAP:
		h.mu.Lock()
		h.logf("munmap len=%#x", a2)
		h.mu.Unlock()
	case unix.SYS_MADVISE:
		h.mu.Lock()
		h.logf("madvise len=%#x advice=%d", a2, a3)
		h.mu.Unlock()
		return 0, 0, 0
	case unix.SYS_READ:
		r1, r2, errno := unix.RawSyscall(trap, a1, a2, a3)
		h.mu.Lock()
		if errno != 0 {
			h.logf("read %s len=%d = %d", h.fdName(int64(int32(a1))), a3, -int(errno))
		} else {
			h.logf("read %s len=%d = %d", h.fdName(int64(int32(a1))), a3, r1)
		}
		h.mu.Unlock()
		return r1, r2, errno
	}
	return unix.RawSyscall(trap, a1, a2, a3)
}

func (h *rdHost) syscall6(trap, a1, a2, a3, a4, a5, a6 uintptr) (uintptr, uintptr, unix.Errno) {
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

// write adds 1 to the named host eventfd, making it readable.
func (h *rdHost) write(name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for fd, n := range h.names {
		if n == name {
			var b [8]byte
			binary.LittleEndian.PutUint64(b[:], 1)
			unix.Write(fd, b[:])
			return
		}
	}
	panic("no host fd " + name)
}

func (h *rdHost) drain() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	l := h.log
	h.log = nil
	return l
}

// rdState is the extra state of the rdmaproxy golden.
type rdState struct {
	f       *kernelFixture
	host    *rdHost
	mu      sync.Mutex
	pending map[kernel.ThreadID]rdPending
	scratch map[any]hostarch.Addr
	opens   map[string]int
}

type rdPending struct {
	in     string
	outLen int
}

// rdPaths are the files the open handler opens.
var rdPaths = []string{"uverbs0", "uverbs1", "uverbs2"}

// rdParseIn lays out an input description: hex bytes, "[+OFF]" for the
// 8-byte address scratch+OFF, and "@OFF:" to continue at scratch+OFF.
func rdParseIn(in string, scratch uint64) []byte {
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

func (s *rdState) take(t *kernel.Task) rdPending {
	tid := s.f.k.TaskSet().Root.IDOfTask(t)
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.pending[tid]
	delete(s.pending, tid)
	return p
}

func (s *rdState) result(t *kernel.Task, text string) {
	f := s.f
	f.waitMu.Lock()
	f.waits[f.k.TaskSet().Root.IDOfTask(t)] = text
	f.waitMu.Unlock()
}

// scratchOf returns t's scratch block.
func (s *rdState) scratchOf(t *kernel.Task) (hostarch.Addr, error) {
	mm := t.MemoryManager()
	s.mu.Lock()
	addr, ok := s.scratch[mm]
	s.mu.Unlock()
	if ok {
		return addr, nil
	}
	addr, err := mm.MMap(t, memmap.MMapOpts{Length: rdScratchPages * hostarch.PageSize, Private: true, Perms: hostarch.ReadWrite, MaxPerms: hostarch.AnyAccess})
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	s.scratch[mm] = addr
	s.mu.Unlock()
	return addr, nil
}

func (s *rdState) syscalls(f *kernelFixture, table map[uintptr]kernel.Syscall) {
	s.f = f
	table[rdSysOpen] = kernel.Syscall{Name: "rdopen", Fn: func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		p := rdPaths[a[0].Int()]
		root := t.FSContext().RootDirectory()
		defer root.DecRef(t)
		file, err := t.Kernel().VFS().OpenAt(t, t.Credentials(), &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/" + p)}, &vfs.OpenOptions{Flags: a[1].Uint()})
		if err != nil {
			return 0, nil, err
		}
		defer file.DecRef(t)
		s.mu.Lock()
		s.opens[p]++
		f.names[file] = fmt.Sprintf("%s#%d", p, s.opens[p])
		s.mu.Unlock()
		fd, err := t.NewFDFrom(0, file, kernel.FDFlags{})
		return uintptr(fd), nil, err
	}}
	table[rdSysIoctl] = kernel.Syscall{Name: "rdioctl", Fn: func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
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
		if _, err := t.CopyOutBytes(addr, make([]byte, rdScratchPages*hostarch.PageSize)); err != nil {
			return 0, nil, err
		}
		if _, err := t.CopyOutBytes(addr, rdParseIn(p.in, uint64(addr))); err != nil {
			return 0, nil, err
		}
		s.host.mu.Lock()
		s.host.scratch = uint64(addr)
		s.host.mu.Unlock()
		args := a
		args[2] = arch.SyscallArgument{Value: uintptr(addr)}
		r, err := file.Ioctl(t, t.MemoryManager(), 16, args)
		if p.outLen > 0 {
			out := make([]byte, p.outLen)
			if _, err := t.CopyInBytes(addr, out); err != nil {
				return 0, nil, err
			}
			s.result(t, "out="+rdOut(out, uint64(addr)))
		}
		return r, nil, err
	}}
	table[rdSysRead] = kernel.Syscall{Name: "rdread", Fn: func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		file := t.GetFile(a[0].Int())
		if file == nil {
			return 0, nil, linuxerr.EBADF
		}
		defer file.DecRef(t)
		buf := make([]byte, a[1].Int())
		n, err := file.Read(t, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
		if err == nil {
			s.result(t, "data="+hex.EncodeToString(buf[:n]))
		}
		return uintptr(n), nil, err
	}}
	table[rdSysWrite] = kernel.Syscall{Name: "rdwrite", Fn: func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		file := t.GetFile(a[0].Int())
		if file == nil {
			return 0, nil, linuxerr.EBADF
		}
		defer file.DecRef(t)
		n, err := file.Write(t, usermem.BytesIOSequence([]byte{1, 2, 3, 4}), vfs.WriteOptions{})
		return uintptr(n), nil, err
	}}
}

func (s *rdState) op(t *testing.T, line string) {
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
	switch fs[0] {
	case "ropen":
		// ropen TID NAME FLAGS
		idx := -1
		for i, p := range rdPaths {
			if p == fs[2] {
				idx = i
			}
		}
		fmt.Fprintf(f.w, "> %s\n", line)
		f.syscall(tid(), rdSysOpen, uint64(idx), n(3))
		f.dump()
	case "rioctl":
		// rioctl TID FD CMD IN OUTLEN
		fmt.Fprintf(f.w, "> %s\n", line)
		outLen, _ := strconv.Atoi(fs[5])
		s.mu.Lock()
		s.pending[kernel.ThreadID(tid())] = rdPending{in: fs[4], outLen: outLen}
		s.mu.Unlock()
		f.syscall(tid(), rdSysIoctl, n(2), n(3))
		f.dump()
	case "rread":
		// rread TID FD LEN
		fmt.Fprintf(f.w, "> %s\n", line)
		f.syscall(tid(), rdSysRead, n(2), n(3))
		f.dump()
	case "rwrite":
		// rwrite TID FD
		fmt.Fprintf(f.w, "> %s\n", line)
		f.syscall(tid(), rdSysWrite, n(2))
		f.dump()
	case "hwrite":
		fmt.Fprintf(f.w, "> %s\n", line)
		s.host.write(fs[1])
	case "hreply":
		// hreply ERRNO [r=VALUE] [ITEM ...]
		fmt.Fprintf(f.w, "> %s\n", line)
		r := rdReply{errno: unix.Errno(n(1))}
		for _, p := range fs[2:] {
			if strings.HasPrefix(p, "r=") {
				r.ret, _ = strconv.ParseInt(p[2:], 0, 64)
				continue
			}
			r.items = append(r.items, p)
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

// rdSupported sorts the driver list of a registration error, which Go builds
// from map order.
var rdSupported = regexp.MustCompile(`\(supported: \[([^\]]*)\]\)`)

func rdErr(err error) string {
	if err == nil {
		return "nil"
	}
	return rdSupported.ReplaceAllStringFunc(err.Error(), func(m string) string {
		names := strings.Fields(rdSupported.FindStringSubmatch(m)[1])
		sort.Strings(names)
		return "(supported: [" + strings.Join(names, " ") + "])"
	})
}

// setup registers the plug-ins and three devices (mlx5, efa, and irdma
// through the generic plug-in), and creates their nodes.
func (s *rdState) setup(t *testing.T) {
	f := s.f
	sctx := f.k.SupervisorContext()
	vfsObj := f.k.VFS()
	cxproxy.Init()
	efaproxy.Init()
	genericproxy.Init()
	for _, r := range []struct {
		dev, driver, abi string
		minor            uint32
	}{
		{"uverbs0", "mlx5_core", "6", 0},
		{"uverbs1", "efa", " 6\n", 1},
		{"uverbs2", "irdma", "6", 2},
		{"uverbs3", "bnxt_re", "6", 3},
		{"uverbs4", "mlx5_core", "5", 4},
		{"uverbs5", "mlx5_core", "", 5},
		{"uverbs6", "ice", "x6", 6},
	} {
		err := rdmaproxy.Register(vfsObj, r.dev, r.minor, r.driver, r.abi)
		fmt.Fprintf(f.w, "= drv register %s %s %q: %s\n", r.dev, r.driver, r.abi, rdErr(err))
	}
	fmt.Fprintf(f.w, "= drv lookup ice=%v i40e=%v other=%v\n", rdmaproxy.LookupDriver("ice") != nil, rdmaproxy.LookupDriver("i40e") != nil, rdmaproxy.LookupDriver("other") != nil)
	root := f.task(1).FSContext().RootDirectory()
	defer root.DecRef(sctx)
	for i, p := range rdPaths {
		if err := vfsObj.MknodAt(sctx, f.creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/" + p)},
			&vfs.MknodOptions{Mode: linux.ModeCharacterDevice | 0o666, DevMajor: ib.IB_UVERBS_MAJOR, DevMinor: uint32(i)}); err != nil {
			t.Fatalf("MknodAt(%s): %v", p, err)
		}
	}
}

// rdAttr is one attribute of a scripted request; data is hex of 8 bytes or
// "[+OFF]".
type rdAttr struct {
	id, ln, flags uint16
	data          string
}

func rdV(v uint64) string {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	return hex.EncodeToString(b[:])
}

func rdP(off int) string { return fmt.Sprintf("[+%d]", off) }

// rdReq formats a request header and its attributes, followed by extra
// "@OFF:HEX" payloads.
func rdReq(obj, meth uint16, attrs []rdAttr, extra ...string) string {
	return rdReqN(obj, meth, len(attrs), 24+16*len(attrs), attrs, extra...)
}

func rdReqN(obj, meth uint16, numAttrs, length int, attrs []rdAttr, extra ...string) string {
	var b [24]byte
	binary.LittleEndian.PutUint16(b[0:], uint16(length))
	binary.LittleEndian.PutUint16(b[2:], obj)
	binary.LittleEndian.PutUint16(b[4:], meth)
	binary.LittleEndian.PutUint16(b[6:], uint16(numAttrs))
	s := hex.EncodeToString(b[:])
	for _, a := range attrs {
		var h [8]byte
		binary.LittleEndian.PutUint16(h[0:], a.id)
		binary.LittleEndian.PutUint16(h[2:], a.ln)
		binary.LittleEndian.PutUint16(h[4:], a.flags)
		s += hex.EncodeToString(h[:]) + a.data
	}
	return s + strings.Join(extra, "")
}

func rdHex(n int, seed byte) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = seed + byte(i)
	}
	return hex.EncodeToString(b)
}

// rdScript builds the operations of rdmaproxy.txt. fds: 0 uverbs0 (mlx5),
// 1 uverbs1 (efa), 2 uverbs2 (generic).
func rdScript() []string {
	var l []string
	add := func(format string, args ...any) { l = append(l, fmt.Sprintf(format, args...)) }
	cmd := ib.RDMAVerbsIoctl
	ioctl := func(fd int, req string, out int) { add("rioctl 1 %d %#x %s %d", fd, cmd, req, out) }
	add("ropen 1 uverbs0 0x2")
	add("ropen 1 uverbs1 0x2")
	add("ropen 1 uverbs2 0x2")
	add("hopenfail 19")
	add("ropen 1 uverbs0 0x2")

	// Header checks.
	add("rioctl 1 0 0x1234 - 0")
	ioctl(0, rdReqN(ib.UVERBS_OBJECT_DEVICE, ib.UVERBS_METHOD_QUERY_CONTEXT, 65, 24+16*65, nil), 0)
	ioctl(0, rdReqN(ib.UVERBS_OBJECT_DEVICE, ib.UVERBS_METHOD_QUERY_CONTEXT, 1, 24, nil), 0)
	ioctl(0, rdReq(ib.UVERBS_OBJECT_DEVICE, 0x77, nil), 0)

	// GET_CONTEXT: outputs, a staged input, and a null output.
	add("hreply 0 o%d=03000000 o%d=0f00000000000000 r=0", ib.UVERBS_ATTR_GET_CONTEXT_NUM_COMP_VECTORS, ib.UVERBS_ATTR_GET_CONTEXT_CORE_SUPPORT)
	ioctl(0, rdReq(ib.UVERBS_OBJECT_DEVICE, ib.UVERBS_METHOD_GET_CONTEXT, []rdAttr{
		{ib.UVERBS_ATTR_GET_CONTEXT_NUM_COMP_VECTORS, 4, 0, rdP(1024)},
		{ib.UVERBS_ATTR_GET_CONTEXT_CORE_SUPPORT, 8, 0, rdP(1032)},
		{ib.UVERBS_ATTR_UHW_IN, 24, 0, rdP(1040)},
		{ib.UVERBS_ATTR_UHW_OUT, 0, 0, rdV(0x1234)},
	}, "@1040:"+rdHex(24, 0x10)), 1100)
	// Unsupported attributes: mandatory on a write-fallback method, mandatory
	// elsewhere, and optional.
	ioctl(0, rdReq(ib.UVERBS_OBJECT_DEVICE, ib.UVERBS_METHOD_GET_CONTEXT, []rdAttr{
		{ib.UVERBS_ATTR_GET_CONTEXT_FD_ARR, 8, ib.UVERBS_ATTR_F_MANDATORY, rdV(0)},
	}), 0)
	ioctl(0, rdReq(ib.UVERBS_OBJECT_DEVICE, ib.UVERBS_METHOD_QUERY_CONTEXT, []rdAttr{
		{0x99, 8, ib.UVERBS_ATTR_F_MANDATORY, rdV(0)},
	}), 0)
	ioctl(0, rdReq(ib.UVERBS_OBJECT_DEVICE, ib.UVERBS_METHOD_QUERY_CONTEXT, []rdAttr{
		{0x99, 8, 0, rdV(0)},
	}), 0)
	// A host error leaves outputs uncopied and restores the attributes.
	add("hreply 5")
	ioctl(0, rdReq(ib.UVERBS_OBJECT_DEVICE, ib.UVERBS_METHOD_QUERY_PORT, []rdAttr{
		{ib.UVERBS_ATTR_QUERY_PORT_PORT_NUM, 1, 0, rdV(1)},
		{ib.UVERBS_ATTR_QUERY_PORT_RESP, 16, 0, rdP(1024)},
	}, "@1024:"+rdHex(16, 0xa0)), 1040)
	// A bad staged pointer.
	ioctl(0, rdReq(ib.UVERBS_OBJECT_DEVICE, ib.UVERBS_METHOD_QUERY_GID_ENTRY, []rdAttr{
		{ib.UVERBS_ATTR_QUERY_GID_ENTRY_FLAGS, 16, 0, rdV(0x10)},
	}), 0)
	// Inline and handle attributes with lengths.
	ioctl(0, rdReq(ib.UVERBS_OBJECT_MR, ib.UVERBS_METHOD_REG_MR, []rdAttr{
		{ib.UVERBS_ATTR_REG_MR_ADDR, 16, 0, rdP(1024)},
	}), 0)
	ioctl(0, rdReq(ib.UVERBS_OBJECT_PD, ib.UVERBS_METHOD_PD_DESTROY, []rdAttr{
		{ib.UVERBS_ATTR_DESTROY_PD_HANDLE, 4, 0, rdV(1)},
	}), 0)

	// The async event FD.
	add("hreply 0 f%d=async", ib.UVERBS_ATTR_ASYNC_EVENT_ALLOC_FD_HANDLE)
	ioctl(0, rdReq(ib.UVERBS_OBJECT_ASYNC_EVENT, ib.UVERBS_METHOD_ASYNC_EVENT_ALLOC, []rdAttr{
		{ib.UVERBS_ATTR_ASYNC_EVENT_ALLOC_FD_HANDLE, 0, 0, rdV(0)},
	}), 40)
	add("rread 1 3 16")
	add("hwrite async#1")
	add("rread 1 3 16")
	add("rread 1 3 0")
	// A completion queue with mlx5 buffers, an event channel, and an
	// unsupported attribute.
	add("hreply 0 d%d=5 o%d=ff000000", ib.UVERBS_ATTR_CREATE_CQ_HANDLE, ib.UVERBS_ATTR_CREATE_CQ_RESP_CQE)
	cq := func(evfd uint64, extra ...rdAttr) string {
		return rdReq(ib.UVERBS_OBJECT_CQ, ib.UVERBS_METHOD_CQ_CREATE, append([]rdAttr{
			{ib.UVERBS_ATTR_CREATE_CQ_HANDLE, 0, 0, rdV(0)},
			{ib.UVERBS_ATTR_CREATE_CQ_CQE, 4, 0, rdV(256)},
			{ib.UVERBS_ATTR_CREATE_CQ_COMP_CHANNEL, 0, 0, rdV(evfd)},
			{ib.UVERBS_ATTR_CREATE_CQ_RESP_CQE, 4, 0, rdP(1024)},
			{ib.UVERBS_ATTR_UHW_IN, 32, 0, rdP(1040)},
		}, extra...), "@1040:"+rdP(4096+64)+rdP(3*4096)+rdHex(16, 0x40), "@4160:"+rdHex(64, 0x80), "@12288:"+rdHex(16, 0xc0))
	}
	ioctl(0, cq(3), 1100)
	ioctl(0, cq(0), 0)
	ioctl(0, cq(9), 0)
	ioctl(0, cq(3, rdAttr{ib.UVERBS_ATTR_CREATE_CQ_BUF_UMEM, 0, 0, rdV(0)}), 0)
	ioctl(0, rdReq(ib.UVERBS_OBJECT_CQ, ib.UVERBS_METHOD_CQ_DESTROY, []rdAttr{
		{ib.UVERBS_ATTR_DESTROY_CQ_HANDLE, 0, 0, rdV(5)},
		{ib.UVERBS_ATTR_DESTROY_CQ_RESP, 8, 0, rdP(1024)},
	}), 0)
	// QP creates with unsupported modes.
	qp := func(attrs ...rdAttr) string {
		return rdReq(ib.UVERBS_OBJECT_QP, ib.UVERBS_METHOD_QP_CREATE, append([]rdAttr{
			{ib.UVERBS_ATTR_CREATE_QP_HANDLE, 0, 0, rdV(0)},
		}, attrs...))
	}
	ioctl(0, qp(rdAttr{ib.UVERBS_ATTR_CREATE_QP_TYPE, 8, 0, rdV(ib.IB_UVERBS_QPT_RAW_PACKET)}), 0)
	ioctl(0, qp(rdAttr{ib.UVERBS_ATTR_CREATE_QP_TYPE, 4, 0, rdV(2)}), 0)
	ioctl(0, qp(rdAttr{ib.UVERBS_ATTR_CREATE_QP_SOURCE_QPN, 4, 0, rdV(1)}), 0)
	add("hreply 0 d%d=6", ib.UVERBS_ATTR_CREATE_QP_HANDLE)
	ioctl(0, qp(rdAttr{ib.UVERBS_ATTR_CREATE_QP_TYPE, 8, 0, rdV(2)}), 0)

	// Memory registration through the ioctl and write paths.
	add("hreply 0 d%d=7 o%d=11111111 o%d=22222222", ib.UVERBS_ATTR_REG_MR_HANDLE, ib.UVERBS_ATTR_REG_MR_RESP_LKEY, ib.UVERBS_ATTR_REG_MR_RESP_RKEY)
	regmr := func(fd uint64) string {
		return rdReq(ib.UVERBS_OBJECT_MR, ib.UVERBS_METHOD_REG_MR, []rdAttr{
			{ib.UVERBS_ATTR_REG_MR_HANDLE, 0, 0, rdV(0)},
			{ib.UVERBS_ATTR_REG_MR_PD_HANDLE, 0, 0, rdV(1)},
			{ib.UVERBS_ATTR_REG_MR_ADDR, 8, 0, rdP(4096 + 100)},
			{ib.UVERBS_ATTR_REG_MR_LENGTH, 8, 0, rdV(5000)},
			{ib.UVERBS_ATTR_REG_MR_FD, 0, 0, rdV(fd)},
			{ib.UVERBS_ATTR_REG_MR_RESP_LKEY, 4, 0, rdP(1024)},
			{ib.UVERBS_ATTR_REG_MR_RESP_RKEY, 4, 0, rdP(1028)},
		}, "@4196:"+rdHex(64, 0x30))
	}
	ioctl(0, regmr(^uint64(0)), 1040)
	ioctl(0, regmr(0), 0)
	ioctl(0, rdReq(ib.UVERBS_OBJECT_MR, ib.UVERBS_METHOD_MR_DESTROY, []rdAttr{
		{ib.UVERBS_ATTR_DESTROY_MR_HANDLE, 0, 0, rdV(7)},
	}), 0)
	ioctl(0, rdReq(ib.UVERBS_OBJECT_MR, ib.UVERBS_METHOD_REG_DMABUF_MR, []rdAttr{
		{ib.UVERBS_ATTR_REG_DMABUF_MR_FD, 4, 0, rdV(0)},
	}), 0)
	ioctl(0, rdReq(ib.UVERBS_OBJECT_MR, ib.UVERBS_METHOD_REG_DMABUF_MR, []rdAttr{
		{ib.UVERBS_ATTR_REG_DMABUF_MR_HANDLE, 0, 0, rdV(0)},
	}), 0)
	write := func(wcmd uint64, attrs ...rdAttr) string {
		return rdReq(ib.UVERBS_OBJECT_DEVICE, ib.UVERBS_METHOD_INVOKE_WRITE, append([]rdAttr{
			{ib.UVERBS_ATTR_WRITE_CMD, 4, 0, rdV(wcmd)},
		}, attrs...), "@1040:"+rdV(0)+rdP(4096+8)+rdV(64)+rdV(0x5000)+"0100000007000000", "@4104:"+rdHex(64, 0x50))
	}
	add("hreply 0 r=0")
	ioctl(0, write(ib.IB_USER_VERBS_CMD_QUERY_DEVICE, rdAttr{ib.UVERBS_ATTR_CORE_OUT, 16, 0, rdP(1024)}), 0)
	ioctl(0, write(0x55), 0)
	add("hreply 0 o%d=090000000a0000000b000000", ib.UVERBS_ATTR_CORE_OUT)
	ioctl(0, write(ib.IB_USER_VERBS_CMD_REG_MR,
		rdAttr{ib.UVERBS_ATTR_CORE_IN, 40, 0, rdP(1040)},
		rdAttr{ib.UVERBS_ATTR_CORE_OUT, 12, 0, rdP(1024)}), 1040)
	ioctl(0, write(ib.IB_USER_VERBS_CMD_DEREG_MR, rdAttr{ib.UVERBS_ATTR_CORE_IN, 4, 0, rdV(9)}), 0)
	add("hreply 0 of%d=0:cc", ib.UVERBS_ATTR_CORE_OUT)
	ioctl(0, write(ib.IB_USER_VERBS_CMD_CREATE_COMP_CHANNEL, rdAttr{ib.UVERBS_ATTR_CORE_OUT, 4, 0, rdP(1024)}), 1028)
	ioctl(0, write(ib.IB_USER_VERBS_CMD_CREATE_COMP_CHANNEL, rdAttr{ib.UVERBS_ATTR_CORE_OUT, 2, 0, rdP(1024)}), 0)

	// Vendor schemas: the mlx5 UAR on mlx5 and on efa, the efa MR query,
	// and a generic CQ create.
	uar := rdReq(ib.MLX5_IB_OBJECT_UAR, ib.MLX5_IB_METHOD_UAR_OBJ_ALLOC, []rdAttr{
		{ib.MLX5_IB_ATTR_UAR_OBJ_ALLOC_HANDLE, 0, 0, rdV(0)},
		{ib.MLX5_IB_ATTR_UAR_OBJ_ALLOC_TYPE, 4, 0, rdV(1)},
		{ib.MLX5_IB_ATTR_UAR_OBJ_ALLOC_MMAP_OFFSET, 8, 0, rdP(1024)},
	})
	add("hreply 0 d%d=3 o%d=0010000000000000", ib.MLX5_IB_ATTR_UAR_OBJ_ALLOC_HANDLE, ib.MLX5_IB_ATTR_UAR_OBJ_ALLOC_MMAP_OFFSET)
	ioctl(0, uar, 1032)
	ioctl(1, uar, 0)
	add("hreply 0 o%d=01000000", ib.EFA_IB_ATTR_QUERY_MR_RESP_RECV_IC_ID)
	ioctl(1, rdReq(ib.UVERBS_OBJECT_MR, ib.EFA_IB_METHOD_MR_QUERY, []rdAttr{
		{ib.EFA_IB_ATTR_QUERY_MR_HANDLE, 0, 0, rdV(4)},
		{ib.EFA_IB_ATTR_QUERY_MR_RESP_RECV_IC_ID, 2, 0, rdP(1024)},
	}), 1026)
	add("hreply 0 d%d=8", ib.UVERBS_ATTR_CREATE_CQ_HANDLE)
	ioctl(2, rdReq(ib.UVERBS_OBJECT_CQ, ib.UVERBS_METHOD_CQ_CREATE, []rdAttr{
		{ib.UVERBS_ATTR_CREATE_CQ_HANDLE, 0, 0, rdV(0)},
		{ib.UVERBS_ATTR_UHW_IN, 16, 0, rdP(1040)},
	}, "@1040:"+rdP(4096)+rdV(0)), 0)

	// Reads and writes of the uverbs file, and teardown with a registered MR
	// left behind.
	add("rread 1 0 8")
	add("rwrite 1 0")
	add("hreply 0 d%d=12", ib.UVERBS_ATTR_REG_MR_HANDLE)
	ioctl(0, regmr(^uint64(0)), 0)
	add("close 1 3")
	add("close 1 0")
	add("close 1 1")
	add("close 1 2")
	add("killall 0")
	return l
}

func TestGoldenRdmaproxy(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_RDMAPROXY")
	if dir == "" {
		t.Skip("GVX_GOLDEN_RDMAPROXY is not set")
	}
	host := &rdHost{names: make(map[int]string), opens: make(map[string]int)}
	rdmaproxy.HostSyscall, rdmaproxy.HostSyscall6, rdmaproxy.HostClose = host.syscall, host.syscall6, host.close
	rdmaproxy.HostGoferClient = func(ctx context.Context) *devutil.GoferClient { return &devutil.GoferClient{} }
	rdmaproxy.HostGoferOpenAt = func(_ *devutil.GoferClient, ctx context.Context, name string, flags uint32) (int, error) {
		return host.goferOpenAt(ctx, name, flags)
	}
	s := &rdState{
		host:    host,
		pending: make(map[kernel.ThreadID]rdPending),
		scratch: make(map[any]hostarch.Addr),
		opens:   make(map[string]int),
	}
	kernelExtraSyscalls = s.syscalls
	defer func() { kernelExtraSyscalls = nil }()
	file, err := os.Create(filepath.Join(dir, "rdmaproxy.txt"))
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(file)
	f := newKernelFixture(t, w)
	s.setup(t)
	f.dump()
	for _, line := range rdScript() {
		s.op(t, line)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	file.Close()
}
