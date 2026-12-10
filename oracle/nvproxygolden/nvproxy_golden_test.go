//go:build ignore

// This file is not part of the oracle build. oracle/golden_nvproxy.go copies
// it, with the kernel fixture of kernelgolden, into a temporary package, and
// writes a shadow copy of pkg/sentry/devices/nvproxy beside it whose host
// system calls go through replaceable functions. There is no GPU here, so a
// scripted host answers the proxy's ioctls.
//
// abis.txt lists the driver ABI tables per version. frontend.txt drives the
// frontend, UVM, and UVM tools devices on the kernel fixture: each host call
// prints an "  h" line with the parameters the proxy passed, where host
// pointers are replaced by their pointees and host fds by names.
// tests/Gvx.Tests/NvproxyGoldenTests.cs replays both.

package kernelgolden

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/abi/nvgpu"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/rand"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/devices/nvproxy/nvconf"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"

	"gvx.oracle/statecanon"
	"gvx.oracle/NVPROXYTMP/nvproxy"
)

// System call numbers of the extra handlers.
const (
	nvSysOpen  = 1000
	nvSysIoctl = 1001
)

// nvField is a field of a parameter struct the host reads: a host pointer
// with its pointee's size and fields, or a host fd.
type nvField struct {
	off  int
	fd   int // 0: pointer; 4 or 8: an fd of that width
	size func(b []byte) int
	sub  func(b []byte) []nvField
}

func u32(b []byte, off int) uint32 { return binary.LittleEndian.Uint32(b[off:]) }
func u64(b []byte, off int) uint64 { return binary.LittleEndian.Uint64(b[off:]) }

func fixed(n int) func([]byte) int { return func([]byte) int { return n } }

func sizeAt32(off, mul int) func([]byte) int {
	return func(b []byte) int { return int(u32(b, off)) * mul }
}

// nvAllocSize returns the size of the allocation parameters of a class at
// the driver version the script uses, or -1 if the host does not read them.
func nvAllocSize(class uint32) int {
	switch class {
	case nvgpu.NV01_ROOT, nvgpu.NV01_ROOT_NON_PRIV, nvgpu.NV01_ROOT_CLIENT:
		return 4
	case nvgpu.NV01_DEVICE_0:
		return (*nvgpu.NV0080_ALLOC_PARAMETERS)(nil).SizeBytes()
	case nvgpu.NV20_SUBDEVICE_0:
		return (*nvgpu.NV2080_ALLOC_PARAMETERS)(nil).SizeBytes()
	case nvgpu.NV01_EVENT_OS_EVENT:
		return (*nvgpu.NV0005_ALLOC_PARAMETERS)(nil).SizeBytes()
	case nvgpu.NV01_MEMORY_SYSTEM:
		return (*nvgpu.NV_MEMORY_ALLOCATION_PARAMS_V545)(nil).SizeBytes()
	}
	return -1
}

func nvCtrlFields(cmd uint32) []nvField {
	switch cmd {
	case nvgpu.NV0000_CTRL_CMD_SYSTEM_GET_BUILD_VERSION:
		s := sizeAt32(0, 1)
		return []nvField{{off: 8, size: s}, {off: 16, size: s}, {off: 24, size: s}}
	case nvgpu.NV0080_CTRL_CMD_GPU_GET_CLASSLIST:
		return []nvField{{off: 8, size: sizeAt32(0, 4)}}
	case nvgpu.NV83DE_CTRL_CMD_DEBUG_READ_MEMORY, nvgpu.NV83DE_CTRL_CMD_DEBUG_WRITE_MEMORY:
		return []nvField{{off: 16, size: sizeAt32(4, 1)}}
	}
	return nil
}

// nvFields returns the host pointers and fds of the parameters of a host
// ioctl.
func nvFields(cmd uint32, b []byte) []nvField {
	if cmd>>8&0xff == nvgpu.NV_IOCTL_MAGIC {
		switch cmd & 0xff {
		case nvgpu.NV_ESC_RM_CONTROL:
			return []nvField{{off: 16, size: sizeAt32(24, 1), sub: func([]byte) []nvField { return nvCtrlFields(u32(b, 8)) }}}
		case nvgpu.NV_ESC_RM_ALLOC:
			class := u32(b, 12)
			fs := []nvField{{off: 16, size: fixed(nvAllocSize(class))}, {off: 24, size: fixed(4)}}
			if class == nvgpu.NV01_EVENT_OS_EVENT {
				fs[0].sub = func([]byte) []nvField { return []nvField{{off: 16, fd: 8}} }
			}
			return fs
		case nvgpu.NV_ESC_RM_ALLOC_MEMORY:
			if u32(b, 12) == nvgpu.NV01_MEMORY_SYSTEM_OS_DESCRIPTOR {
				return []nvField{{off: 24, size: func(b []byte) int { return int(u64(b, 32)) + 1 }}}
			}
			return []nvField{{off: 48, fd: 4}}
		case nvgpu.NV_ESC_RM_MAP_MEMORY:
			return []nvField{{off: 48, fd: 4}}
		case nvgpu.NV_ESC_REGISTER_FD:
			return []nvField{{off: 0, fd: 4}}
		case nvgpu.NV_ESC_ALLOC_OS_EVENT, nvgpu.NV_ESC_FREE_OS_EVENT:
			return []nvField{{off: 8, fd: 4}}
		case nvgpu.NV_ESC_RM_GET_EVENT_DATA:
			return []nvField{{off: 0, size: fixed((*nvgpu.NvUnixEvent)(nil).SizeBytes())}}
		case nvgpu.NV_ESC_RM_VID_HEAP_CONTROL:
			if u32(b, 8) == nvgpu.NVOS32_FUNCTION_ALLOC_SIZE {
				return []nvField{{off: 40 + 80, size: fixed(8)}}
			}
		}
		return nil
	}
	switch cmd {
	case nvgpu.UVM_MM_INITIALIZE:
		return []nvField{{off: 0, fd: 4}}
	case nvgpu.UVM_REGISTER_GPU:
		return []nvField{{off: int(unsafe.Offsetof(nvgpu.UVM_REGISTER_GPU_PARAMS{}.RMCtrlFD)), fd: 4}}
	case nvgpu.UVM_TOOLS_GET_PROCESSOR_UUID_TABLE:
		return []nvField{{off: 0, size: fixed(nvgpu.UVM_MAX_PROCESSORS_V1 * 16)}}
	case nvgpu.UVM_TOOLS_GET_PROCESSOR_UUID_TABLE_V2:
		return []nvField{{off: 0, size: fixed(nvgpu.UVM_MAX_PROCESSORS * 16)}}
	}
	return nil
}

// nvUvmSizes are the parameter sizes of the UVM ioctls the script issues.
var nvUvmSizes = map[uint32]int{
	nvgpu.UVM_INITIALIZE:                        (*nvgpu.UVM_INITIALIZE_PARAMS)(nil).SizeBytes(),
	nvgpu.UVM_MM_INITIALIZE:                     (*nvgpu.UVM_MM_INITIALIZE_PARAMS)(nil).SizeBytes(),
	nvgpu.UVM_PAGEABLE_MEM_ACCESS:               (*nvgpu.UVM_PAGEABLE_MEM_ACCESS_PARAMS)(nil).SizeBytes(),
	nvgpu.UVM_REGISTER_GPU:                      (*nvgpu.UVM_REGISTER_GPU_PARAMS)(nil).SizeBytes(),
	nvgpu.UVM_TOOLS_GET_PROCESSOR_UUID_TABLE:    (*nvgpu.UVM_TOOLS_GET_PROCESSOR_UUID_TABLE_PARAMS)(nil).SizeBytes(),
	nvgpu.UVM_TOOLS_GET_PROCESSOR_UUID_TABLE_V2: (*nvgpu.UVM_TOOLS_GET_PROCESSOR_UUID_TABLE_PARAMS)(nil).SizeBytes(),
}

// nvData formats host data as nvOut does, up to 64 bytes, else the length
// and the FNV-1a hash of that text.
func nvData(b []byte, scratch uint64) string {
	t := nvOut(b, scratch)
	if len(b) <= 64 {
		return t
	}
	h := fnv.New32a()
	h.Write([]byte(t))
	return fmt.Sprintf("len=%d,fnv=%08x", len(b), h.Sum32())
}

// nvReply is a scripted host ioctl result: an errno, and patches written to
// the parameters (target 0) or to the pointee of the target'th pointer.
type nvReply struct {
	errno   unix.Errno
	patches []nvPatch
}

type nvPatch struct {
	target, off int
	data        []byte
}

// nvHost is the scripted host.
type nvHost struct {
	mu      sync.Mutex
	names   map[int]string
	opens   map[string]int
	log     []string
	replies []nvReply
	openErr unix.Errno
	// The scratch block of the task in an ioctl.
	scratch uint64
}

func (h *nvHost) logf(format string, args ...any) {
	h.log = append(h.log, fmt.Sprintf(format, args...))
}

func (h *nvHost) fdName(fd uint64) string {
	if n, ok := h.names[int(int32(fd))]; ok {
		return n
	}
	return strconv.FormatInt(int64(int32(fd)), 10)
}

func (h *nvHost) openat(dirfd int, path string, flags int, mode uint32) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.openErr != 0 {
		err := h.openErr
		h.openErr = 0
		h.logf("open %s flags=%#x = %d", path, flags, -int(err))
		return -1, err
	}
	fd, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		panic(err)
	}
	base := filepath.Base(path)
	h.opens[base]++
	name := fmt.Sprintf("%s#%d", base, h.opens[base])
	h.names[fd] = name
	h.logf("open %s flags=%#x = %s", path, flags, name)
	return fd, nil
}

func (h *nvHost) close(fd int) error {
	h.mu.Lock()
	h.logf("close %s", h.fdName(uint64(fd)))
	delete(h.names, fd)
	h.mu.Unlock()
	return unix.Close(fd)
}

// describe formats a parameter block, replacing pointers and fds, and
// appends its pointees.
func (h *nvHost) describe(prefix string, b []byte, fields []nvField, out *[]string) string {
	c := append([]byte(nil), b...)
	var extra []string
	for _, f := range fields {
		if f.off+8 > len(c) && f.fd != 4 || f.off+4 > len(c) {
			continue
		}
		switch f.fd {
		case 4:
			extra = append(extra, fmt.Sprintf("%sfd%d=%s", prefix, f.off, h.fdName(uint64(u32(b, f.off)))))
			copy(c[f.off:], []byte{0xff, 0xff, 0xff, 0xff})
			continue
		case 8:
			extra = append(extra, fmt.Sprintf("%sfd%d=%s", prefix, f.off, h.fdName(u64(b, f.off))))
			copy(c[f.off:], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
			continue
		}
		p := u64(b, f.off)
		copy(c[f.off:], make([]byte, 8))
		name := fmt.Sprintf("%sp%d", prefix, f.off)
		if p == 0 {
			extra = append(extra, name+"=nil")
			continue
		}
		n := f.size(b)
		if n < 0 {
			extra = append(extra, name+"=set")
			continue
		}
		pointee := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(p))), n)
		var sub []nvField
		if f.sub != nil {
			sub = f.sub(pointee)
		}
		var subOut []string
		desc := h.describe(name+".", pointee, sub, &subOut)
		extra = append(extra, name+"="+desc)
		extra = append(extra, subOut...)
	}
	*out = append(*out, extra...)
	return nvData(c, h.scratch)
}

// nvRegions lists the pointees of a parameter block depth-first: reply
// target k patches the k'th.
func nvRegions(b []byte, fields []nvField, out *[][]byte) {
	for _, f := range fields {
		if f.fd != 0 || f.off+8 > len(b) {
			continue
		}
		p := u64(b, f.off)
		n := f.size(b)
		if p == 0 || n < 0 {
			continue
		}
		pointee := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(p))), n)
		*out = append(*out, pointee)
		if f.sub != nil {
			nvRegions(pointee, f.sub(pointee), out)
		}
	}
}

// patch applies a reply to the parameter block at b.
func (h *nvHost) patch(b []byte, fields []nvField, r nvReply) {
	var regions [][]byte
	nvRegions(b, fields, &regions)
	for _, pt := range r.patches {
		dst := b
		if pt.target > 0 {
			dst = regions[pt.target-1]
		}
		copy(dst[pt.off:], pt.data)
	}
}

func (h *nvHost) ioctl(fd, cmd, arg uintptr) (uintptr, uintptr, unix.Errno) {
	h.mu.Lock()
	defer h.mu.Unlock()
	c := uint32(cmd)
	size := 0
	if c>>8&0xff == nvgpu.NV_IOCTL_MAGIC {
		size = int(linux.IOC_SIZE(c))
	} else {
		size = nvUvmSizes[c]
	}
	var b []byte
	var fields []nvField
	line := fmt.Sprintf("ioctl %s %#x", h.fdName(uint64(fd)), c)
	if arg != 0 && size > 0 {
		b = unsafe.Slice((*byte)(unsafe.Pointer(arg)), size)
		fields = nvFields(c, b)
		var extra []string
		line += " " + h.describe("", b, fields, &extra)
		if len(extra) > 0 {
			line += " " + strings.Join(extra, " ")
		}
	} else if arg == 0 {
		line += " nil"
	}
	var r nvReply
	if len(h.replies) > 0 {
		r = h.replies[0]
		h.replies = h.replies[1:]
	}
	if r.errno != 0 {
		h.logf("%s = %d", line, -int(r.errno))
		return ^uintptr(0), 0, r.errno
	}
	if b != nil {
		h.patch(b, fields, r)
	}
	h.logf("%s = 0", line)
	return 0, 0, 0
}

func (h *nvHost) syscall(trap, a1, a2, a3 uintptr) (uintptr, uintptr, unix.Errno) {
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
	}
	return unix.Syscall(trap, a1, a2, a3)
}

func (h *nvHost) syscall6(trap, a1, a2, a3, a4, a5, a6 uintptr) (uintptr, uintptr, unix.Errno) {
	h.mu.Lock()
	switch trap {
	case unix.SYS_MMAP:
		h.logf("mmap len=%#x prot=%#x flags=%#x fd=%s", a2, a3, a4, h.fdName(uint64(a5)))
	case unix.SYS_MREMAP:
		h.logf("mremap len=%#x flags=%#x", a3, a4)
	}
	h.mu.Unlock()
	return unix.Syscall6(trap, a1, a2, a3, a4, a5, a6)
}

func (h *nvHost) drain() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	l := h.log
	h.log = nil
	return l
}

// nvState is the extra state of the nvproxy golden.
type nvState struct {
	f       *kernelFixture
	host    *nvHost
	mu      sync.Mutex
	pending map[kernel.ThreadID]nvPending
	scratch map[any]hostarch.Addr
	opens   map[string]int
}

type nvPending struct {
	in     string
	outLen int
}

// nvPaths are the device files the open handler can open, in the tmpfs root.
var nvPaths = []string{"nvidiactl", "nvidia0", "nvidia1", "nvidia-uvm", "nvidia-uvm-tools", "null"}

// nvParseIn lays out an input description in a scratch block: hex bytes,
// "[+OFF]" for the 8-byte address scratch+OFF, and "@OFF:" to continue at
// scratch+OFF. "-" is nothing.
func nvParseIn(in string, scratch uint64) ([]byte, error) {
	buf := make([]byte, 0, 256)
	pos := 0
	put := func(b []byte) {
		for len(buf) < pos+len(b) {
			buf = append(buf, 0)
		}
		copy(buf[pos:], b)
		pos += len(b)
	}
	if in == "-" {
		return nil, nil
	}
	for i := 0; i < len(in); {
		switch {
		case in[i] == '[':
			j := strings.IndexByte(in[i:], ']')
			off, err := strconv.ParseUint(in[i+2:i+j], 0, 64)
			if err != nil {
				return nil, err
			}
			var a [8]byte
			binary.LittleEndian.PutUint64(a[:], scratch+off)
			put(a[:])
			i += j + 1
		case in[i] == '@':
			j := strings.IndexByte(in[i:], ':')
			off, err := strconv.ParseUint(in[i+1:i+j], 0, 64)
			if err != nil {
				return nil, err
			}
			pos = int(off)
			i += j + 1
		default:
			b, err := hex.DecodeString(in[i : i+2])
			if err != nil {
				return nil, err
			}
			put(b)
			i += 2
		}
	}
	return buf, nil
}

// nvOut formats guest output, replacing 8-byte scratch addresses with
// "[+OFF]".
func nvOut(b []byte, scratch uint64) string {
	var sb strings.Builder
	for i := 0; i < len(b); {
		if i%8 == 0 && i+8 <= len(b) {
			v := u64(b, i)
			if v >= scratch && v < scratch+hostarch.PageSize {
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

func (s *nvState) take(t *kernel.Task) nvPending {
	tid := s.f.k.TaskSet().Root.IDOfTask(t)
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.pending[tid]
	delete(s.pending, tid)
	return p
}

func (s *nvState) result(t *kernel.Task, text string) {
	f := s.f
	f.waitMu.Lock()
	f.waits[f.k.TaskSet().Root.IDOfTask(t)] = text
	f.waitMu.Unlock()
}

func (s *nvState) syscalls(f *kernelFixture, table map[uintptr]kernel.Syscall) {
	s.f = f
	table[nvSysOpen] = kernel.Syscall{Name: "nvopen", Fn: func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		name := nvPaths[a[0].Int()]
		root := t.FSContext().RootDirectory()
		defer root.DecRef(t)
		file, err := t.Kernel().VFS().OpenAt(t, t.Credentials(), &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/" + name)}, &vfs.OpenOptions{Flags: a[1].Uint()})
		if err != nil {
			return 0, nil, err
		}
		defer file.DecRef(t)
		s.mu.Lock()
		s.opens[name]++
		f.names[file] = fmt.Sprintf("%s#%d", name, s.opens[name])
		s.mu.Unlock()
		fd, err := t.NewFDFrom(0, file, kernel.FDFlags{})
		return uintptr(fd), nil, err
	}}
	table[nvSysIoctl] = kernel.Syscall{Name: "nvioctl", Fn: func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		p := s.take(t)
		file := t.GetFile(a[0].Int())
		if file == nil {
			return 0, nil, linuxerr.EBADF
		}
		defer file.DecRef(t)
		mm := t.MemoryManager()
		s.mu.Lock()
		addr, ok := s.scratch[mm]
		s.mu.Unlock()
		if !ok {
			var err error
			addr, err = mm.MMap(t, memmap.MMapOpts{Length: hostarch.PageSize, Private: true, Perms: hostarch.ReadWrite, MaxPerms: hostarch.AnyAccess})
			if err != nil {
				return 0, nil, err
			}
			s.mu.Lock()
			s.scratch[mm] = addr
			s.mu.Unlock()
		}
		data, err := nvParseIn(p.in, uint64(addr))
		if err != nil {
			panic(err)
		}
		if _, err := t.CopyOutBytes(addr, make([]byte, hostarch.PageSize)); err != nil {
			return 0, nil, err
		}
		if _, err := t.CopyOutBytes(addr, data); err != nil {
			return 0, nil, err
		}
		s.host.mu.Lock()
		s.host.scratch = uint64(addr)
		s.host.mu.Unlock()
		args := a
		args[2] = arch.SyscallArgument{Value: uintptr(addr)}
		r, err := file.Ioctl(t, t.MemoryManager(), 16, args)
		if err == nil && p.outLen > 0 {
			out := make([]byte, p.outLen)
			if _, err := t.CopyInBytes(addr, out); err != nil {
				return 0, nil, err
			}
			s.result(t, "out="+nvOut(out, uint64(addr)))
		}
		return r, nil, err
	}}
}

// nvHexBytes parses "s:text", "-", or hex.
func nvHexBytes(t *testing.T, s string) []byte {
	if s == "-" {
		return nil
	}
	if strings.HasPrefix(s, "s:") {
		return []byte(s[2:])
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad data %q", s)
	}
	return b
}

func (s *nvState) op(t *testing.T, line string) {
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
	case "nvopen":
		// nvopen TID NAME FLAGS
		idx := -1
		for i, p := range nvPaths {
			if p == fs[2] {
				idx = i
			}
		}
		fmt.Fprintf(f.w, "> %s\n", line)
		f.syscall(tid(), nvSysOpen, uint64(idx), n(3))
		f.dump()
	case "nvioctl":
		// nvioctl TID FD CMD IN OUTLEN
		fmt.Fprintf(f.w, "> %s\n", line)
		outLen, _ := strconv.Atoi(fs[5])
		s.mu.Lock()
		s.pending[kernel.ThreadID(tid())] = nvPending{in: fs[4], outLen: outLen}
		s.mu.Unlock()
		f.syscall(tid(), nvSysIoctl, n(2), n(3))
		f.dump()
	case "hreply":
		// hreply ERRNO [TARGET:OFF:HEX ...]: queues the result of the next
		// host ioctl.
		fmt.Fprintf(f.w, "> %s\n", line)
		r := nvReply{errno: unix.Errno(n(1))}
		for _, p := range fs[2:] {
			parts := strings.Split(p, ":")
			target, _ := strconv.Atoi(parts[0])
			off, _ := strconv.Atoi(parts[1])
			r.patches = append(r.patches, nvPatch{target: target, off: off, data: nvHexBytes(t, parts[2])})
		}
		s.host.mu.Lock()
		s.host.replies = append(s.host.replies, r)
		s.host.mu.Unlock()
	case "hopenfail":
		// hopenfail ERRNO: fails the next host open.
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

// setup registers nvproxy at the latest driver version and creates device
// nodes in the tmpfs root.
func (s *nvState) setup(t *testing.T) {
	f := s.f
	sctx := f.k.SupervisorContext()
	vfsObj := f.k.VFS()
	caps := nvconf.CapCompute | nvconf.CapUtility | nvconf.CapProfiling
	info, err := nvproxy.Register(vfsObj, &nvproxy.Options{
		DriverVersion: nvproxy.LatestDriver(),
		DriverCaps:    caps,
		HostSettings:  &nvconf.HostSettings{ProcDriverNvidiaParams: "ModifyDeviceFiles: 1\nX: 2\n"},
	})
	if err != nil {
		t.Fatalf("nvproxy.Register: %v", err)
	}
	fmt.Fprintf(f.w, "= drv register %s uvm=%d tools=%v caps=%d\n", nvproxy.LatestDriver(), info.UVMDevMajor, info.HaveUVMTools, info.CapsDevMajor)
	pi := nvproxy.ProcfsInfoFromVFS(vfsObj)
	fmt.Fprintf(f.w, "= drv procfs params=%q\n", pi.StaticFiles["params"])
	root := f.task(1).FSContext().RootDirectory()
	defer root.DecRef(sctx)
	for _, d := range []struct {
		path         string
		major, minor uint32
	}{
		{"/nvidiactl", nvgpu.NV_MAJOR_DEVICE_NUMBER, nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE},
		{"/nvidia0", nvgpu.NV_MAJOR_DEVICE_NUMBER, 0},
		{"/nvidia1", nvgpu.NV_MAJOR_DEVICE_NUMBER, 1},
		{"/nvidia-uvm", info.UVMDevMajor, nvgpu.NVIDIA_UVM_PRIMARY_MINOR_NUMBER},
		{"/nvidia-uvm-tools", info.UVMDevMajor, nvgpu.NVIDIA_UVM_TOOLS_MINOR_NUMBER},
		{"/null", nvgpu.NV_MAJOR_DEVICE_NUMBER, 300},
	} {
		if err := vfsObj.MknodAt(sctx, f.creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(d.path)},
			&vfs.MknodOptions{Mode: linux.ModeCharacterDevice | 0o666, DevMajor: d.major, DevMinor: d.minor}); err != nil {
			t.Fatalf("MknodAt(%s): %v", d.path, err)
		}
	}
}

// nvHex returns the little-endian hex of v's marshalled bytes.
func nvMarshal(v interface{ SizeBytes() int; MarshalBytes([]byte) []byte }) string {
	b := make([]byte, v.SizeBytes())
	v.MarshalBytes(b)
	return hex.EncodeToString(b)
}

// nvPtr replaces the 8 bytes at off of a hex struct with "[+target]".
func nvPtr(h string, off, target int) string {
	return h[:2*off] + fmt.Sprintf("[+%d]", target) + h[2*off+16:]
}

func feCmd(nr uint32, size int) string {
	return fmt.Sprintf("%#x", linux.IOWR(nvgpu.NV_IOCTL_MAGIC, nr, uint32(size)))
}

// nvScript builds the operations of frontend.txt.
func nvScript() []string {
	var l []string
	add := func(format string, args ...any) { l = append(l, fmt.Sprintf(format, args...)) }
	h := func(v uint32) nvgpu.Handle { return nvgpu.Handle{Val: v} }
	const (
		client  = 0xc1d00001
		client2 = 0xc1d00002
		device  = 0x5c000001
		subdev  = 0x5c000002
		memory  = 0x5c000003
		event   = 0x5c000004
		osdesc  = 0x5c000005
	)
	alloc := func(fd int, root, parent, obj, class uint32, params string, paramsSize int) {
		p := nvgpu.NVOS64_PARAMETERS{HRoot: h(root), HObjectParent: h(parent), HObjectNew: h(obj), HClass: nvgpu.ClassID(class), ParamsSize: uint32(paramsSize)}
		s := nvMarshal(&p)
		if params != "" {
			s = nvPtr(s, 16, 256) + "@256:" + params
		}
		add("nvioctl 1 %d %s %s %d", fd, feCmd(nvgpu.NV_ESC_RM_ALLOC, p.SizeBytes()), s, p.SizeBytes())
	}
	control := func(fd int, cl, obj, cmd uint32, params string, size int, outLen int) {
		p := nvgpu.NVOS54_PARAMETERS{HClient: h(cl), HObject: h(obj), Cmd: cmd, ParamsSize: uint32(size)}
		s := nvMarshal(&p)
		if params != "" {
			s = nvPtr(s, 16, 256) + "@256:" + params
		}
		add("nvioctl 1 %d %s %s %d", fd, feCmd(nvgpu.NV_ESC_RM_CONTROL, p.SizeBytes()), s, outLen)
	}

	// Opens: fds 0 (nvidiactl), 1 (nvidia0), 2 (nvidia-uvm), 3 (tools).
	add("nvopen 1 nvidiactl 0x2")
	add("nvopen 1 nvidia0 0x2")
	add("nvopen 1 nvidia-uvm 0x2")
	add("nvopen 1 nvidia-uvm-tools 0x2")
	add("hopenfail 2")
	add("nvopen 1 nvidia1 0x2")
	add("nvopen 1 null 0x2")

	// Version check, a byte-array ioctl, and simple ioctls.
	ver := nvgpu.RMAPIVersion{Cmd: 0x32}
	copy(ver.VersionString[:], "620.70.10")
	add("hreply 0 0:4:01000000")
	add("nvioctl 1 0 %s %s %d", feCmd(nvgpu.NV_ESC_CHECK_VERSION_STR, ver.SizeBytes()), nvMarshal(&ver), ver.SizeBytes())
	add("hreply 0 0:0:01 0:56:07000000")
	add("nvioctl 1 0 %s - 144", feCmd(nvgpu.NV_ESC_CARD_INFO, 144))
	add("nvioctl 1 0 %s - 0", feCmd(nvgpu.NV_ESC_CARD_INFO, 0))
	sys := nvgpu.IoctlSysParams{MemblockSize: 0x8000000}
	add("nvioctl 1 0 %s %s 8", feCmd(nvgpu.NV_ESC_SYS_PARAMS, 8), nvMarshal(&sys))
	add("nvioctl 1 0 %s %s 8", feCmd(nvgpu.NV_ESC_SYS_PARAMS, 4), nvMarshal(&sys))
	// A transfer wrapping NV_ESC_SYS_PARAMS, then bad transfers.
	xfer := nvgpu.IoctlXfer{Cmd: nvgpu.NV_ESC_SYS_PARAMS, Size: 8}
	add("nvioctl 1 0 %s %s@256:%s 16", feCmd(nvgpu.NV_ESC_IOCTL_XFER_CMD, 16), nvPtr(nvMarshal(&xfer), 8, 256), nvMarshal(&sys))
	xfer = nvgpu.IoctlXfer{Cmd: nvgpu.NV_ESC_IOCTL_XFER_CMD, Size: 16}
	add("nvioctl 1 0 %s %s 16", feCmd(nvgpu.NV_ESC_IOCTL_XFER_CMD, 16), nvMarshal(&xfer))
	xfer = nvgpu.IoctlXfer{Cmd: 0x99, Size: 8}
	add("nvioctl 1 0 %s %s 16", feCmd(nvgpu.NV_ESC_IOCTL_XFER_CMD, 16), nvMarshal(&xfer))
	add("nvioctl 1 0 %s - 0", feCmd(nvgpu.NV_ESC_NUMA_INFO, 8))
	add("nvioctl 1 0 %s - 0", feCmd(0x99, 8))
	// Missing capability: NV_ESC_RM_IDLE_CHANNELS needs graphics.
	add("nvioctl 1 0 %s - 0", feCmd(nvgpu.NV_ESC_RM_IDLE_CHANNELS, 56))

	// Root clients, with NVOS64 and NVOS21 parameters.
	add("hreply 0")
	alloc(0, client, client, client, nvgpu.NV01_ROOT_CLIENT, "00000000", 4)
	p21 := nvgpu.NVOS21_PARAMETERS{HRoot: h(client2), HObjectParent: h(client2), HObjectNew: h(client2), HClass: nvgpu.NV01_ROOT_CLIENT}
	add("nvioctl 1 0 %s %s 32", feCmd(nvgpu.NV_ESC_RM_ALLOC, p21.SizeBytes()), nvMarshal(&p21))
	// A device and subdevice with parameters, a host failure, and a status.
	dev := nvgpu.NV0080_ALLOC_PARAMETERS{DeviceID: 0, HClientShare: h(client), VASpaceSize: 0x1000}
	alloc(0, client, client, device, nvgpu.NV01_DEVICE_0, nvMarshal(&dev), dev.SizeBytes())
	sub := nvgpu.NV2080_ALLOC_PARAMETERS{SubDeviceID: 0}
	add("hreply 0 1:0:07000000")
	alloc(0, client, device, subdev, nvgpu.NV20_SUBDEVICE_0, nvMarshal(&sub), sub.SizeBytes())
	add("hreply 22")
	alloc(0, client, device, 0x5c0000ff, nvgpu.NV20_SUBDEVICE_0, nvMarshal(&sub), sub.SizeBytes())
	add("hreply 0 0:40:1f000000")
	alloc(0, client, device, 0x5c0000fe, nvgpu.NV20_SUBDEVICE_0, nvMarshal(&sub), sub.SizeBytes())
	// Unknown class, missing capability, unknown client.
	alloc(0, client, device, 0x5c0000fd, 0xdead, "", 0)
	alloc(0, client, device, 0x5c0000fc, nvgpu.TURING_A, "", 0)
	alloc(0, 0xc1d0dead, device, 0x5c0000fb, nvgpu.NV20_SUBDEVICE_0, nvMarshal(&sub), sub.SizeBytes())
	// System memory, which debug writes may target.
	var mem nvgpu.NV_MEMORY_ALLOCATION_PARAMS_V545
	mem.Size = 0x10000
	alloc(0, client, device, memory, nvgpu.NV01_MEMORY_SYSTEM, nvMarshal(&mem), mem.SizeBytes())

	// Controls: simple, legacy GSS, unknown, nested buffers, and invalid.
	control(0, client, client, nvgpu.NV0000_CTRL_CMD_GPU_GET_ATTACHED_IDS, strings.Repeat("ff", 128), 128, 32)
	add("hreply 0 1:0:00010000")
	control(0, client, subdev, 0x20808001, "0102030405060708", 8, 32)
	control(0, client, subdev, 0x2080dead, "00", 1, 32)
	bv := nvgpu.NV0000_CTRL_SYSTEM_GET_BUILD_VERSION_PARAMS{SizeOfStrings: 16}
	bvs := nvMarshal(&bv)
	bvs = nvPtr(nvPtr(nvPtr(bvs, 24, 768), 16, 640), 8, 512)
	add("hreply 0 1:28:2a000000 2:0:3632302e37302e3130 3:0:3632302e37302e3130 4:0:4e5649444941")
	control(0, client, client, nvgpu.NV0000_CTRL_CMD_SYSTEM_GET_BUILD_VERSION, bvs, bv.SizeBytes(), 0)
	add("nvioctl 1 0 %s %s 0", feCmd(nvgpu.NV_ESC_RM_CONTROL, 32), "-")
	cl := nvgpu.RmapiParamNvU32List{NumElems: 3}
	add("hreply 0 2:0:aaaa0000bbbb0000cccc0000 1:0:02000000")
	control(0, client, device, nvgpu.NV0080_CTRL_CMD_GPU_GET_CLASSLIST, nvPtr(nvMarshal(&cl), 8, 512)+"@512:010000000200000003000000", cl.SizeBytes(), 0)
	p54 := nvgpu.NVOS54_PARAMETERS{HClient: h(client), HObject: h(client), Cmd: nvgpu.NV0000_CTRL_CMD_GPU_GET_ATTACHED_IDS, ParamsSize: 0, Params: 1}
	add("nvioctl 1 0 %s %s 32", feCmd(nvgpu.NV_ESC_RM_CONTROL, 32), nvMarshal(&p54))
	add("nvioctl 1 0 %s - 0", feCmd(nvgpu.NV_ESC_RM_CONTROL, 31))
	// Debug writes need writable memory.
	dw := nvgpu.NV83DE_CTRL_DEBUG_WRITE_MEMORY_PARAMS{HMemory: memory, Length: 4}
	control(0, client, subdev, nvgpu.NV83DE_CTRL_CMD_DEBUG_WRITE_MEMORY, nvPtr(nvMarshal(&dw), 16, 512)+"@512:deadbeef", dw.SizeBytes(), 32)
	dw.HMemory = device
	control(0, client, subdev, nvgpu.NV83DE_CTRL_CMD_DEBUG_WRITE_MEMORY, nvPtr(nvMarshal(&dw), 16, 512)+"@512:deadbeef", dw.SizeBytes(), 32)
	dr := nvgpu.NV83DE_CTRL_DEBUG_READ_MEMORY_PARAMS{HMemory: memory, Length: 8}
	add("hreply 0 2:0:0102030405060708")
	control(0, client, subdev, nvgpu.NV83DE_CTRL_CMD_DEBUG_READ_MEMORY, nvPtr(nvMarshal(&dr), 16, 512), dr.SizeBytes(), 520)

	// Duplicating an object into another client, then freeing.
	dup := nvgpu.NVOS55_PARAMETERS{HClient: h(client2), HParent: h(client2), HObject: h(0x5c0000f0), HClientSrc: h(client), HObjectSrc: h(memory)}
	add("nvioctl 1 0 %s %s 28", feCmd(nvgpu.NV_ESC_RM_DUP_OBJECT, dup.SizeBytes()), nvMarshal(&dup))
	dup.HClientSrc = h(0xc1d0dead)
	add("nvioctl 1 0 %s %s 28", feCmd(nvgpu.NV_ESC_RM_DUP_OBJECT, dup.SizeBytes()), nvMarshal(&dup))

	// FD translation: register, OS events, map memory.
	rfd := nvgpu.IoctlRegisterFD{CtlFD: 0}
	add("nvioctl 1 1 %s %s 4", feCmd(nvgpu.NV_ESC_REGISTER_FD, 4), nvMarshal(&rfd))
	rfd.CtlFD = 4
	add("nvioctl 1 1 %s %s 4", feCmd(nvgpu.NV_ESC_REGISTER_FD, 4), nvMarshal(&rfd))
	ev := nvgpu.IoctlAllocOSEvent{HClient: h(client), HDevice: h(device), FD: 1}
	add("nvioctl 1 0 %s %s 16", feCmd(nvgpu.NV_ESC_ALLOC_OS_EVENT, ev.SizeBytes()), nvMarshal(&ev))
	ev.FD = 2
	add("nvioctl 1 0 %s %s 16", feCmd(nvgpu.NV_ESC_ALLOC_OS_EVENT, ev.SizeBytes()), nvMarshal(&ev))
	osev := nvgpu.NV0005_ALLOC_PARAMETERS{HParentClient: h(client), HClass: nvgpu.NV01_EVENT_OS_EVENT, NotifyIndex: 3, Data: 1}
	alloc(0, client, subdev, event, nvgpu.NV01_EVENT_OS_EVENT, nvMarshal(&osev), osev.SizeBytes())
	evd := nvgpu.NVOS41_PARAMETERS{MoreEvents: 1}
	add("hreply 0 1:0:040000c5 1:4:03000000")
	add("nvioctl 1 0 %s %s@256:000000000000000000000000000000ff 64", feCmd(nvgpu.NV_ESC_RM_GET_EVENT_DATA, evd.SizeBytes()), nvPtr(nvMarshal(&evd), 0, 256))
	mm := nvgpu.IoctlNVOS33ParametersWithFD{Params: nvgpu.NVOS33_PARAMETERS{HClient: h(client), HDevice: h(device), HMemory: h(memory), Length: 0x10000, Flags: 0x1 << nvgpu.NVOS33_FLAGS_CACHING_TYPE_SHIFT}, FD: 1}
	add("nvioctl 1 0 %s %s 56", feCmd(nvgpu.NV_ESC_RM_MAP_MEMORY, mm.SizeBytes()), nvMarshal(&mm))
	add("nvioctl 1 0 %s %s 56", feCmd(nvgpu.NV_ESC_RM_MAP_MEMORY, mm.SizeBytes()), nvMarshal(&mm))
	mm.FD = 2
	add("nvioctl 1 0 %s %s 56", feCmd(nvgpu.NV_ESC_RM_MAP_MEMORY, mm.SizeBytes()), nvMarshal(&mm))

	// OS descriptors pin and mirror application memory; freeing unpins.
	osd := nvgpu.IoctlNVOS02ParametersWithFD{Params: nvgpu.NVOS02_PARAMETERS{HRoot: h(client), HObjectParent: h(device), HObjectNew: h(osdesc), HClass: nvgpu.NV01_MEMORY_SYSTEM_OS_DESCRIPTOR, Limit: 0xfff}, FD: 7}
	add("nvioctl 1 0 %s %s 56", feCmd(nvgpu.NV_ESC_RM_ALLOC_MEMORY, osd.SizeBytes()), nvPtr(nvMarshal(&osd), 24, 0))
	osd.Params.HObjectNew = h(0)
	add("nvioctl 1 0 %s %s 56", feCmd(nvgpu.NV_ESC_RM_ALLOC_MEMORY, osd.SizeBytes()), nvPtr(nvMarshal(&osd), 24, 0))
	osd.Params.HObjectNew = h(0x5c000006)
	add("nvioctl 1 0 %s %s 56", feCmd(nvgpu.NV_ESC_RM_ALLOC_MEMORY, osd.SizeBytes()), nvPtr(nvMarshal(&osd), 24, 8))
	dw.HMemory = osdesc
	control(0, client, subdev, nvgpu.NV83DE_CTRL_CMD_DEBUG_WRITE_MEMORY, nvPtr(nvMarshal(&dw), 16, 512)+"@512:deadbeef", dw.SizeBytes(), 32)
	sysm := nvgpu.IoctlNVOS02ParametersWithFD{Params: nvgpu.NVOS02_PARAMETERS{HRoot: h(client), HObjectParent: h(device), HObjectNew: h(0x5c000007), HClass: nvgpu.NV01_MEMORY_SYSTEM, Limit: 0x1fff}, FD: 1}
	add("nvioctl 1 0 %s %s 56", feCmd(nvgpu.NV_ESC_RM_ALLOC_MEMORY, sysm.SizeBytes()), nvMarshal(&sysm))
	sysm.Params.HClass = nvgpu.NV01_MEMORY_LOCAL_USER
	sysm.Params.HObjectNew = h(0x5c000008)
	add("nvioctl 1 0 %s %s 56", feCmd(nvgpu.NV_ESC_RM_ALLOC_MEMORY, sysm.SizeBytes()), nvMarshal(&sysm))
	sysm.Params.HClass = 0xdead
	add("nvioctl 1 0 %s %s 56", feCmd(nvgpu.NV_ESC_RM_ALLOC_MEMORY, sysm.SizeBytes()), nvMarshal(&sysm))

	// Video heap allocation with an address pointer.
	var vh nvgpu.NVOS32_PARAMETERS
	vh.HRoot, vh.HObjectParent, vh.Function = h(client), h(device), nvgpu.NVOS32_FUNCTION_ALLOC_SIZE
	as := (*nvgpu.NVOS32AllocSize)(unsafe.Pointer(&vh.Data))
	as.HMemory = h(0x5c000009)
	as.Size = 0x2000
	add("hreply 0 1:0:0000100000000000")
	add("nvioctl 1 0 %s %s@512:1111111111111111 184", feCmd(nvgpu.NV_ESC_RM_VID_HEAP_CONTROL, vh.SizeBytes()), nvPtr(nvMarshal(&vh), 120, 512))
	vh.Function = nvgpu.NVOS32_FUNCTION_ALLOC_OS_DESCRIPTOR
	add("nvioctl 1 0 %s %s 184", feCmd(nvgpu.NV_ESC_RM_VID_HEAP_CONTROL, vh.SizeBytes()), nvMarshal(&vh))

	// Freeing the device frees its children; later operations on them fail.
	fr := nvgpu.NVOS00_PARAMETERS{HRoot: h(client), HObjectParent: h(client), HObjectOld: h(device)}
	add("nvioctl 1 0 %s %s 16", feCmd(nvgpu.NV_ESC_RM_FREE, fr.SizeBytes()), nvMarshal(&fr))
	dw.HMemory = memory
	control(0, client, subdev, nvgpu.NV83DE_CTRL_CMD_DEBUG_WRITE_MEMORY, nvPtr(nvMarshal(&dw), 16, 512)+"@512:deadbeef", dw.SizeBytes(), 32)
	fr.HObjectOld = h(0x5c00dead)
	add("nvioctl 1 0 %s %s 16", feCmd(nvgpu.NV_ESC_RM_FREE, fr.SizeBytes()), nvMarshal(&fr))

	// UVM: initialization flags, MM initialization, simple and unknown
	// ioctls, FD translation.
	ui := nvgpu.UVM_INITIALIZE_PARAMS{Flags: 0x1}
	add("nvioctl 1 2 %#x %s 16", nvgpu.UVM_INITIALIZE, nvMarshal(&ui))
	umi := nvgpu.UVM_MM_INITIALIZE_PARAMS{UvmFD: 2}
	add("hreply 0 0:4:%08x", bswap32(nvgpu.NV_WARN_NOTHING_TO_DO))
	add("nvioctl 1 2 %#x %s 8", nvgpu.UVM_MM_INITIALIZE, nvMarshal(&umi))
	umi.UvmFD = 0
	add("nvioctl 1 2 %#x %s 8", nvgpu.UVM_MM_INITIALIZE, nvMarshal(&umi))
	pma := nvgpu.UVM_PAGEABLE_MEM_ACCESS_PARAMS{}
	add("hreply 0 0:0:01")
	add("nvioctl 1 2 %#x %s 8", nvgpu.UVM_PAGEABLE_MEM_ACCESS, nvMarshal(&pma))
	add("nvioctl 1 2 %#x - 0", 0x30000999)
	rg := nvgpu.UVM_REGISTER_GPU_PARAMS{RMCtrlFD: 0, HClient: h(client)}
	add("nvioctl 1 2 %#x %s %d", nvgpu.UVM_REGISTER_GPU, nvMarshal(&rg), rg.SizeBytes())
	rg.RMCtrlFD = -1
	add("nvioctl 1 2 %#x %s %d", nvgpu.UVM_REGISTER_GPU, nvMarshal(&rg), rg.SizeBytes())
	add("hreply 0 1:0:00112233445566778899aabbccddeeff")
	ut := nvgpu.UVM_TOOLS_GET_PROCESSOR_UUID_TABLE_PARAMS{}
	add("nvioctl 1 3 %#x %s 32", nvgpu.UVM_TOOLS_GET_PROCESSOR_UUID_TABLE, nvPtr(nvMarshal(&ut), 0, 1024))
	add("nvioctl 1 2 %#x %s 32", nvgpu.UVM_TOOLS_GET_PROCESSOR_UUID_TABLE_V2, nvPtr(nvMarshal(&ut), 0, 1024))

	// Closing releases host fds and the clients of the frontend FD.
	add("close 1 3")
	add("close 1 2")
	add("close 1 1")
	add("close 1 0")
	add("nvopen 1 nvidiactl 0x2")
	alloc(0, client, client, device, nvgpu.NV01_DEVICE_0, nvMarshal(&dev), dev.SizeBytes())
	add("close 1 0")
	add("close 1 4")
	return l
}

func bswap32(v uint32) uint32 {
	return v>>24 | v>>8&0xff00 | v<<8&0xff0000 | v<<24
}

// nvDumpABIs writes abis.txt: each version's supported flag and checksums,
// then the changes of its handler tables from the previous version, and
// the struct types of the driver ABI info tables likewise.
func nvDumpABIs(w *bufio.Writer) {
	nvproxy.Init()
	var versions []nvconf.DriverVersion
	nvproxy.ForEachDriverForTest(func(v nvconf.DriverVersion) { versions = append(versions, v) })
	sort.Slice(versions, func(i, j int) bool { return versions[j].IsGreaterThan(versions[i]) })
	prev := map[string]string{}
	prevTypes := map[string]string{}
	var typeLines []string
	for _, v := range versions {
		supported, c := nvproxy.DriverInfoForTest(v)
		fmt.Fprintf(w, "v %s supported=%v x86=%s arm=%s nopub=%v,%v\n", v, supported, c.X86_64, c.ARM64, c.NoPublicX86_64Installer, c.NoPublicARM64Installer)
		cur := nvproxy.TableForTest(v)
		nvDelta(w, "", prev, cur)
		prev = cur
		info, _ := nvproxy.SupportedIoctls(v)
		types := map[string]string{}
		add := func(kind string, k uint32, ii nvproxy.IoctlInfo) {
			var names []string
			for _, s := range ii.Structs {
				if s.Type != nil {
					names = append(names, s.Type.Name())
				}
			}
			if len(names) > 0 {
				types[fmt.Sprintf("%s %08x", kind, k)] = strings.Join(names, ",")
			}
		}
		for k, ii := range info.FrontendInfos {
			add("fe", k, ii)
		}
		for k, ii := range info.UvmInfos {
			add("uvm", k, ii)
		}
		for k, ii := range info.ControlInfos {
			add("ctrl", k, ii)
		}
		for k, ii := range info.AllocationInfos {
			add("alloc", uint32(k), ii)
		}
		var b strings.Builder
		bw := bufio.NewWriter(&b)
		fmt.Fprintf(bw, "t %s\n", v)
		nvDelta(bw, "t", prevTypes, types)
		bw.Flush()
		typeLines = append(typeLines, b.String())
		prevTypes = types
	}
	for _, s := range typeLines {
		w.WriteString(s)
	}
}

func nvDelta(w *bufio.Writer, prefix string, prev, cur map[string]string) {
	keys := make([]string, 0, len(cur)+len(prev))
	for k := range cur {
		keys = append(keys, k)
	}
	for k := range prev {
		if _, ok := cur[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		c, ok := cur[k]
		p, pok := prev[k]
		switch {
		case !ok:
			fmt.Fprintf(w, "%s- %s\n", prefix, k)
		case !pok || p != c:
			fmt.Fprintf(w, "%s+ %s %s\n", prefix, k, c)
		}
	}
}

func TestGoldenNvproxy(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_NVPROXY")
	if dir == "" {
		t.Skip("GVX_GOLDEN_NVPROXY is not set")
	}
	_ = reflect.TypeOf
	_ = runtime.GOOS
	abisFile, err := os.Create(filepath.Join(dir, "abis.txt"))
	if err != nil {
		t.Fatal(err)
	}
	aw := bufio.NewWriter(abisFile)
	nvDumpABIs(aw)
	if err := aw.Flush(); err != nil {
		t.Fatal(err)
	}
	abisFile.Close()

	host := &nvHost{names: make(map[int]string), opens: make(map[string]int)}
	nvproxy.HostSyscall = host.syscall
	nvproxy.HostSyscall6 = host.syscall6
	nvproxy.HostOpenat = host.openat
	nvproxy.HostClose = host.close
	s := &nvState{
		host:    host,
		pending: make(map[kernel.ThreadID]nvPending),
		scratch: make(map[any]hostarch.Addr),
		opens:   make(map[string]int),
	}
	kernelExtraSyscalls = s.syscalls
	defer func() { kernelExtraSyscalls = nil }()
	file, err := os.Create(filepath.Join(dir, "frontend.txt"))
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(file)
	f := newKernelFixture(t, w)
	s.setup(t)
	f.dump()
	for _, line := range nvScript() {
		s.op(t, line)
	}
	s.op(t, "killall 0")
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	file.Close()
}

// nvSaveScript opens nvidia0 and nvidia-uvm, and allocates a
// root client with a device and a subdevice, before nvproxysave's
// checkpoint. The objects form a chain, so the restore replays them in one
// order whatever Go's map order, and one frontend file keeps the
// proxy's file set in one order.
func nvSaveScript() []string {
	var l []string
	add := func(format string, args ...any) { l = append(l, fmt.Sprintf(format, args...)) }
	h := func(v uint32) nvgpu.Handle { return nvgpu.Handle{Val: v} }
	const (
		client = 0xc1d00001
		device = 0x5c000001
		subdev = 0x5c000002
	)
	alloc := func(fd int, root, parent, obj, class uint32, params string, paramsSize int) {
		p := nvgpu.NVOS64_PARAMETERS{HRoot: h(root), HObjectParent: h(parent), HObjectNew: h(obj), HClass: nvgpu.ClassID(class), ParamsSize: uint32(paramsSize)}
		s := nvMarshal(&p)
		if params != "" {
			s = nvPtr(s, 16, 256) + "@256:" + params
		}
		add("nvioctl 1 %d %s %s %d", fd, feCmd(nvgpu.NV_ESC_RM_ALLOC, p.SizeBytes()), s, p.SizeBytes())
	}
	add("nvopen 1 nvidia0 0x2")
	add("nvopen 1 nvidia-uvm 0x2")
	alloc(0, client, client, client, nvgpu.NV01_ROOT_CLIENT, "00000000", 4)
	dev := nvgpu.NV0080_ALLOC_PARAMETERS{DeviceID: 0, HClientShare: h(client), VASpaceSize: 0x1000}
	alloc(0, client, client, device, nvgpu.NV01_DEVICE_0, nvMarshal(&dev), dev.SizeBytes())
	sub := nvgpu.NV2080_ALLOC_PARAMETERS{SubDeviceID: 0}
	alloc(0, client, device, subdev, nvgpu.NV20_SUBDEVICE_0, nvMarshal(&sub), sub.SizeBytes())
	add("fork 1")
	return l
}

// nvWaitCachedEvents waits until fdnotifier has cached the readiness of
// every frontend file of task 1, which its goroutine delivers outside the
// bubble: the scripted host's eventfds are writable, so each file caches
// EventOut once. Without the wait, a save races the delivery.
func nvWaitCachedEvents(f *kernelFixture) {
	ctx := f.k.SupervisorContext()
	for {
		ready := true
		f.task(1).FDTable().ForEach(ctx, func(_ int32, file *vfs.FileDescription, _ kernel.FDFlags) bool {
			if ev, ok := nvproxy.FrontendCachedEventsForTest(file); ok && ev == 0 {
				ready = false
			}
			return true
		})
		if ready {
			return
		}
		runtime.Gosched()
	}
}

// nvHostMask names the saved host fd numbers of nvproxy files, which the
// scripted host's eventfds give, and the sentry addresses of captured
// allocation parameters.
func nvHostMask(typ, field string) bool {
	switch typ {
	case "pkg/abi/nvgpu.NVOS64_PARAMETERS":
		return field == "PAllocParms" || field == "PRightsRequested"
	case "pkg/sentry/devices/nvproxy.frontendFD", "pkg/sentry/devices/nvproxy.uvmFD", "pkg/sentry/devices/nvproxy.frontendFDMemmapFile":
		return field == "hostFD"
	case "pkg/sentry/fsutil.MmapPreciseFile":
		return field == "fd"
	}
	return false
}

// nvWriteState writes state to dir/name, keeping the committed stream when
// it encodes the same graphs.
func nvWriteState(t *testing.T, dir, name string, state []byte) []byte {
	old, err := os.ReadFile(filepath.Join("..", "..", "tests", "golden", "nvproxy", name))
	if err == nil && statecanon.SameGraphMasked(old, state, nvHostMask) {
		state = old
	}
	if err := os.WriteFile(filepath.Join(dir, name), state, 0o644); err != nil {
		t.Fatal(err)
	}
	return state
}

// TestGoldenNvproxySave writes nvproxysave.txt, the script and host calls
// of a checkpoint of open nvproxy files with driver objects, with
// nvproxysave.state, the SaveTo output, and nvproxysave.reload.state, the
// SaveTo output of its restore. The restore remaps GPU minor 0 and device
// instance 0 to minor 1 and instance 1, reopens the host files, and
// replays NV_ESC_RM_ALLOC for each object. The host calls of a restore are
// sorted, because Go opens the files in map order.
func TestGoldenNvproxySave(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_NVPROXY")
	if dir == "" {
		t.Skip("GVX_GOLDEN_NVPROXY is not set")
	}
	nvproxy.Init()
	host := &nvHost{names: make(map[int]string), opens: make(map[string]int)}
	nvproxy.HostSyscall = host.syscall
	nvproxy.HostSyscall6 = host.syscall6
	nvproxy.HostOpenat = host.openat
	nvproxy.HostClose = host.close
	s := &nvState{
		host:    host,
		pending: make(map[kernel.ThreadID]nvPending),
		scratch: make(map[any]hostarch.Addr),
		opens:   make(map[string]int),
	}
	kernelExtraSyscalls = s.syscalls
	defer func() { kernelExtraSyscalls = nil }()
	remap, err := nvproxy.MakeDeviceRemapping([]nvproxy.DeviceRemapID{{Minor: 0, DeviceInstance: 0}}, []nvproxy.DeviceRemapID{{Minor: 1, DeviceInstance: 1}})
	if err != nil {
		t.Fatal(err)
	}
	kernelRestoreExtraContext = func(ctx context.Context) context.Context {
		return context.WithValue(ctx, nvproxy.CtxDeviceRemapping, remap)
	}
	defer func() { kernelRestoreExtraContext = nil }()
	oldReader := rand.Reader
	rand.Reader = kernelZeroReader{}
	defer func() { rand.Reader = oldReader }()
	kernelStartFdnotifier(t)
	var out bytes.Buffer
	w := bufio.NewWriter(&out)
	hostLines := func(sorted bool) {
		l := host.drain()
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
		s.setup(t)
		f.dump()
		for _, line := range nvSaveScript() {
			s.op(t, line)
		}
		f.quiesce()
		nvWaitCachedEvents(f)
		fmt.Fprintf(w, "> save\n")
		state := kernelSave(t, f)
		hostLines(true)
		state = nvWriteState(t, dir, "nvproxysave.state", state)
		fmt.Fprintf(w, "> restore\n")
		r := kernelRestore(t, f, state)
		hostLines(true)
		fmt.Fprintf(w, "> resave\n")
		nvWriteState(t, dir, "nvproxysave.reload.state", kernelSave(t, r))
		hostLines(true)
		fmt.Fprintf(w, "> killall\n")
		f.k.Kill(linux.WaitStatusExit(0))
		f.k.WaitExited()
		hostLines(true)
	})
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nvproxysave.txt"), out.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}
