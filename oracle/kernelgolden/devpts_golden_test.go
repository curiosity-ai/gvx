package kernelgolden

// devpts.txt drives pseudoterminals (pkg/sentry/fsimpl/devpts), the memory
// devices (pkg/sentry/devices/memdev), /dev/tty (pkg/sentry/devices/ttydev),
// and imported host fds (pkg/sentry/fsimpl/host and pkg/sentry/fdimport)
// on the kernel fixture of kernel_golden_test.go. Extra system calls open,
// read, write, ioctl, stat, poll, seek, and set status flags; their results
// follow the return line. Driver operations create host pipes and files and
// list the devpts root. tests/Gvx.Tests/DevptsGoldenTests.cs replays it.

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fd"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	gvxrand "z.gfire.dev/gvx/pkg/rand"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/devices/memdev"
	"z.gfire.dev/gvx/pkg/sentry/devices/ttydev"
	"z.gfire.dev/gvx/pkg/sentry/fdimport"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/devpts"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/host"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/kernel/fasync"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

// System call numbers of the extra handlers.
const (
	devptsSysOpen   = 1000
	devptsSysRead   = 1001
	devptsSysWrite  = 1002
	devptsSysIoctl  = 1003
	devptsSysStat   = 1004
	devptsSysPoll   = 1005
	devptsSysSeek   = 1006
	devptsSysFlags  = 1007
	devptsSysIoctlV = 1008
	devptsSysAsync  = 1009
)

// devptsPaths names the files the open handler can open: in the devpts
// mount, or in the tmpfs root, where the setup creates device nodes.
var devptsPaths = []struct {
	name string
	pts  bool
	path string
}{
	{"ptmx", true, "ptmx"},
	{"pts0", true, "0"},
	{"pts1", true, "1"},
	{"null", false, "/null"},
	{"zero", false, "/zero"},
	{"full", false, "/full"},
	{"random", false, "/random"},
	{"urandom", false, "/urandom"},
	{"tty", false, "/tty"},
	{"pts2", true, "2"},
}

// devptsRandReader is the seeded random source: byte i of the stream is
// (i*167 + 13 + (i>>8)*7) mod 256.
type devptsRandReader struct {
	mu  sync.Mutex
	off uint64
}

func (r *devptsRandReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range p {
		o := r.off + uint64(i)
		p[i] = byte(o*167 + 13 + (o>>8)*7)
	}
	r.off += uint64(len(p))
	return len(p), nil
}

// devptsHost is a host fd the driver owns: the far end of an imported pipe,
// or a temporary file.
type devptsHost struct {
	fd int
}

// devptsState is the extra state of the dev golden.
type devptsState struct {
	f      *kernelFixture
	ptsMnt *vfs.Mount
	mu     sync.Mutex
	// Data for the next write or ioctl of each task.
	pending map[kernel.ThreadID][]byte
	// The output length of the next ioctl of each task.
	outLen map[kernel.ThreadID]int
	// Scratch pages for ioctl arguments, by address space.
	scratch map[any]hostarch.Addr
	// Open counts by name, for fd names.
	opens map[string]int
	hosts map[string]*devptsHost
	tmp   string
}

func (s *devptsState) take(t *kernel.Task) ([]byte, int) {
	tid := s.f.k.TaskSet().Root.IDOfTask(t)
	s.mu.Lock()
	defer s.mu.Unlock()
	b, n := s.pending[tid], s.outLen[tid]
	delete(s.pending, tid)
	delete(s.outLen, tid)
	return b, n
}

// result records text printed after the return line of t's system call.
func (s *devptsState) result(t *kernel.Task, text string) {
	f := s.f
	f.waitMu.Lock()
	f.waits[f.k.TaskSet().Root.IDOfTask(t)] = text
	f.waitMu.Unlock()
}

func (s *devptsState) name(file *vfs.FileDescription, base string) {
	s.mu.Lock()
	s.opens[base]++
	s.f.names[file] = fmt.Sprintf("%s#%d", base, s.opens[base])
	s.mu.Unlock()
}

// devptsData formats read data: hex up to 64 bytes, else the length and
// FNV-1a hash.
func devptsData(b []byte) string {
	if len(b) <= 64 {
		return "data=" + hex.EncodeToString(b)
	}
	h := fnv.New32a()
	h.Write(b)
	return fmt.Sprintf("len=%d fnv=%08x", len(b), h.Sum32())
}

// ioError converts a read or write result as the read and write system
// calls do.
func devptsIOError(n int64, err error) (uintptr, error) {
	if n > 0 {
		return uintptr(n), nil
	}
	if err == io.EOF {
		return 0, nil
	}
	if linuxerr.Equals(linuxerr.ErrInterrupted, err) {
		return 0, linuxerr.ERESTARTSYS
	}
	return 0, err
}

func (s *devptsState) syscalls(f *kernelFixture, table map[uintptr]kernel.Syscall) {
	s.f = f
	sc := func(name string, fn kernel.SyscallFn) kernel.Syscall { return kernel.Syscall{Name: name, Fn: fn} }
	getFile := func(t *kernel.Task, fd int32) *vfs.FileDescription { return t.GetFile(fd) }
	table[devptsSysOpen] = sc("devopen", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		p := devptsPaths[a[0].Int()]
		var start vfs.VirtualDentry
		if p.pts {
			start = vfs.MakeVirtualDentry(s.ptsMnt, s.ptsMnt.Root())
			start.IncRef()
		} else {
			start = t.FSContext().RootDirectory()
		}
		defer start.DecRef(t)
		root := t.FSContext().RootDirectory()
		defer root.DecRef(t)
		file, err := t.Kernel().VFS().OpenAt(t, t.Credentials(), &vfs.PathOperation{Root: root, Start: start, Path: fspath.Parse(p.path)}, &vfs.OpenOptions{Flags: a[1].Uint()})
		if err != nil {
			return 0, nil, err
		}
		defer file.DecRef(t)
		s.name(file, p.name)
		fd, err := t.NewFDFrom(0, file, kernel.FDFlags{})
		return uintptr(fd), nil, err
	})
	table[devptsSysRead] = sc("devread", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		file := getFile(t, a[0].Int())
		if file == nil {
			return 0, nil, linuxerr.EBADF
		}
		defer file.DecRef(t)
		buf := make([]byte, a[1].Int())
		dst := usermem.BytesIOSequence(buf)
		n, err := file.Read(t, dst, vfs.ReadOptions{})
		total := n
		if err == linuxerr.ErrWouldBlock && file.StatusFlags()&linux.O_NONBLOCK == 0 {
			w, ch := waiter.NewChannelEntry(waiter.EventIn | waiter.EventHUp | waiter.EventErr)
			if err = file.EventRegister(&w); err == nil {
				for {
					dst = dst.DropFirst(int(n))
					n, err = file.Read(t, dst, vfs.ReadOptions{})
					total += n
					if err != linuxerr.ErrWouldBlock {
						break
					}
					if err = t.Block(ch); err != nil {
						break
					}
				}
				file.EventUnregister(&w)
			}
		}
		r, err := devptsIOError(total, err)
		if err == nil {
			s.result(t, devptsData(buf[:total]))
		}
		return r, nil, err
	})
	table[devptsSysWrite] = sc("devwrite", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		data, _ := s.take(t)
		file := getFile(t, a[0].Int())
		if file == nil {
			return 0, nil, linuxerr.EBADF
		}
		defer file.DecRef(t)
		src := usermem.BytesIOSequence(data)
		n, err := file.Write(t, src, vfs.WriteOptions{})
		total := n
		if err == linuxerr.ErrWouldBlock && file.StatusFlags()&linux.O_NONBLOCK == 0 {
			w, ch := waiter.NewChannelEntry(waiter.EventOut | waiter.EventHUp | waiter.EventErr)
			if err = file.EventRegister(&w); err == nil {
				for {
					src = src.DropFirst(int(n))
					n, err = file.Write(t, src, vfs.WriteOptions{})
					total += n
					if err != linuxerr.ErrWouldBlock {
						break
					}
					if err = t.Block(ch); err != nil {
						break
					}
				}
				file.EventUnregister(&w)
			}
		}
		r, err := devptsIOError(total, err)
		return r, nil, err
	})
	ioctl := func(t *kernel.Task, a arch.SyscallArguments, byValue bool) (uintptr, *kernel.SyscallControl, error) {
		data, outLen := s.take(t)
		file := getFile(t, a[0].Int())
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
		var zero [64]byte
		if _, err := t.CopyOutBytes(addr, zero[:]); err != nil {
			return 0, nil, err
		}
		if _, err := t.CopyOutBytes(addr, data); err != nil {
			return 0, nil, err
		}
		args := a
		if !byValue {
			args[2] = arch.SyscallArgument{Value: uintptr(addr)}
		}
		args[0], args[1] = a[0], a[1]
		r, err := file.Ioctl(t, t.MemoryManager(), 16, args)
		if err == nil {
			if outLen > 0 {
				out := make([]byte, outLen)
				if _, err := t.CopyInBytes(addr, out); err != nil {
					return 0, nil, err
				}
				s.result(t, "out="+hex.EncodeToString(out))
			}
			if a[1].Uint() == linux.TIOCGPTPEER {
				if peer := t.GetFile(int32(r)); peer != nil {
					s.name(peer, "peer")
					peer.DecRef(t)
				}
			}
		}
		return r, nil, err
	}
	table[devptsSysIoctl] = sc("devioctl", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		return ioctl(t, a, false)
	})
	table[devptsSysIoctlV] = sc("devioctlv", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		return ioctl(t, a, true)
	})
	table[devptsSysStat] = sc("devstat", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		file := getFile(t, a[0].Int())
		if file == nil {
			return 0, nil, linuxerr.EBADF
		}
		defer file.DecRef(t)
		st, err := file.Stat(t, vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
		if err != nil {
			return 0, nil, err
		}
		s.result(t, fmt.Sprintf("mode=%#o ino=%d nlink=%d uid=%d gid=%d size=%d rdev=%d:%d blksize=%d",
			st.Mode, st.Ino, st.Nlink, st.UID, st.GID, st.Size, st.RdevMajor, st.RdevMinor, st.Blksize))
		return 0, nil, nil
	})
	table[devptsSysPoll] = sc("devpoll", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		file := getFile(t, a[0].Int())
		if file == nil {
			return 0, nil, linuxerr.EBADF
		}
		defer file.DecRef(t)
		return uintptr(file.Readiness(waiter.AllEvents)), nil, nil
	})
	table[devptsSysSeek] = sc("devseek", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		file := getFile(t, a[0].Int())
		if file == nil {
			return 0, nil, linuxerr.EBADF
		}
		defer file.DecRef(t)
		off, err := file.Seek(t, a[1].Int64(), a[2].Int())
		return uintptr(off), nil, err
	})
	table[devptsSysAsync] = sc("devasync", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		file := getFile(t, a[0].Int())
		if file == nil {
			return 0, nil, linuxerr.EBADF
		}
		defer file.DecRef(t)
		h, err := file.SetAsyncHandler(fasync.New(int(a[0].Int())))
		if err != nil {
			return 0, nil, err
		}
		fa := h.(*fasync.FileAsync)
		switch a[2].Int() {
		case 0:
			fa.SetOwnerTask(t, t)
		case 1:
			fa.SetOwnerThreadGroup(t, t.ThreadGroup())
		case 2:
			fa.SetOwnerProcessGroup(t, t.ThreadGroup().ProcessGroup())
		default:
			fa.ClearOwner()
		}
		return 0, nil, fa.SetSignal(linux.Signal(a[1].Int()))
	})
	table[devptsSysFlags] = sc("devflags", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		file := getFile(t, a[0].Int())
		if file == nil {
			return 0, nil, linuxerr.EBADF
		}
		defer file.DecRef(t)
		return 0, nil, file.SetStatusFlags(t, t.Credentials(), a[1].Uint())
	})
}

// devptsBytes parses "s:text" as ASCII text, "-" as nothing, and anything
// else as hex.
func devptsBytes(t *testing.T, s string) []byte {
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

func (s *devptsState) queue(tid int, data []byte, outLen int) {
	s.mu.Lock()
	s.pending[kernel.ThreadID(tid)] = data
	s.outLen[kernel.ThreadID(tid)] = outLen
	s.mu.Unlock()
}

// importHost imports hostFD into task 1's fd table as name.
func (s *devptsState) importHost(hostFD int, name string, virtualOwner bool) error {
	f := s.f
	sctx := f.k.SupervisorContext()
	file, err := host.NewFD(sctx, f.k.HostMount(), hostFD, &host.NewFDOptions{VirtualOwner: virtualOwner})
	if err != nil {
		return err
	}
	defer file.DecRef(sctx)
	s.name(file, name)
	fd, err := f.task(1).FDTable().NewFD(sctx, 0, file, kernel.FDFlags{})
	if err != nil {
		return err
	}
	fmt.Fprintf(f.w, "= drv %d\n", fd)
	return nil
}

// op parses and runs one operation line, then prints it and the state.
func (s *devptsState) op(t *testing.T, line string) {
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
	case "open":
		idx := -1
		for i, p := range devptsPaths {
			if p.name == fs[2] {
				idx = i
			}
		}
		fmt.Fprintf(f.w, "> %s\n", line)
		f.syscall(tid(), devptsSysOpen, uint64(idx), n(3))
	case "read":
		fmt.Fprintf(f.w, "> %s\n", line)
		f.syscall(tid(), devptsSysRead, n(2), n(3))
	case "write":
		fmt.Fprintf(f.w, "> %s\n", line)
		s.queue(tid(), devptsBytes(t, fs[3]), 0)
		f.syscall(tid(), devptsSysWrite, n(2))
	case "ioctl":
		// ioctl TID FD CMD IN OUTLEN
		fmt.Fprintf(f.w, "> %s\n", line)
		s.queue(tid(), devptsBytes(t, fs[4]), int(n(5)))
		f.syscall(tid(), devptsSysIoctl, n(2), n(3))
	case "ioctlv":
		// ioctlv TID FD CMD VALUE
		fmt.Fprintf(f.w, "> %s\n", line)
		s.queue(tid(), nil, 0)
		f.syscall(tid(), devptsSysIoctlV, n(2), n(3), n(4))
	case "termios":
		// termios TID FD CMD IFLAG OFLAG CFLAG LFLAG VMIN VTIME
		fmt.Fprintf(f.w, "> %s\n", line)
		term := linux.DefaultReplicaTermios.ToTermios()
		term.InputFlags, term.OutputFlags, term.ControlFlags, term.LocalFlags = uint32(n(4)), uint32(n(5)), uint32(n(6)), uint32(n(7))
		term.ControlCharacters[linux.VMIN] = uint8(n(8))
		term.ControlCharacters[linux.VTIME] = uint8(n(9))
		buf := make([]byte, term.SizeBytes())
		term.MarshalBytes(buf)
		s.queue(tid(), buf, 0)
		f.syscall(tid(), devptsSysIoctl, n(2), n(3))
	case "stat":
		fmt.Fprintf(f.w, "> %s\n", line)
		f.syscall(tid(), devptsSysStat, n(2))
	case "poll":
		fmt.Fprintf(f.w, "> %s\n", line)
		f.syscall(tid(), devptsSysPoll, n(2))
	case "seek":
		fmt.Fprintf(f.w, "> %s\n", line)
		f.syscall(tid(), devptsSysSeek, n(2), n(3), n(4))
	case "async":
		// async TID FD SIG OWNER: OWNER 0 is the task, 1 its thread group,
		// 2 its process group, and 3 none.
		fmt.Fprintf(f.w, "> %s\n", line)
		f.syscall(tid(), devptsSysAsync, n(2), n(3), n(4))
	case "fl":
		fmt.Fprintf(f.w, "> %s\n", line)
		f.syscall(tid(), devptsSysFlags, n(2), n(3))
	case "lspts":
		fmt.Fprintf(f.w, "> %s\n", line)
		s.lspts(t)
	case "hpipe":
		// hpipe NAME r|w: imports one end of a host pipe; the driver keeps
		// the other.
		fmt.Fprintf(f.w, "> %s\n", line)
		var p [2]int
		if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
			t.Fatalf("Pipe2: %v", err)
		}
		imported, kept := p[0], p[1]
		if fs[2] == "w" {
			imported, kept = p[1], p[0]
		}
		if err := unix.SetNonblock(kept, true); err != nil {
			t.Fatalf("SetNonblock: %v", err)
		}
		s.hosts[fs[1]] = &devptsHost{fd: kept}
		if err := s.importHost(imported, "h"+fs[1], true); err != nil {
			fmt.Fprintf(f.w, "= drv %d\n", kernelErrno(err))
		}
	case "hsock":
		// hsock NAME: imports one end of a host Unix stream socket pair; the
		// driver keeps the other.
		fmt.Fprintf(f.w, "> %s\n", line)
		sp, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatalf("Socketpair: %v", err)
		}
		if err := unix.SetNonblock(sp[1], true); err != nil {
			t.Fatalf("SetNonblock: %v", err)
		}
		s.hosts[fs[1]] = &devptsHost{fd: sp[1]}
		if err := s.importHost(sp[0], "h"+fs[1], true); err != nil {
			fmt.Fprintf(f.w, "= drv %d\n", kernelErrno(err))
		}
	case "hfile":
		// hfile NAME SIZE: imports a temporary file of SIZE pattern bytes.
		fmt.Fprintf(f.w, "> %s\n", line)
		path := filepath.Join(s.tmp, fs[1])
		data := make([]byte, n(2))
		for i := range data {
			data[i] = byte(i*7 + 3)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		hfd, err := unix.Open(path, unix.O_RDWR|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if err := s.importHost(hfd, "h"+fs[1], true); err != nil {
			fmt.Fprintf(f.w, "= drv %d\n", kernelErrno(err))
		}
	case "hwrite":
		fmt.Fprintf(f.w, "> %s\n", line)
		nw, err := unix.Write(s.hosts[fs[1]].fd, devptsBytes(t, fs[2]))
		if err != nil {
			fmt.Fprintf(f.w, "= drv -%d\n", int(err.(unix.Errno)))
		} else {
			fmt.Fprintf(f.w, "= drv %d\n", nw)
		}
	case "hread":
		fmt.Fprintf(f.w, "> %s\n", line)
		buf := make([]byte, n(2))
		var nr int
		var err error
		for {
			nr, err = unix.Read(s.hosts[fs[1]].fd, buf)
			if err != unix.EINTR {
				break
			}
		}
		if err != nil {
			fmt.Fprintf(f.w, "= drv -%d\n", int(err.(unix.Errno)))
		} else {
			fmt.Fprintf(f.w, "= drv %d %s\n", nr, devptsData(buf[:nr]))
		}
	case "hclose":
		fmt.Fprintf(f.w, "> %s\n", line)
		unix.Close(s.hosts[fs[1]].fd)
		delete(s.hosts, fs[1])
	case "fdimport":
		// fdimport APPFD NAME [APPFD NAME...]: imports the far ends of
		// host pipes into task 1 with fdimport.Import.
		fmt.Fprintf(f.w, "> %s\n", line)
		fds := make(map[int]*fd.FD)
		names := make(map[int]string)
		for i := 1; i+1 < len(fs); i += 2 {
			app := int(n(i))
			h := s.hosts[fs[i+1]]
			fds[app] = fd.New(h.fd)
			names[app] = fs[i+1]
			delete(s.hosts, fs[i+1])
		}
		sctx := f.k.SupervisorContext()
		fdt := f.task(1).FDTable()
		_, err := fdimport.Import(sctx, fdt, fds, fdimport.ImportOptions{UID: auth.NoID, GID: auth.NoID})
		if err != nil {
			fmt.Fprintf(f.w, "= drv %v\n", err)
		} else {
			apps := make([]int, 0, len(names))
			for app := range names {
				apps = append(apps, app)
			}
			sort.Ints(apps)
			for _, app := range apps {
				file, _ := fdt.Get(int32(app))
				s.name(file, "i"+names[app])
				file.DecRef(sctx)
			}
			fmt.Fprintf(f.w, "= drv 0\n")
		}
	default:
		f.op(line)
		return
	}
	f.dump()
}

// lspts lists the devpts root as getdents would.
func (s *devptsState) lspts(t *testing.T) {
	f := s.f
	sctx := f.k.SupervisorContext()
	root := vfs.MakeVirtualDentry(s.ptsMnt, s.ptsMnt.Root())
	dir, err := f.k.VFS().OpenAt(sctx, f.creds, &vfs.PathOperation{Root: root, Start: root}, &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
	if err != nil {
		t.Fatalf("OpenAt: %v", err)
	}
	defer dir.DecRef(sctx)
	var names []string
	cb := vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
		names = append(names, fmt.Sprintf("%s:%d:%d", d.Name, d.Type, d.Ino))
		return nil
	})
	if err := dir.IterDirents(sctx, cb); err != nil {
		t.Fatalf("IterDirents: %v", err)
	}
	fmt.Fprintf(f.w, "= drv %s\n", strings.Join(names, " "))
}

// setupPty registers and mounts devpts.
func (s *devptsState) setupPty(t *testing.T) {
	f := s.f
	vfsObj := f.k.VFS()
	vfsObj.MustRegisterFilesystemType(devpts.Name, &devpts.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	mnt, err := vfsObj.MountDisconnected(f.k.SupervisorContext(), f.creds, "", devpts.Name, &vfs.MountOptions{})
	if err != nil {
		t.Fatalf("MountDisconnected: %v", err)
	}
	s.ptsMnt = mnt
}

// setupDevices registers the memory devices and /dev/tty and creates their
// nodes in the tmpfs root.
func (s *devptsState) setupDevices(t *testing.T) {
	f := s.f
	sctx := f.k.SupervisorContext()
	vfsObj := f.k.VFS()
	// The seeded random source starts here, after every exec, so kernel
	// setup draws nothing from it.
	gvxrand.Reader = &devptsRandReader{}
	if err := memdev.Register(vfsObj); err != nil {
		t.Fatalf("memdev.Register: %v", err)
	}
	if err := ttydev.Register(vfsObj); err != nil {
		t.Fatalf("ttydev.Register: %v", err)
	}
	root := f.task(1).FSContext().RootDirectory()
	defer root.DecRef(sctx)
	for _, d := range []struct {
		path         string
		major, minor uint32
	}{
		{"/null", linux.MEM_MAJOR, 3},
		{"/zero", linux.MEM_MAJOR, 5},
		{"/full", linux.MEM_MAJOR, 7},
		{"/random", linux.MEM_MAJOR, 8},
		{"/urandom", linux.MEM_MAJOR, 9},
		{"/tty", linux.TTYAUX_MAJOR, 0},
	} {
		if err := vfsObj.MknodAt(sctx, f.creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(d.path)},
			&vfs.MknodOptions{Mode: linux.ModeCharacterDevice | 0o666, DevMajor: d.major, DevMinor: d.minor}); err != nil {
			t.Fatalf("MknodAt(%s): %v", d.path, err)
		}
	}
}

// setupHost creates the host mount.
func (s *devptsState) setupHost(t *testing.T) {
	f := s.f
	vfsObj := f.k.VFS()
	hostFS, err := host.NewFilesystem(vfsObj)
	if err != nil {
		t.Fatalf("host.NewFilesystem: %v", err)
	}
	f.k.SetHostMount(vfsObj.NewDisconnectedMount(hostFS, nil, &vfs.MountOptions{}))
	hostFS.DecRef(f.k.SupervisorContext())
}

// The scripts list the operations. Ioctl commands are hex; data is hex,
// "s:text", or "-". Each section continues the state of the previous one.

// devptsPtyScript drives pseudoterminals (pty.txt).
var devptsPtyScript = []string{
	// Task 1 holds the master; task 2 leads session 2 with the replica as
	// its controlling terminal.
	"open 1 ptmx 0x802", // O_RDWR|O_NONBLOCK
	"fork 1",
	"setsid 2",
	"open 2 pts0 0x2",
	"close 2 0",
	"ioctl 2 1 0x540f - 4",      // TIOCGPGRP
	"ioctl 2 1 0x5429 - 4",      // TIOCGSID
	"ioctl 1 0 0x80045430 - 4",  // TIOCGPTN
	"ioctl 1 0 0x5429 - 4",      // TIOCGSID on the master
	"ioctl 1 0 0x540f - 4",      // TIOCGPGRP on the master
	"ioctl 1 0 0x5401 - 36",     // TCGETS
	"ioctl 2 1 0x802c542a - 44", // TCGETS2
	"stat 2 1",
	"stat 1 0",
	"poll 1 0",
	"poll 2 1",
	"lspts",
	// Canonical mode with echo.
	"write 1 0 s:abc",
	"read 1 0 64",
	"read 2 1 64",
	"write 1 0 0a",
	"read 1 0 64",
	// VERASE, then a carriage return mapped by ICRNL.
	"write 1 0 s:ab",
	"write 1 0 7f",
	"write 1 0 s:c",
	"write 1 0 0d",
	"read 2 1 64",
	"read 1 0 64",
	// VWERASE and a control character erased with ECHOCTL.
	"write 1 0 666f6f2062617217",
	"write 1 0 s:x",
	"write 1 0 01",
	"write 1 0 7f0a",
	"read 2 1 64",
	"read 1 0 64",
	// VEOF on an empty line reads as end of file.
	"write 1 0 04",
	"read 2 1 64",
	// Output processing of replica writes.
	"write 2 1 7809790a0d",
	"read 1 0 64",
	"termios 2 1 0x5402 0x500 0x1805 0xbf 0x8a3b 1 0", // OPOST|ONLCR|XTABS
	"write 2 1 6109620a",
	"read 1 0 64",
	"termios 2 1 0x5402 0x500 0x38 0xbf 0x8a3b 1 0", // OCRNL|ONOCR|ONLRET without OPOST
	"write 2 1 610d0a",
	"read 1 0 64",
	"termios 2 1 0x5402 0x500 0x39 0xbf 0x8a3b 1 0", // OPOST|OCRNL|ONOCR|ONLRET
	"write 2 1 0d610d0a",
	"read 1 0 64",
	// Raw mode: VMIN counts, then a poll with VMIN and VTIME zero.
	"termios 2 1 0x5402 0x0 0x5 0xbf 0x0 1 0",
	"write 1 0 s:xyz",
	"read 2 1 2",
	"read 2 1 64",
	"read 2 1 64",
	"write 1 0 s:q",
	"termios 2 1 0x5402 0x0 0x5 0xbf 0x0 3 0",
	"read 2 1 64",
	"write 1 0 s:ab",
	"write 1 0 s:c",
	"termios 2 1 0x5402 0x0 0x5 0xbf 0x0 0 0",
	"read 2 1 64",
	"write 1 0 s:poll",
	"read 2 1 64",
	// Switching to canonical mode keeps unread raw input readable.
	"write 1 0 s:keep",
	"termios 2 1 0x5402 0x500 0x5 0xbf 0x8a3b 1 0",
	"write 1 0 0a",
	"read 2 1 64",
	"read 2 1 64",
	"read 1 0 64",
	// IUTF8: erasing a multibyte character.
	"termios 2 1 0x5402 0x4500 0x5 0xbf 0x8a3b 1 0",
	"write 1 0 41c3a97f0a",
	"read 2 1 64",
	"read 1 0 64",
	"termios 2 1 0x5402 0x500 0x5 0xbf 0x8a3b 1 0",
	// ISIG: VINTR signals the foreground process group.
	"sigaction 2 2 h 0x0 0x0",
	"write 1 0 03",
	"sigreturn 2",
	// Job control: TIOCSPGRP from a background process group.
	"fork 2",
	"setpgid 3 0 0",
	"sigaction 3 22 h 0x0 0x0",
	"ioctl 3 1 0x5410 03000000 0", // TIOCSPGRP
	"sigreturn 3",
	"sigaction 3 22 ign 0x0 0x0",
	"ioctl 3 1 0x5410 03000000 0",
	"ioctl 3 1 0x540f - 4",
	"ioctl 2 1 0x5410 07000000 0",
	"ioctl 2 1 0x5410 03000000 0",
	"ioctl 2 1 0x540f - 4",
	"ioctl 1 0 0x540f - 4",
	"read 3 1 64",
	"write 1 0 s:hi",
	"write 1 0 0a",
	"read 1 0 64",
	// TIOCSWINSZ sends SIGWINCH to the foreground group on a change.
	"sigaction 3 28 h 0x0 0x0",
	"ioctl 1 0 0x5414 1800500000000000 0",
	"sigreturn 3",
	"ioctl 2 1 0x5413 - 8",
	"ioctl 1 0 0x5414 1800500000000000 0",
	// VQUIT and VSUSP.
	"sigaction 3 3 h 0x0 0x0",
	"write 1 0 1c",
	"sigreturn 3",
	"sigaction 3 20 ign 0x0 0x0",
	"write 1 0 1a",
	// ISIG off passes signal characters through.
	"termios 2 1 0x5402 0x500 0x5 0xbf 0x8a3a 1 0",
	"write 1 0 030a",
	"read 3 1 64",
	"read 1 0 64",
	"termios 2 1 0x5402 0x500 0x5 0xbf 0x8a3b 1 0",
	// FIONREAD and TCFLSH.
	"write 1 0 s:pending",
	"write 1 0 0a",
	"ioctl 2 1 0x541b - 4",
	"ioctl 1 0 0x541b - 4",
	"ioctlv 2 1 0x540b 0",
	"ioctl 2 1 0x541b - 4",
	"ioctlv 1 0 0x540b 0",
	"ioctl 1 0 0x541b - 4",
	"ioctlv 1 0 0x540b 9",
	// TCSETSF discards input.
	"write 1 0 s:gone",
	"termios 2 1 0x5404 0x500 0x5 0xbf 0x8a3b 1 0",
	"ioctl 2 1 0x541b - 4",
	// Packet mode.
	"ioctl 1 0 0x5420 01000000 0", // TIOCPKT
	"ioctl 1 0 0x80045438 - 4",    // TIOCGPKT
	"ioctlv 2 1 0x540b 2",
	"poll 1 0",
	"read 1 0 64",
	"write 2 1 s:pk",
	"read 1 0 64",
	"ioctl 1 0 0x5420 00000000 0",
	"ioctl 1 0 0x5423 - 4", // TIOCSETD: unimplemented
	// Nonblocking replica reads.
	"fl 2 1 0x802",
	"read 2 1 64",
	"fl 2 1 0x2",
	// A second terminal: TIOCGPTPEER makes it init's controlling terminal.
	"open 1 ptmx 0x2",
	"ioctlv 1 1 0x5441 0x2",
	"ioctl 1 2 0x540f - 4",
	"lspts",
	// TIOCSCTTY: errors, then stealing the first terminal.
	"ioctlv 3 1 0x540e 0",
	"open 1 pts0 0x102",
	"ioctlv 1 3 0x540e 0",
	"sigaction 1 1 ign 0x0 0x0",
	"ioctlv 1 3 0x540e 1",
	"ioctl 2 1 0x540f - 4",
	"ioctl 1 3 0x540f - 4",
	"ioctl 1 0 0x5429 - 4",
	"ioctlv 1 3 0x5422 0", // TIOCNOTTY
	"ioctl 1 3 0x540f - 4",
	"close 1 3",
	// Task 2 takes the terminal back; closing the master hangs it up.
	"ioctlv 2 1 0x540e 0",
	"ioctl 2 1 0x5410 03000000 0",
	"close 1 0",
	"wait 2 3 0x0",
	"read 2 1 64",
	"write 2 1 s:x",
	"poll 2 1",
	"ioctl 2 1 0x540f - 4",
	"lspts",
}

// devptsDevicesScript drives the memory devices and /dev/tty
// (devices.txt).
var devptsDevicesScript = []string{
	// /dev/tty opens the controlling terminal.
	"open 1 tty 0x2",
	"ioctlv 1 2 0x540e 0", // TIOCSCTTY on the second terminal's replica
	"open 1 tty 0x2",
	"fork 1",
	"open 4 tty 0x2",
	"ioctl 1 0 0x5429 - 4",
	"stat 1 0",
	"close 1 0",
	"exitgroup 4 0",
	"wait 1 4 0x0",
	// Memory devices.
	"open 1 null 0x2",
	"write 1 0 s:abc",
	"read 1 0 16",
	"seek 1 0 5 0",
	"stat 1 0",
	"open 1 zero 0x2",
	"read 1 3 16",
	"read 1 3 4096",
	"write 1 3 s:zz",
	"open 1 full 0x2",
	"write 1 4 s:x",
	"read 1 4 8",
	"open 1 urandom 0x0",
	"read 1 5 32",
	"read 1 5 4096",
	"seek 1 5 0 0",
	"write 1 5 s:mix",
	"seek 1 5 0 1",
	"open 1 random 0x0",
	"read 1 6 16",
	"stat 1 6",
	"poll 1 6",
	"close 1 0",
	"close 1 3",
	"close 1 4",
	"close 1 5",
	"close 1 6",
}

// devptsFasyncScript drives FIOASYNC signals (pkg/sentry/kernel/fasync)
// through a third terminal (fasync.txt).
var devptsFasyncScript = []string{
	"open 1 ptmx 0x802",
	"ioctl 1 0 0x80045430 - 4",
	"sigaction 2 10 h 0x0 0x0",
	"sigaction 2 29 h 0x0 0x0",
	"sigaction 2 12 h 0x0 0x0",
	"open 2 pts2 0x102",
	"async 2 0 10 0",
	"write 1 0 s:x",
	"fl 2 0 0x2002", // O_RDWR|O_ASYNC
	"write 1 0 s:x",
	"sigreturn 2",
	"async 2 0 0 1",
	"write 1 0 0a",
	"sigreturn 2",
	"async 2 0 12 2",
	"write 2 0 s:out",
	"read 1 0 64",
	"sigreturn 2",
	"async 2 0 12 3",
	"write 1 0 s:y",
	"fl 2 0 0x2",
	"async 2 0 10 0",
	"write 1 0 s:z",
	"read 1 0 64",
	"close 2 0",
	"close 1 0",
}

// devptsHostScript drives imported host fds (hostfd.txt).
var devptsHostScript = []string{
	// Host pipes and files.
	"hpipe a r",
	"hwrite a s:hello",
	"read 1 0 64",
	"fl 1 0 0x800",
	"read 1 0 64",
	"fl 1 0 0x0",
	"ioctl 1 0 0x541b - 4",
	"hwrite a s:xyz",
	"ioctl 1 0 0x541b - 4",
	"poll 1 0",
	"read 1 0 2",
	"read 1 0 64",
	"stat 1 0",
	"seek 1 0 0 0",
	"hpipe b w",
	"write 1 3 s:world",
	"hread b 64",
	"poll 1 3",
	"hclose a",
	"read 1 0 64",
	"poll 1 0",
	"hfile f 100",
	"read 1 4 10",
	"seek 1 4 0 1",
	"seek 1 4 -5 2",
	"read 1 4 64",
	"write 1 4 s:tail",
	"stat 1 4",
	"seek 1 4 0 0",
	"read 1 4 8",
	"ioctl 1 4 0x5401 - 36", // TCGETS on a regular file
	"close 1 0",
	"close 1 3",
	"close 1 4",
	// fdimport installs the far end of a host pipe at a fixed fd.
	"hpipe c r",
	"fdimport 7 c",
	"write 1 7 s:imp",
	"read 1 0 8",
	// A host Unix socket imports as a sentry Unix socket over the host fd.
	"hsock s",
	"hwrite s s:ping",
	"poll 1 3",
	"ioctl 1 3 0x541b - 4",
	"read 1 3 64",
	"write 1 3 s:pong",
	"hread s 64",
	"fl 1 3 0x800",
	"read 1 3 64",
	"hwrite s s:tail",
	"hclose s",
	"read 1 3 64",
	"read 1 3 64",
	"poll 1 3",
	"close 1 3",
	"killall 0",
}

// devptsSections lists the golden files in order, with the setup that runs
// before each script.
var devptsSections = []struct {
	file   string
	setup  func(*devptsState, *testing.T)
	script []string
}{
	{"pty.txt", (*devptsState).setupPty, devptsPtyScript},
	{"devices.txt", (*devptsState).setupDevices, devptsDevicesScript},
	{"fasync.txt", func(*devptsState, *testing.T) {}, devptsFasyncScript},
	{"hostfd.txt", (*devptsState).setupHost, devptsHostScript},
}

func TestGoldenKernelDev(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_DEVPTS")
	if dir == "" {
		t.Skip("GVX_GOLDEN_DEVPTS is not set")
	}
	s := &devptsState{
		pending: make(map[kernel.ThreadID][]byte),
		outLen:  make(map[kernel.ThreadID]int),
		scratch: make(map[any]hostarch.Addr),
		opens:   make(map[string]int),
		hosts:   make(map[string]*devptsHost),
	}
	var err error
	s.tmp, err = os.MkdirTemp("", "devpts_golden")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(s.tmp)
	defer func() {
		for _, h := range s.hosts {
			unix.Close(h.fd)
		}
	}()
	kernelExtraSyscalls = s.syscalls
	defer func() { kernelExtraSyscalls = nil }()
	oldRand := gvxrand.Reader
	defer func() { gvxrand.Reader = oldRand }()
	var f *kernelFixture
	for i, sec := range devptsSections {
		file, err := os.Create(filepath.Join(dir, sec.file))
		if err != nil {
			t.Fatal(err)
		}
		w := bufio.NewWriter(file)
		if i == 0 {
			f = newKernelFixture(t, w)
		}
		f.w = w
		sec.setup(s, t)
		f.dump()
		for _, line := range sec.script {
			s.op(t, line)
		}
		if err := w.Flush(); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
