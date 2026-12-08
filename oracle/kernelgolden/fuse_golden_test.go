package kernelgolden

// fuse.txt drives FUSE (pkg/sentry/fsimpl/fuse) and /dev/fuse on the kernel
// fixture of kernel_golden_test.go, inside a synctest bubble so that entry
// and attribute timeouts are deterministic. Tasks make file system calls
// through one extra system call (1000) that runs the queued operation; the
// driver answers the requests the tasks send with the scripted server of
// fuse_server_test.go and prints every request, reply, and result.
// tests/Gvx.Tests/FuseGoldenTests.cs replays it.

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/fuse"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

// fuseSysOp is the extra system call that runs a queued operation.
const fuseSysOp = 1000

type fuseGolden struct {
	f       *kernelFixture
	srv     *fuseServer
	mu      sync.Mutex
	pending map[kernel.ThreadID][]string
	scratch map[any]hostarch.Addr
}

// fuseData parses "s:text" as text, "-" as nothing, "rN" as N pattern
// bytes, and anything else as hex.
func fuseData(t *testing.T, s string) []byte {
	switch {
	case s == "-":
		return nil
	case strings.HasPrefix(s, "s:"):
		return []byte(s[2:])
	case strings.HasPrefix(s, "r"):
		n, err := strconv.Atoi(s[1:])
		if err != nil {
			t.Fatalf("bad data %q", s)
		}
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(i*7 + 3)
		}
		return b
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad data %q", s)
	}
	return b
}

func fuseNum(s string) uint64 {
	v, err := strconv.ParseInt(s, 0, 64)
	if err != nil {
		panic(fmt.Sprintf("bad number %q", s))
	}
	return uint64(v)
}

func fuseStat(st linux.Statx) string {
	return fmt.Sprintf("mask=%#x mode=%#o ino=%d nlink=%d uid=%d gid=%d size=%d blocks=%d blksize=%d a=%d.%d m=%d.%d c=%d.%d dev=%d:%d rdev=%d:%d",
		st.Mask, st.Mode, st.Ino, st.Nlink, st.UID, st.GID, st.Size, st.Blocks, st.Blksize,
		st.Atime.Sec, st.Atime.Nsec, st.Mtime.Sec, st.Mtime.Nsec, st.Ctime.Sec, st.Ctime.Nsec,
		st.DevMajor, st.DevMinor, st.RdevMajor, st.RdevMinor)
}

func fuseIOResult(n int64, err error) (uintptr, error) {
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

func (g *fuseGolden) take(t *kernel.Task) []string {
	tid := g.f.k.TaskSet().Root.IDOfTask(t)
	g.mu.Lock()
	defer g.mu.Unlock()
	fs := g.pending[tid]
	delete(g.pending, tid)
	return fs
}

// path returns a path operation from the root of t; the caller drops root.
func fuseTaskPop(t *kernel.Task, path string, follow bool) (*vfs.PathOperation, vfs.VirtualDentry) {
	root := t.FSContext().RootDirectory()
	return &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path), FollowFinalSymlink: follow}, root
}

func (g *fuseGolden) syscalls(f *kernelFixture, table map[uintptr]kernel.Syscall) {
	g.f = f
	table[fuseSysOp] = kernel.Syscall{Name: "fuseop", Fn: func(t *kernel.Task, _ uintptr, _ arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		r, err := g.run(t, g.take(t))
		return r, nil, err
	}}
}

// run runs one queued operation on task t.
func (g *fuseGolden) run(t *kernel.Task, fs []string) (uintptr, error) {
	vfsObj := t.Kernel().VFS()
	creds := t.Credentials()
	n := func(i int) uint64 { return fuseNum(fs[i]) }
	file := func(i int) *vfs.FileDescription { return t.GetFile(int32(n(i))) }
	withPop := func(path string, follow bool, fn func(pop *vfs.PathOperation) error) error {
		pop, root := fuseTaskPop(t, path, follow)
		defer root.DecRef(t)
		return fn(pop)
	}
	switch fs[0] {
	case "fopen":
		var fd int32
		err := withPop(fs[1], true, func(pop *vfs.PathOperation) error {
			file, err := vfsObj.OpenAt(t, creds, pop, &vfs.OpenOptions{Flags: uint32(n(2)), Mode: linux.FileMode(n(3))})
			if err != nil {
				return err
			}
			defer file.DecRef(t)
			g.f.names[file] = fs[1]
			fd, err = t.NewFDFrom(0, file, kernel.FDFlags{})
			return err
		})
		return uintptr(fd), err
	case "fmount":
		data := fmt.Sprintf("fd=%d,user_id=0,group_id=0,rootmode=40000", n(2))
		if len(fs) > 3 {
			data = fs[3]
			data = strings.ReplaceAll(data, "FD", fs[2])
		}
		return 0, withPop(fs[1], true, func(pop *vfs.PathOperation) error {
			_, err := vfsObj.MountAt(t, creds, "fuse", pop, fuse.Name, &vfs.MountOptions{GetFilesystemOptions: vfs.GetFilesystemOptions{Data: data}})
			return err
		})
	case "fumount":
		return 0, withPop(fs[1], true, func(pop *vfs.PathOperation) error {
			return vfsObj.UmountAt(t, creds, pop, &vfs.UmountOptions{})
		})
	case "fread", "fpread":
		f := file(1)
		if f == nil {
			return 0, linuxerr.EBADF
		}
		defer f.DecRef(t)
		buf := make([]byte, n(2))
		var cnt int64
		var err error
		if fs[0] == "fread" {
			cnt, err = f.Read(t, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
		} else {
			cnt, err = f.PRead(t, usermem.BytesIOSequence(buf), int64(n(3)), vfs.ReadOptions{})
		}
		r, err := fuseIOResult(cnt, err)
		if err == nil {
			kernelSetExtra(t, devptsData(buf[:cnt]))
		}
		return r, err
	case "fwrite", "fpwrite":
		f := file(1)
		if f == nil {
			return 0, linuxerr.EBADF
		}
		defer f.DecRef(t)
		src := usermem.BytesIOSequence(fuseData(g.f.t, fs[2]))
		var cnt int64
		var err error
		if fs[0] == "fwrite" {
			cnt, err = f.Write(t, src, vfs.WriteOptions{})
		} else {
			cnt, err = f.PWrite(t, src, int64(n(3)), vfs.WriteOptions{})
		}
		return fuseIOResult(cnt, err)
	case "fstat", "flstat":
		return 0, withPop(fs[1], fs[0] == "fstat", func(pop *vfs.PathOperation) error {
			st, err := vfsObj.StatAt(t, creds, pop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
			if err == nil {
				kernelSetExtra(t, fuseStat(st))
			}
			return err
		})
	case "ffstat":
		f := file(1)
		if f == nil {
			return 0, linuxerr.EBADF
		}
		defer f.DecRef(t)
		st, err := f.Stat(t, vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
		if err == nil {
			kernelSetExtra(t, fuseStat(st))
		}
		return 0, err
	case "fmkdir":
		return 0, withPop(fs[1], false, func(pop *vfs.PathOperation) error {
			return vfsObj.MkdirAt(t, creds, pop, &vfs.MkdirOptions{Mode: linux.FileMode(n(2))})
		})
	case "fmknod":
		return 0, withPop(fs[1], false, func(pop *vfs.PathOperation) error {
			return vfsObj.MknodAt(t, creds, pop, &vfs.MknodOptions{Mode: linux.FileMode(n(2)), DevMajor: uint32(n(3)), DevMinor: uint32(n(4))})
		})
	case "funlink":
		return 0, withPop(fs[1], false, func(pop *vfs.PathOperation) error { return vfsObj.UnlinkAt(t, creds, pop) })
	case "frmdir":
		return 0, withPop(fs[1], false, func(pop *vfs.PathOperation) error { return vfsObj.RmdirAt(t, creds, pop) })
	case "frename", "flink":
		return 0, withPop(fs[1], false, func(oldpop *vfs.PathOperation) error {
			return withPop(fs[2], false, func(newpop *vfs.PathOperation) error {
				if fs[0] == "flink" {
					return vfsObj.LinkAt(t, creds, oldpop, newpop)
				}
				return vfsObj.RenameAt(t, creds, oldpop, newpop, &vfs.RenameOptions{})
			})
		})
	case "fsymlink":
		return 0, withPop(fs[2], false, func(pop *vfs.PathOperation) error { return vfsObj.SymlinkAt(t, creds, pop, fs[1]) })
	case "freadlink":
		return 0, withPop(fs[1], false, func(pop *vfs.PathOperation) error {
			target, err := vfsObj.ReadlinkAt(t, creds, pop)
			if err == nil {
				kernelSetExtra(t, "target="+target)
			}
			return err
		})
	case "fdents":
		f := file(1)
		if f == nil {
			return 0, linuxerr.EBADF
		}
		defer f.DecRef(t)
		var names []string
		cb := vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
			names = append(names, fmt.Sprintf("%s:%d:%d:%d", d.Name, d.Type, d.Ino, d.NextOff))
			return nil
		})
		err := f.IterDirents(t, cb)
		if err == nil {
			kernelSetExtra(t, "["+strings.Join(names, " ")+"]")
		}
		return 0, err
	case "fchmod", "ftrunc", "futime", "fchown":
		var stat linux.Statx
		switch fs[0] {
		case "fchmod":
			stat = linux.Statx{Mask: linux.STATX_MODE, Mode: uint16(n(2))}
		case "ftrunc":
			stat = linux.Statx{Mask: linux.STATX_SIZE, Size: n(2)}
		case "fchown":
			stat = linux.Statx{Mask: linux.STATX_UID | linux.STATX_GID, UID: uint32(n(2)), GID: uint32(n(3))}
		case "futime":
			ts := func(v uint64) linux.StatxTimestamp {
				if int64(v) == -1 {
					return linux.StatxTimestamp{Nsec: linux.UTIME_NOW}
				}
				return linux.StatxTimestamp{Sec: int64(v), Nsec: 5}
			}
			stat = linux.Statx{Mask: linux.STATX_ATIME | linux.STATX_MTIME, Atime: ts(n(2)), Mtime: ts(n(3))}
		}
		return 0, withPop(fs[1], true, func(pop *vfs.PathOperation) error {
			return vfsObj.SetStatAt(t, creds, pop, &vfs.SetStatOptions{Stat: stat})
		})
	case "fftrunc":
		f := file(1)
		if f == nil {
			return 0, linuxerr.EBADF
		}
		defer f.DecRef(t)
		return 0, f.SetStat(t, vfs.SetStatOptions{Stat: linux.Statx{Mask: linux.STATX_SIZE, Size: n(2)}})
	case "fstatfs":
		return 0, withPop(fs[1], true, func(pop *vfs.PathOperation) error {
			st, err := vfsObj.StatFSAt(t, creds, pop)
			if err == nil {
				kernelSetExtra(t, fmt.Sprintf("type=%#x bsize=%d blocks=%d bfree=%d bavail=%d files=%d ffree=%d namelen=%d frsize=%d",
					st.Type, st.BlockSize, st.Blocks, st.BlocksFree, st.BlocksAvailable, st.Files, st.FilesFree, st.NameLength, st.FragmentSize))
			}
			return err
		})
	case "fsetx":
		return 0, withPop(fs[1], true, func(pop *vfs.PathOperation) error {
			return vfsObj.SetXattrAt(t, creds, pop, &vfs.SetXattrOptions{Name: fs[2], Value: string(fuseData(g.f.t, fs[3])), Flags: uint32(n(4))})
		})
	case "fgetx":
		return 0, withPop(fs[1], true, func(pop *vfs.PathOperation) error {
			v, err := vfsObj.GetXattrAt(t, creds, pop, &vfs.GetXattrOptions{Name: fs[2], Size: n(3)})
			if err == nil {
				kernelSetExtra(t, "value="+hex.EncodeToString([]byte(v)))
			}
			return err
		})
	case "flistx":
		return 0, withPop(fs[1], true, func(pop *vfs.PathOperation) error {
			names, err := vfsObj.ListXattrAt(t, creds, pop, n(2))
			if err == nil {
				var q []string
				for _, nm := range names {
					q = append(q, hex.EncodeToString([]byte(nm)))
				}
				kernelSetExtra(t, fmt.Sprintf("n=%d [%s]", len(names), strings.Join(q, " ")))
			}
			return err
		})
	case "frmx":
		return 0, withPop(fs[1], true, func(pop *vfs.PathOperation) error { return vfsObj.RemoveXattrAt(t, creds, pop, fs[2]) })
	case "ffsync":
		f := file(1)
		if f == nil {
			return 0, linuxerr.EBADF
		}
		defer f.DecRef(t)
		return 0, f.Sync(t)
	case "fdsync":
		f := file(1)
		if f == nil {
			return 0, linuxerr.EBADF
		}
		defer f.DecRef(t)
		return 0, f.Impl().Sync(t, vfs.SyncOptions{DataOnly: true})
	case "falloc":
		f := file(1)
		if f == nil {
			return 0, linuxerr.EBADF
		}
		defer f.DecRef(t)
		return 0, f.Allocate(t, n(2), n(3), n(4))
	case "fseek":
		f := file(1)
		if f == nil {
			return 0, linuxerr.EBADF
		}
		defer f.DecRef(t)
		off, err := f.Seek(t, int64(n(2)), int32(n(3)))
		return uintptr(off), err
	case "faccess":
		return 0, withPop(fs[1], true, func(pop *vfs.PathOperation) error {
			return vfsObj.AccessAt(t, creds, vfs.AccessTypes(n(2)), pop)
		})
	case "fclone":
		f := file(1)
		if f == nil {
			return 0, linuxerr.EBADF
		}
		defer f.DecRef(t)
		addr, err := g.scratchAddr(t)
		if err != nil {
			return 0, err
		}
		var b [4]byte
		fuseLE.PutUint32(b[:], uint32(n(2)))
		if _, err := t.CopyOutBytes(addr, b[:]); err != nil {
			return 0, err
		}
		return f.Ioctl(t, t.MemoryManager(), 16, arch.SyscallArguments{{Value: uintptr(n(1))}, {Value: uintptr(linux.FUSE_DEV_IOC_CLONE)}, {Value: uintptr(addr)}})
	case "fpoll":
		f := file(1)
		if f == nil {
			return 0, linuxerr.EBADF
		}
		defer f.DecRef(t)
		return uintptr(f.Readiness(waiter.AllEvents)), nil
	case "fclose":
		f := t.FDTable().Remove(t, int32(n(1)))
		if f == nil {
			return 0, linuxerr.EBADF
		}
		defer f.DecRef(t)
		return 0, f.OnClose(t)
	}
	g.f.t.Fatalf("unknown fuse op %q", fs[0])
	return 0, nil
}

func (g *fuseGolden) scratchAddr(t *kernel.Task) (hostarch.Addr, error) {
	mm := t.MemoryManager()
	g.mu.Lock()
	addr, ok := g.scratch[mm]
	g.mu.Unlock()
	if ok {
		return addr, nil
	}
	addr, err := mm.MMap(t, memmap.MMapOpts{Length: hostarch.PageSize, Private: true, Perms: hostarch.ReadWrite, MaxPerms: hostarch.AnyAccess})
	if err != nil {
		return 0, err
	}
	g.mu.Lock()
	g.scratch[mm] = addr
	g.mu.Unlock()
	return addr, nil
}

// devFile returns task 1's file at fd, with a reference.
func (g *fuseGolden) devFile(fd int32) *vfs.FileDescription {
	file, _ := g.f.task(1).FDTable().Get(fd)
	if file == nil {
		g.f.t.Fatalf("no fd %d", fd)
	}
	return file
}

// devRead reads one request from the device as the server.
func (g *fuseGolden) devRead(ctx context.Context, file *vfs.FileDescription, size uint64) ([]byte, error) {
	buf := make([]byte, size)
	cnt, err := file.Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
	if err != nil {
		return nil, err
	}
	return buf[:cnt], nil
}

// reply writes the replies to the device and prints each.
func (g *fuseGolden) reply(ctx context.Context, file *vfs.FileDescription, replies [][]byte) {
	w := g.f.w
	for _, r := range replies {
		cnt, err := file.Write(ctx, usermem.BytesIOSequence(r), vfs.WriteOptions{})
		fmt.Fprintf(w, "= drv reply u=%d err=%d len=%d payload=%s -> %d %d\n",
			fuseLE.Uint64(r[8:]), int32(fuseLE.Uint32(r[4:])), len(r), fuseHex(r[16:]), cnt, kernelErrno(err))
	}
}

// serve answers requests until none is queued.
func (g *fuseGolden) serve(fd int32) {
	f := g.f
	sctx := f.k.SupervisorContext()
	file := g.devFile(fd)
	defer file.DecRef(sctx)
	for {
		f.quiesce()
		req, err := g.devRead(sctx, file, g.srv.cfg["rbuf"])
		if err != nil {
			fmt.Fprintf(f.w, "= drv read %d\n", kernelErrno(err))
			return
		}
		fmt.Fprintf(f.w, "= drv req %s\n", g.srv.describe(req))
		if g.srv.hold > 0 {
			g.srv.hold--
			g.srv.held = append(g.srv.held, req)
			fmt.Fprintf(f.w, "= drv held\n")
			continue
		}
		g.reply(sctx, file, g.srv.handle(req))
	}
}

// op parses and runs one operation line, then prints it and the state.
func (g *fuseGolden) op(t *testing.T, line string) {
	f := g.f
	fs := strings.Fields(line)
	n := func(i int) uint64 { return fuseNum(fs[i]) }
	if strings.HasPrefix(fs[0], "f") && fs[0] != "fork" && !strings.HasPrefix(fs[0], "fsrv") {
		switch fs[0] {
		case "fcfg":
			fmt.Fprintf(f.w, "> %s\n", line)
			fmt.Fprintf(f.w, "= drv %s\n", g.srv.config(fs, n))
		case "frel":
			fmt.Fprintf(f.w, "> %s\n", line)
			sctx := f.k.SupervisorContext()
			file := g.devFile(int32(n(1)))
			held := g.srv.held
			g.srv.held = nil
			for _, req := range held {
				fmt.Fprintf(f.w, "= drv rel %s\n", g.srv.describe(req))
				g.reply(sctx, file, g.srv.handle(req))
			}
			file.DecRef(sctx)
		case "fraw":
			fmt.Fprintf(f.w, "> %s\n", line)
			sctx := f.k.SupervisorContext()
			file := g.devFile(int32(n(1)))
			cnt, err := file.Write(sctx, usermem.BytesIOSequence(fuseData(t, fs[2])), vfs.WriteOptions{})
			fmt.Fprintf(f.w, "= drv %d %d\n", cnt, kernelErrno(err))
			file.DecRef(sctx)
		case "fdev":
			fmt.Fprintf(f.w, "> %s\n", line)
			sctx := f.k.SupervisorContext()
			file := g.devFile(int32(n(1)))
			req, err := g.devRead(sctx, file, n(2))
			if err != nil {
				fmt.Fprintf(f.w, "= drv read %d\n", kernelErrno(err))
			} else {
				fmt.Fprintf(f.w, "= drv req %s\n", g.srv.describe(req))
			}
			file.DecRef(sctx)
		case "fls":
			fmt.Fprintf(f.w, "> %s\n", line)
			fmt.Fprintf(f.w, "= drv %s\n", g.srv.summary())
		default:
			// A task operation: fsop TID ARGS...
			fmt.Fprintf(f.w, "> %s\n", line)
			g.mu.Lock()
			g.pending[kernel.ThreadID(n(1))] = append([]string{fs[0]}, fs[2:]...)
			g.mu.Unlock()
			f.syscall(int(n(1)), fuseSysOp)
		}
		f.dump()
		return
	}
	if fs[0] == "fsrv" {
		fmt.Fprintf(f.w, "> %s\n", line)
		g.serve(int32(n(1)))
		f.dump()
		return
	}
	f.op(line)
}

// fuseSetup registers fuse and creates the device node and mount points.
func fuseSetup(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry) {
	vfsObj.MustRegisterFilesystemType(fuse.Name, &fuse.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true, AllowUserList: true})
	if err := fuse.Register(vfsObj); err != nil {
		panic(err)
	}
	if err := vfsObj.MknodAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/fuse")},
		&vfs.MknodOptions{Mode: linux.ModeCharacterDevice | 0o666, DevMajor: linux.MISC_MAJOR, DevMinor: 229}); err != nil {
		panic(err)
	}
	for _, d := range []string{"/mnt", "/m2", "/m3", "/m4", "/m5"} {
		if err := vfsObj.MkdirAt(ctx, creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(d)}, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
			panic(err)
		}
	}
}

func TestGoldenKernelFuse(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_FUSE")
	if dir == "" {
		t.Skip("GVX_GOLDEN_FUSE is not set")
	}
	g := &fuseGolden{
		srv:     newFuseServer(),
		pending: make(map[kernel.ThreadID][]string),
		scratch: make(map[any]hostarch.Addr),
	}
	kernelExtraSyscalls = g.syscalls
	defer func() { kernelExtraSyscalls = nil }()
	kernelBubble(t, func(t *testing.T) {
		file, err := os.Create(filepath.Join(dir, "fuse.txt"))
		if err != nil {
			t.Fatal(err)
		}
		w := bufio.NewWriter(file)
		f := newKernelFixtureOpts(t, w, kernelFixtureOpts{bubble: true, setup: fuseSetup})
		g.f = f
		f.dump()
		for _, line := range fuseScript {
			g.op(t, line)
		}
		if err := w.Flush(); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	})
}

// fuseScript lists the operations. Flags and modes are hex or octal with
// a 0 prefix. Task 1 holds the /dev/fuse fds; fd 0 serves /mnt.
var fuseScript = []string{
	// /dev/fuse before any mount.
	"fopen 1 /fuse 0x2 0",
	"fread 1 0 8192",
	"fpoll 1 0",
	"fopen 1 /mnt/x 0x0 0",
	// Mount: FUSE_INIT is queued and answered by the server.
	"fmount 1 /mnt 0",
	"fpoll 1 0",
	"fdev 0 100",
	"fsrv 0",
	"fpoll 1 0",
	// Lookups, attributes, and files.
	"fstat 1 /mnt",
	"fsrv 0",
	"fstat 1 /mnt/none",
	"fsrv 0",
	"fmkdir 1 /mnt/d 0755",
	"fsrv 0",
	"faccess 1 /mnt/d 2",
	"fsrv 0",
	"fcfg err 34 38",
	"faccess 1 /mnt/d 2",
	"fsrv 0",
	"faccess 1 /mnt/d 2",
	"fstat 1 /mnt/d",
	"fopen 1 /mnt/f 0x42 0644",
	"fsrv 0",
	"fwrite 1 1 s:hello",
	"fsrv 0",
	"fseek 1 1 0 0",
	"fread 1 1 64",
	"fsrv 0",
	"fpread 1 1 4 1",
	"fsrv 0",
	"fseek 1 1 0 2",
	"ffstat 1 1",
	"ffsync 1 1",
	"fclose 1 1",
	"fsrv 0",
	"fls",
	// The cached entry is used until it expires, then revalidated.
	"fstat 1 /mnt/f",
	"sleep 100000000",
	"fstat 1 /mnt/f",
	"fsrv 0",
	"fstat 1 /mnt/f",
	"fsrv 0",
	// A new generation makes the dentry stale.
	"fcfg gen 3",
	"fcfg entry_valid 0",
	"fcfg attr_valid 0",
	"sleep 100000000",
	"fstat 1 /mnt/f",
	"fsrv 0",
	"fcfg entry_valid 50",
	"fcfg attr_valid 50",
	"fstat 1 /mnt/f",
	"fsrv 0",
	// Symlinks, links, nodes, directory listing, renames, and removal.
	"fsymlink 1 target /mnt/s",
	"fsrv 0",
	"freadlink 1 /mnt/s",
	"fsrv 0",
	"freadlink 1 /mnt/s",
	"flink 1 /mnt/f /mnt/d/g",
	"fsrv 0",
	"fmknod 1 /mnt/p 010644 0 0",
	"fsrv 0",
	"fmknod 1 /mnt/c 020644 1 3",
	"fsrv 0",
	"fopen 1 /mnt 0x10000 0",
	"fsrv 0",
	"fdents 1 1",
	"fsrv 0",
	"fdents 1 1",
	"fsrv 0",
	"fseek 1 1 0 0",
	"fdents 1 1",
	"fsrv 0",
	"fread 1 1 10",
	"fclose 1 1",
	"fsrv 0",
	"frename 1 /mnt/d/g /mnt/h",
	"fsrv 0",
	"funlink 1 /mnt/h",
	"fsrv 0",
	"frmdir 1 /mnt/d",
	"fsrv 0",
	"funlink 1 /mnt/p",
	"fsrv 0",
	"fls",
	// Attributes.
	"fchmod 1 /mnt/f 0600",
	"fsrv 0",
	"fchown 1 /mnt/f 5 6",
	"fsrv 0",
	"futime 1 /mnt/f 7000 8000",
	"fsrv 0",
	"futime 1 /mnt/f -1 -1",
	"fsrv 0",
	"ftrunc 1 /mnt/f 3",
	"fsrv 0",
	"fstat 1 /mnt/f",
	"fstatfs 1 /mnt",
	"fsrv 0",
	"faccess 1 /mnt/f 4",
	"fsrv 0",
	// Extended attributes.
	"fsetx 1 /mnt/f user.a s:one 0",
	"fsrv 0",
	"fsetx 1 /mnt/f user.b s:two 0",
	"fsrv 0",
	"fsetx 1 /mnt/f user.a s:x 1",
	"fsrv 0",
	"fgetx 1 /mnt/f user.a 0",
	"fsrv 0",
	"fgetx 1 /mnt/f user.a 64",
	"fsrv 0",
	"fgetx 1 /mnt/f user.a 1",
	"fsrv 0",
	"flistx 1 /mnt/f 0",
	"fsrv 0",
	"flistx 1 /mnt/f 64",
	"fsrv 0",
	"frmx 1 /mnt/f user.b",
	"fsrv 0",
	"fgetx 1 /mnt/f user.b 64",
	"fsrv 0",
	// O_TRUNC, fallocate, fdatasync, and setattr through an fd.
	"fopen 1 /mnt/f 0x202 0",
	"fsrv 0",
	"falloc 1 1 0 0 100",
	"fsrv 0",
	"falloc 1 1 1 0 200",
	"fsrv 0",
	"falloc 1 1 8 0 1",
	"fdsync 1 1",
	"fsrv 0",
	"fftrunc 1 1 50",
	"fsrv 0",
	"ffstat 1 1",
	"fclose 1 1",
	"fsrv 0",
	// Large reads and writes, EOF, short reads, and short writes.
	"fopen 1 /mnt/big 0xc2 0644",
	"fsrv 0",
	"fwrite 1 1 r200000",
	"fsrv 0",
	"fpread 1 1 200000 0",
	"fsrv 0",
	"fpread 1 1 100 199950",
	"fsrv 0",
	"fpread 1 1 100 300000",
	"fsrv 0",
	"fcfg readmax 1000",
	"fpread 1 1 5000 0",
	"fsrv 0",
	"fcfg readmax 0",
	"fcfg wshort 10",
	"fpwrite 1 1 r100 0",
	"fsrv 0",
	"fcfg wshort 0",
	"fclose 1 1",
	"fsrv 0",
	// Errors from the server, and ENOSYS fallbacks.
	"sleep 100000000",
	"fcfg err 3 13",
	"fstat 1 /mnt/f",
	"fsrv 0",
	"fcfg err 3 99999",
	"fstat 1 /mnt/f",
	"fsrv 0",
	"fcfg err 3 0",
	"fcfg err 35 38",
	"fcfg err 34 0",
	"fopen 1 /mnt/n 0x42 0644",
	"fsrv 0",
	"fopen 1 /mnt/n2 0x42 0644",
	"fsrv 0",
	"fcfg err 25 38",
	"fclose 1 1",
	"fsrv 0",
	"fclose 1 2",
	"fsrv 0",
	"fcfg err 25 0",
	"fcfg err 35 0",
	"fcfg err 14 38",
	"fopen 1 /mnt/f 0x202 0",
	"fsrv 0",
	"fclose 1 1",
	"fopen 1 /mnt/f 0x0 0",
	"ffsync 1 1",
	"fclose 1 1",
	"fcfg err 14 0",
	// Bad replies: an interrupt reply for a finished request, a short
	// reply, a length mismatch, and an unknown request.
	"fraw 0 10000000000000000300000000000000",
	"fraw 0 1000000000000000",
	"fraw 0 3000000000000000000400000000000000000000000000000000000000000000",
	"fraw 0 10000000000000000004000000000000",
	// A signal interrupts a request the server holds.
	"fork 1",
	"sigaction 2 10 h 0x0 0x0",
	"fcfg hold 1",
	"fstat 2 /mnt/q",
	"fsrv 0",
	"tkill 1 2 10",
	"fsrv 0",
	"sigreturn 2",
	// The server does not support interrupts.
	"fcfg intr 1",
	"fcfg hold 1",
	"fstat 2 /mnt/q",
	"fsrv 0",
	"tkill 1 2 10",
	"fsrv 0",
	"tkill 1 2 10",
	"frel 0",
	"fsrv 0",
	"sigreturn 2",
	// A fatal signal abandons a held request.
	"fcfg hold 1",
	"fstat 2 /mnt/q",
	"fsrv 0",
	"kill 1 2 9",
	"wait 1 2 0x0",
	"frel 0",
	// A clone of the device serves the same connection.
	"fopen 1 /fuse 0x2 0",
	"fclone 1 1 0",
	"fclone 1 1 0",
	"fclone 1 0 1",
	"fpoll 1 1",
	"fstat 1 /mnt/none2",
	"fsrv 1",
	"fork 1",
	// A filesystem owned by another user refuses root.
	"fopen 1 /fuse 0x2 0",
	"fmount 1 /m2 2 fd=FD,user_id=5,group_id=5,rootmode=40755",
	"fsrv 2",
	"fstat 1 /m2",
	"fstatfs 1 /m2",
	"fopen 1 /m2/x 0x0 0",
	// An old protocol version, and default_permissions.
	"fopen 1 /fuse 0x2 0",
	"fcfg init_minor 12",
	"fcfg init_len 24",
	"fmount 1 /m3 3 fd=FD,user_id=0,group_id=0,rootmode=40000,max_read=100,default_permissions,allow_other",
	"fsrv 3",
	"fcfg init_minor 31",
	"fcfg init_len 64",
	"fopen 1 /m3/w 0xc2 0644",
	"fsrv 3",
	"fwrite 1 4 r10000",
	"fsrv 3",
	"fpread 1 4 10000 0",
	"fsrv 3",
	"fclose 1 4",
	"fsrv 3",
	// A major version mismatch, and bad mount options.
	"fopen 1 /fuse 0x2 0",
	"fcfg init_major 8",
	"fmount 1 /m4 4",
	"fsrv 4",
	"fcfg init_major 7",
	"fstat 1 /m4",
	"fopen 1 /init 0x0 0",
	"fmount 1 /m5 4 fd=FD,user_id=0,group_id=0",
	"fmount 1 /m5 4 fd=FD,user_id=0,group_id=0,rootmode=40000,bogus",
	"fmount 1 /m5 4 fd=FD,user_id=x,group_id=0,rootmode=40000",
	"fmount 1 /m5 5 fd=FD,user_id=0,group_id=0,rootmode=40000",
	"fmount 1 /m5 99 fd=FD,user_id=0,group_id=0,rootmode=40000",
	"fclose 1 5",
	// Closing the only device fd aborts the connection.
	"fcfg hold 1",
	"fstat 3 /m3/w2",
	"fsrv 3",
	"fclose 1 3",
	"fstat 1 /m3/zz",
	"fumount 1 /m3",
	"fumount 1 /m2",
	"fumount 1 /m4",
	// Unmount the first filesystem; the device stays open.
	"fumount 1 /mnt",
	"fpoll 1 0",
	"fclose 1 1",
	"fpoll 1 0",
	"fclose 1 0",
	"killall 0",
}
