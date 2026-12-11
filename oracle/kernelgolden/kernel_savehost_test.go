package kernelgolden

// Host file operations of the kernelsave scenarios ("host <op>" lines of
// kernel_save_test.go):
//
//	host setup                  create the kernel's host mount
//	host pipe <app> <hex>       import the read end of a host pipe holding hex at app
//	host file <app> <hex>       import a host memfd holding hex at app
//	host console                import the replica of a raw host pty as the
//	                            console (app fds 0 to 2)
//	host expose                 mount devpts at /dev/pts and expose the
//	                            console there (fdimport.ExposeConsole)
//	host ctty <tid>             make the console the controlling terminal
//	                            of tid's session
//	host tcsets <fd> <hex>      TCSETS on app fd with a 36-byte termios
//	host ttyin <hex>            write hex to the pty master and wait until
//	                            the replica is readable
//	host ttyout <n>             read n bytes from the pty master
//	host mmap <app> <pages> <shared|private>
//	                            map app fd read-write in task 1 and print
//	                            the address
//	host mread <addr> <n>       read n bytes of task 1's memory at addr
//	host mwrite <addr> <hex>    write hex to task 1's memory at addr
//
// The console's host pty is in raw mode, so its bytes pass unchanged. A
// restore gives the console a new host pty.
//
// Imported host fds sit at the fixed numbers kernelHostFD gives, because
// the checkpoint holds the number (fsutil.MmapCachedFile.fd). A restore
// gives each restore key a new host file at kernelHostRestoreFD: a pipe
// holding kernelHostRestoreData, or a memfd with the original contents.

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/fd"
	"z.gfire.dev/gvx/pkg/fdnotifier"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/checkpoint"
	"z.gfire.dev/gvx/pkg/sentry/fdimport"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/devpts"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/host"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/waiter"
)

// kernelStartFdnotifier starts fdnotifier's goroutine outside the synctest
// bubbles: the goroutine waits in epoll_wait, which a bubble cannot wait out.
func kernelStartFdnotifier(t interface{ Fatalf(string, ...any) }) {
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		t.Fatalf("pipe2: %v", err)
	}
	var q waiter.Queue
	if err := fdnotifier.AddFD(int32(p[0]), &q); err != nil {
		t.Fatalf("fdnotifier.AddFD: %v", err)
	}
	fdnotifier.RemoveFD(int32(p[0]))
	unix.Close(p[0])
	unix.Close(p[1])
}

// kernelHostImport is a host file that a scenario imported.
type kernelHostImport struct {
	app  int
	kind string
	data []byte
}

// kernelHostImports holds the host files each fixture imported.
var kernelHostImports = map[*kernelFixture][]kernelHostImport{}

// kernelHostRestoreData is the content of the pipes a restore gives.
var kernelHostRestoreData = []byte("rs")

// kernelHostFD is the host fd number of the host file imported at app.
func kernelHostFD(app int) int { return 4000 + app }

// kernelHostRestoreFD is the host fd number of the restored host file of app.
func kernelHostRestoreFD(app int) int { return 4100 + app }

// kernelHostPin moves fd to the fixed number to and returns to.
func kernelHostPin(f *kernelFixture, fd, to int) int {
	if err := unix.Dup3(fd, to, unix.O_CLOEXEC); err != nil {
		f.t.Fatalf("dup3: %v", err)
	}
	unix.Close(fd)
	return to
}

// kernelHostFile creates a host file of kind holding data at host fd to.
func kernelHostFile(f *kernelFixture, kind string, data []byte, to int) int {
	switch kind {
	case "pipe":
		var p [2]int
		if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
			f.t.Fatalf("pipe2: %v", err)
		}
		if len(data) > 0 {
			if _, err := unix.Write(p[1], data); err != nil {
				f.t.Fatalf("write: %v", err)
			}
		}
		// The write end stays open, so reads past the data block.
		return kernelHostPin(f, p[0], to)
	case "file":
		mfd, err := unix.MemfdCreate("kernel-golden-host", unix.MFD_CLOEXEC)
		if err != nil {
			f.t.Fatalf("memfd_create: %v", err)
		}
		if _, err := unix.Write(mfd, data); err != nil {
			f.t.Fatalf("write: %v", err)
		}
		if _, err := unix.Seek(mfd, 0, 0); err != nil {
			f.t.Fatalf("seek: %v", err)
		}
		return kernelHostPin(f, mfd, to)
	default:
		f.t.Fatalf("unknown host file kind %q", kind)
		return -1
	}
}

// kernelHostOp runs one "host" operation.
func kernelHostOp(f *kernelFixture, line string) {
	fmt.Fprintf(f.w, "> host %s\n", line)
	fs := strings.Fields(line)
	sctx := f.k.SupervisorContext()
	switch fs[0] {
	case "setup":
		vfsObj := f.k.VFS()
		hostFS, err := host.NewFilesystem(vfsObj)
		if err != nil {
			f.t.Fatalf("host.NewFilesystem: %v", err)
		}
		f.k.SetHostMount(vfsObj.NewDisconnectedMount(hostFS, nil, &vfs.MountOptions{}))
		hostFS.DecRef(sctx)
		fmt.Fprintf(f.w, "= ok\n")
	case "pipe", "file":
		app, err := strconv.Atoi(fs[1])
		if err != nil {
			f.t.Fatalf("bad line %q", line)
		}
		data, err := hex.DecodeString(fs[2])
		if err != nil {
			f.t.Fatalf("bad line %q", line)
		}
		hfd := kernelHostFile(f, fs[0], data, kernelHostFD(app))
		fds := map[int]*fd.FD{app: fd.New(hfd)}
		_, err = fdimport.Import(sctx, f.task(1).FDTable(), fds, fdimport.ImportOptions{Restorable: true, UID: auth.NoID, GID: auth.NoID})
		if err != nil {
			fmt.Fprintf(f.w, "= %v\n", err)
			return
		}
		kernelHostImports[f] = append(kernelHostImports[f], kernelHostImport{app: app, kind: fs[0], data: data})
		fmt.Fprintf(f.w, "= ok\n")
	case "console":
		_, replica := kernelHostPty(f, kernelHostFD(0), kernelHostTTYMasterFD)
		// runsc passes the console as three host fds; Import keeps the
		// first one.
		fds := map[int]*fd.FD{0: fd.New(replica)}
		for app := 1; app < 3; app++ {
			d, err := unix.FcntlInt(uintptr(replica), unix.F_DUPFD_CLOEXEC, 0)
			if err != nil {
				f.t.Fatalf("dup: %v", err)
			}
			fds[app] = fd.New(d)
		}
		tty, err := fdimport.Import(sctx, f.task(1).FDTable(), fds, fdimport.ImportOptions{Console: true, Restorable: true, UID: auth.NoID, GID: auth.NoID})
		for app := 1; app < 3; app++ {
			fds[app].Close()
		}
		if err != nil {
			fmt.Fprintf(f.w, "= %v\n", err)
			return
		}
		kernelHostTTY[f] = tty
		kernelHostImports[f] = append(kernelHostImports[f], kernelHostImport{app: 0, kind: "tty"})
		fmt.Fprintf(f.w, "= ok\n")
	case "expose":
		var out string
		f.run(1, func(t *kernel.Task) {
			vfsObj := f.k.VFS()
			vfsObj.MustRegisterFilesystemType(devpts.Name, &devpts.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
			mntns := t.MountNamespace()
			root := mntns.Root(t)
			defer root.DecRef(t)
			creds := t.Credentials()
			for _, p := range []string{"/dev", "/dev/pts"} {
				pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(p)}
				if err := vfsObj.MkdirAt(t, creds, &pop, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
					f.t.Fatalf("MkdirAt(%q): %v", p, err)
				}
			}
			pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/dev/pts")}
			if _, err := vfsObj.MountAt(t, creds, "devpts", &pop, devpts.Name, &vfs.MountOptions{}); err != nil {
				f.t.Fatalf("MountAt: %v", err)
			}
			tty, err := fdimport.ExposeConsole(t, mntns, t.FDTable(), kernelHostTTY[f])
			if err != nil {
				out = err.Error()
				return
			}
			kernelHostTTY[f] = tty
			out = fmt.Sprintf("%#x", tty.TTY().DeviceID())
		})
		fmt.Fprintf(f.w, "= %s\n", out)
	case "ctty":
		tid, _ := strconv.Atoi(fs[1])
		var out string
		f.run(tid, func(t *kernel.Task) {
			out = strconv.FormatInt(kernelErrno(t.ThreadGroup().SetControllingTTY(t, kernelHostTTY[f].TTY(), false, true)), 10)
		})
		fmt.Fprintf(f.w, "= %s\n", out)
	case "tcsets":
		app, _ := strconv.Atoi(fs[1])
		data, err := hex.DecodeString(fs[2])
		if err != nil || len(data) != (*linux.Termios)(nil).SizeBytes() {
			f.t.Fatalf("bad line %q", line)
		}
		scratch, ok := kernelHostScratch[f]
		if !ok {
			scratch = f.mmap(1)
			kernelHostScratch[f] = scratch
		}
		var out string
		f.run(1, func(t *kernel.Task) {
			file := t.GetFile(int32(app))
			if file == nil {
				f.t.Fatalf("no fd %d", app)
			}
			defer file.DecRef(t)
			if _, err := t.CopyOutBytes(scratch, data); err != nil {
				f.t.Fatalf("CopyOutBytes: %v", err)
			}
			var args arch.SyscallArguments
			args[1].Value = linux.TCSETS
			args[2].Value = uintptr(scratch)
			_, err := file.Ioctl(t, t.MemoryManager(), 16, args)
			out = strconv.FormatInt(kernelErrno(err), 10)
		})
		fmt.Fprintf(f.w, "= %s\n", out)
	case "ttyin":
		data, err := hex.DecodeString(fs[1])
		if err != nil {
			f.t.Fatalf("bad line %q", line)
		}
		if _, err := unix.Write(kernelHostTTYMaster, data); err != nil {
			f.t.Fatalf("write: %v", err)
		}
		kernelHostPoll(f, kernelHostTTYReplica)
		fmt.Fprintf(f.w, "= ok\n")
	case "ttyout":
		n, _ := strconv.Atoi(fs[1])
		b := make([]byte, n)
		got := 0
		for got < n {
			kernelHostPoll(f, kernelHostTTYMaster)
			r, err := unix.Read(kernelHostTTYMaster, b[got:])
			if err == unix.EINTR || err == unix.EAGAIN {
				continue
			}
			if err != nil {
				f.t.Fatalf("read: %v", err)
			}
			got += r
		}
		fmt.Fprintf(f.w, "= %s\n", hex.EncodeToString(b))
	case "mmap":
		// A pma of a host file accounts its pages in the global memory
		// accounting, which runsc sets up at boot.
		if usage.MemoryAccounting == nil {
			usage.MemoryAccounting = usage.NewMemoryLocked()
		}
		app, _ := strconv.Atoi(fs[1])
		pages, _ := strconv.Atoi(fs[2])
		var out string
		f.run(1, func(t *kernel.Task) {
			file := t.GetFile(int32(app))
			if file == nil {
				f.t.Fatalf("no fd %d", app)
			}
			defer file.DecRef(t)
			opts := memmap.MMapOpts{
				Length:   uint64(pages) * hostarch.PageSize,
				Private:  fs[3] == "private",
				Perms:    hostarch.ReadWrite,
				MaxPerms: hostarch.AnyAccess,
			}
			if err := file.ConfigureMMap(t, &opts); err != nil {
				out = strconv.FormatInt(kernelErrno(err), 10)
				return
			}
			addr, err := t.MemoryManager().MMap(t, opts)
			if err != nil {
				out = strconv.FormatInt(kernelErrno(err), 10)
				return
			}
			out = fmt.Sprintf("%#x", addr)
		})
		fmt.Fprintf(f.w, "= %s\n", out)
	case "mread", "mwrite":
		addr, err := strconv.ParseUint(fs[1], 0, 64)
		if err != nil {
			f.t.Fatalf("bad line %q", line)
		}
		var out string
		f.run(1, func(t *kernel.Task) {
			if fs[0] == "mread" {
				n, _ := strconv.Atoi(fs[2])
				b := make([]byte, n)
				if _, err := t.CopyInBytes(hostarch.Addr(addr), b); err != nil {
					out = strconv.FormatInt(kernelErrno(err), 10)
					return
				}
				out = hex.EncodeToString(b)
				return
			}
			data, err := hex.DecodeString(fs[2])
			if err != nil {
				f.t.Fatalf("bad line %q", line)
			}
			n, err := t.CopyOutBytes(hostarch.Addr(addr), data)
			if err != nil {
				out = strconv.FormatInt(kernelErrno(err), 10)
				return
			}
			out = strconv.Itoa(n)
		})
		fmt.Fprintf(f.w, "= %s\n", out)
	default:
		f.t.Fatalf("unknown host op %q", line)
	}
}

// kernelRestoreExtraContext, if set, adds values to the context of every
// restore (sibling goldens: device remappings).
var kernelRestoreExtraContext func(ctx context.Context) context.Context

// kernelRestoreContext returns the context of a restore of f's checkpoint:
// ctx with a new host file for each host file f imported.
func kernelRestoreContext(f *kernelFixture, ctx context.Context) context.Context {
	if kernelRestoreExtraContext != nil {
		ctx = kernelRestoreExtraContext(ctx)
	}
	ctx = kernelExt4RestoreContext(f, ctx)
	ctx = kernelHostfsRestoreContext(f, ctx)
	ctx = kernelPrivateRestoreContext(f, ctx)
	imports := kernelHostImports[f]
	if len(imports) == 0 && len(kernelGoferMounts[f]) == 0 {
		return ctx
	}
	fdmap := make(map[checkpoint.ResourceID]int)
	kernelGoferRestoreFDs(f, fdmap)
	for _, im := range imports {
		if im.kind == "tty" {
			_, replica := kernelHostPty(f, kernelHostRestoreFD(im.app), kernelHostTTYMasterFD+100)
			fdmap[host.MakeResourceID("", im.app)] = replica
			continue
		}
		data := im.data
		if im.kind == "pipe" {
			data = kernelHostRestoreData
		}
		fdmap[host.MakeResourceID("", im.app)] = kernelHostFile(f, im.kind, data, kernelHostRestoreFD(im.app))
	}
	return context.WithValue(ctx, vfs.CtxRestoreFilesystemFDMap, fdmap)
}
