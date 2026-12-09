package kernelgolden

// Host file operations of the kernelsave scenarios ("host <op>" lines of
// kernel_save_test.go):
//
//	host setup                  create the kernel's host mount
//	host pipe <app> <hex>       import the read end of a host pipe holding hex at app
//	host file <app> <hex>       import a host memfd holding hex at app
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

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/fd"
	"z.gfire.dev/gvx/pkg/fdnotifier"
	"z.gfire.dev/gvx/pkg/sentry/checkpoint"
	"z.gfire.dev/gvx/pkg/sentry/fdimport"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/host"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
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
	default:
		f.t.Fatalf("unknown host op %q", line)
	}
}

// kernelRestoreContext returns the context of a restore of f's checkpoint:
// ctx with a new host file for each host file f imported.
func kernelRestoreContext(f *kernelFixture, ctx context.Context) context.Context {
	ctx = kernelExt4RestoreContext(f, ctx)
	ctx = kernelPrivateRestoreContext(f, ctx)
	imports := kernelHostImports[f]
	if len(imports) == 0 && len(kernelGoferMounts[f]) == 0 {
		return ctx
	}
	fdmap := make(map[checkpoint.ResourceID]int)
	kernelGoferRestoreFDs(f, fdmap)
	for _, im := range imports {
		data := im.data
		if im.kind == "pipe" {
			data = kernelHostRestoreData
		}
		fdmap[host.MakeResourceID("", im.app)] = kernelHostFile(f, im.kind, data, kernelHostRestoreFD(im.app))
	}
	return context.WithValue(ctx, vfs.CtxRestoreFilesystemFDMap, fdmap)
}
