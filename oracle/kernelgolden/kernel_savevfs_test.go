package kernelgolden

// VFS object operations of the kernelsave scenarios ("vfs <op>" lines of
// kernel_save_test.go): epoll instances, inotify instances and watches, and
// file locks. They print their results.
//
//	vfs epoll                                  create an epoll instance on task 1; print the fd
//	vfs ctl <epfd> <op> <fd> <events> <data>   epoll_ctl on task 1 (1 add, 2 delete, 3 modify)
//	vfs wait <epfd> <max>                      read up to max ready events on task 1
//	vfs inotify                                create a non-blocking inotify instance on task 1; print the fd
//	vfs eventfd <initval> <sem>                create a non-blocking eventfd on task 1 (sem 1: semaphore mode); print the fd
//	vfs signalfd <mask>                        create a non-blocking signalfd of task 1 for the signals in mask; print the fd
//	vfs watch <ifd> <dirfd> <path> <mask>      add a watch on a path relative to a directory fd
//	vfs flock <tid> <fd> <type>                take a BSD lock without blocking (0 read, 1 write)
//	vfs lock <tid> <fd> <type> <start> <end>   take a POSIX lock without blocking, owned by the task's FD table

import (
	"fmt"
	"strconv"
	"strings"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/eventfd"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/lock"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/signalfd"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// kernelVfsOp runs one "vfs" operation.
func kernelVfsOp(f *kernelFixture, line string) {
	fmt.Fprintf(f.w, "> vfs %s\n", line)
	fs := strings.Fields(line)
	n := func(i int) int64 {
		v, err := strconv.ParseInt(fs[i], 0, 64)
		if err != nil {
			f.t.Fatalf("bad number in %q", line)
		}
		return v
	}
	tid := 1
	switch fs[0] {
	case "flock", "lock":
		tid = int(n(1))
		fs = append(fs[:1], fs[2:]...)
	}
	vfsObj := f.k.VFS()
	var out string
	f.run(tid, func(t *kernel.Task) {
		file := func(i int) *vfs.FileDescription {
			fd := t.GetFile(int32(n(i)))
			if fd == nil {
				f.t.Fatalf("no fd %s in %q", fs[i], line)
			}
			return fd
		}
		newFD := func(fd *vfs.FileDescription, err error) {
			if err != nil {
				out = strconv.FormatInt(kernelErrno(err), 10)
				return
			}
			defer fd.DecRef(t)
			n, err := t.NewFDFrom(0, fd, kernel.FDFlags{})
			if err != nil {
				f.t.Fatalf("NewFDFrom: %v", err)
			}
			out = strconv.Itoa(int(n))
		}
		switch fs[0] {
		case "epoll":
			newFD(vfsObj.NewEpollInstanceFD(t))
		case "ctl":
			epfd := file(1)
			defer epfd.DecRef(t)
			ep := epfd.Impl().(*vfs.EpollInstance)
			target := file(3)
			defer target.DecRef(t)
			ev := linux.EpollEvent{Events: uint32(n(4)), Data: [2]int32{int32(n(5)), 0}}
			var err error
			switch n(2) {
			case linux.EPOLL_CTL_ADD:
				err = ep.AddInterest(target, int32(n(3)), ev)
			case linux.EPOLL_CTL_DEL:
				err = ep.DeleteInterest(target, int32(n(3)))
			case linux.EPOLL_CTL_MOD:
				err = ep.ModifyInterest(target, int32(n(3)), ev)
			}
			out = strconv.FormatInt(kernelErrno(err), 10)
		case "wait":
			epfd := file(1)
			defer epfd.DecRef(t)
			evs := epfd.Impl().(*vfs.EpollInstance).ReadEvents(nil, int(n(2)))
			var s []string
			for _, ev := range evs {
				s = append(s, fmt.Sprintf("%#x:%d", ev.Events, ev.Data[0]))
			}
			out = strings.Join(s, " ")
		case "inotify":
			newFD(vfs.NewInotifyFD(t, vfsObj, linux.O_NONBLOCK))
		case "eventfd":
			newFD(eventfd.New(t, vfsObj, uint64(n(1)), n(2) == 1, linux.O_RDWR|linux.O_NONBLOCK))
		case "signalfd":
			// signalfd <mask>: a signalfd of task 1.
			newFD(signalfd.New(vfsObj, t, linux.SignalSet(n(1)), linux.O_RDWR|linux.O_NONBLOCK))
		case "watch":
			ifd := file(1)
			defer ifd.DecRef(t)
			dir := file(2)
			defer dir.DecRef(t)
			root := t.FSContext().RootDirectory()
			defer root.DecRef(t)
			pop := vfs.PathOperation{Root: root, Start: dir.VirtualDentry(), Path: fspath.Parse(fs[3])}
			d, err := vfsObj.GetDentryAt(t, t.Credentials(), &pop, &vfs.GetDentryOptions{})
			if err != nil {
				out = strconv.FormatInt(kernelErrno(err), 10)
				return
			}
			defer d.DecRef(t)
			out = strconv.Itoa(int(ifd.Impl().(*vfs.Inotify).AddWatch(d.Dentry(), uint32(n(4)))))
		case "flock":
			fd := file(1)
			defer fd.DecRef(t)
			err := fd.LockBSD(t, int32(t.TGIDInRoot()), lock.LockType(n(2)), false)
			out = strconv.FormatInt(kernelErrno(err), 10)
		case "lock":
			fd := file(1)
			defer fd.DecRef(t)
			r := lock.LockRange{Start: uint64(n(3)), End: uint64(n(4))}
			err := fd.LockPOSIX(t, t.FDTable(), int32(t.TGIDInRoot()), lock.LockType(n(2)), r, false)
			out = strconv.FormatInt(kernelErrno(err), 10)
		default:
			f.t.Fatalf("unknown vfs op %q", line)
		}
	})
	fmt.Fprintf(f.w, "= %s\n", out)
}
