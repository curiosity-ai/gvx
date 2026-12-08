package main

// Golden data for pkg/sentry/kernel/pipe. A random scenario driver opens
// real VFSPipe file descriptions on an anonymous mount, reads, writes,
// splices, and tees, and prints every input it draws and every result.
// Waiter callbacks and SIGPIPE deliveries print as indented lines inside an
// operation. tests/Gvx.Tests/PipeGoldenTests.cs replays it.
//
// The context's BlockOn fails at once, so blocking FIFO opens end with
// EINTR deterministically.

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"math/rand/v2"
	"path/filepath"
	"strings"
	"syscall"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel/pipe"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

func init() { registerGolden("pipe", goldenPipe) }

// BlockOn fails at once, as if the task were interrupted.
func (c *ipcCtx) BlockOn(waiter.Waitable, waiter.EventMask) bool { return false }

func pipeErr(err error) string {
	if err == nil {
		return "ok"
	}
	if err == io.EOF {
		return "EOF"
	}
	if e, ok := err.(*errors.Error); ok {
		return fmt.Sprintf("err=%d", e.Errno())
	}
	if e, ok := err.(syscall.Errno); ok {
		return fmt.Sprintf("err=%d", uintptr(e))
	}
	panic(fmt.Sprintf("unexpected error %T %v", err, err))
}

// pmFile is a regular in-memory file for splices to and from non-pipes.
// Each Write or Read moves at most limit bytes, so splices can be short.
type pmFile struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.NoLockFD
	vfs.DentryMetadataFileDescriptionImpl
	data  []byte
	limit int64
}

func (*pmFile) Release(context.Context) {}

func (f *pmFile) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	return f.PWrite(ctx, src, int64(len(f.data)), opts)
}

func (f *pmFile) PWrite(ctx context.Context, src usermem.IOSequence, off int64, opts vfs.WriteOptions) (int64, error) {
	n := min(src.NumBytes(), f.limit)
	buf := make([]byte, n)
	c, err := src.CopyIn(ctx, buf)
	if end := off + int64(c); end > int64(len(f.data)) {
		f.data = append(f.data, make([]byte, end-int64(len(f.data)))...)
	}
	copy(f.data[off:], buf[:c])
	return int64(c), err
}

func (f *pmFile) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	n, err := f.PRead(ctx, dst, 0, opts)
	f.data = f.data[n:]
	return n, err
}

func (f *pmFile) PRead(ctx context.Context, dst usermem.IOSequence, off int64, opts vfs.ReadOptions) (int64, error) {
	if off >= int64(len(f.data)) {
		return 0, io.EOF
	}
	n := min(dst.NumBytes(), f.limit, int64(len(f.data))-off)
	c, err := dst.CopyOut(ctx, f.data[off:off+n])
	return int64(c), err
}

type pipeListener struct {
	w    *bufio.Writer
	name string
}

func (l *pipeListener) NotifyEvent(m waiter.EventMask) {
	fmt.Fprintf(l.w, "  ev %s %#x\n", l.name, uint64(m))
}

func goldenPipe(dir string) error {
	r := rand.New(rand.NewPCG(95, 96))
	return createText(filepath.Join(dir, "trace.txt"), func(w *bufio.Writer) {
		for sc := 0; sc < 60; sc++ {
			pipeScenario(w, r, sc)
		}
	})
}

var pipeOpenFlags = []uint32{
	linux.O_RDONLY, linux.O_WRONLY, linux.O_RDWR, linux.O_RDONLY | linux.O_NONBLOCK,
	linux.O_WRONLY | linux.O_NONBLOCK, linux.O_RDWR | linux.O_NONBLOCK, linux.O_ACCMODE,
}

func pipeScenario(w *bufio.Writer, r *rand.Rand, sc int) {
	creds := ipcMakeCreds()
	clock := &ktime.SyntheticClock{}
	clock.Store(ktime.FromNanoseconds(1_700_000_000_000_000_000))
	ctx := &ipcCtx{Context: context.Background(), creds: creds[0], clock: clock, extra: map[any]any{}}
	ctx.extra[linux.CtxSignalNoInfoFunc] = func(sig linux.Signal) error {
		fmt.Fprintf(w, "  sig %d\n", sig)
		return nil
	}
	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		panic(err)
	}
	vd := vfsObj.NewAnonVirtualDentry("pipe")
	defer vd.DecRef(ctx)

	named := r.IntN(2) == 0
	size := []int64{-1, 0, 4096, 8192, 65536, 1 << 20, 1<<20 + 1}[r.IntN(7)]
	fmt.Fprintf(w, "scenario %d %v %d\n", sc, named, size)
	vp := pipe.NewVFSPipe(named, size)

	type fdEnt struct {
		name string
		fd   *vfs.FileDescription
		pfd  *pipe.VFSPipeFD
		e    *waiter.Entry
	}
	var fds []*fdEnt
	nextFD := 0
	var files []*pmFile
	var fileFDs []*vfs.FileDescription
	pick := func() *fdEnt {
		if len(fds) == 0 {
			return nil
		}
		return fds[r.IntN(len(fds))]
	}
	add := func(fd *vfs.FileDescription) string {
		e := &fdEnt{name: fmt.Sprintf("f%d", nextFD), fd: fd, pfd: fd.Impl().(*pipe.VFSPipeFD)}
		nextFD++
		fds = append(fds, e)
		return e.name
	}
	drop := func(e *fdEnt) {
		for i, x := range fds {
			if x == e {
				fds = append(fds[:i], fds[i+1:]...)
				return
			}
		}
	}
	// A second pipe for splice and tee.
	vp2 := pipe.NewVFSPipe(false, 8192)
	r2, w2, err := vp2.ReaderWriterPair(ctx, vd.Mount(), vd.Dentry(), 0)
	if err != nil {
		panic(err)
	}
	p2r, p2w := r2.Impl().(*pipe.VFSPipeFD), w2.Impl().(*pipe.VFSPipeFD)
	sizes := []int64{0, 1, 7, 100, 4095, 4096, 4097, 8192, 65536, 65537, 70000}

	for op := 0; op < 80; op++ {
		k := r.IntN(100)
		if len(fds) == 0 && k >= 15 {
			k = r.IntN(15)
		}
		switch {
		case k < 6:
			fl := []uint32{0, linux.O_NONBLOCK}[r.IntN(2)]
			fmt.Fprintf(w, "pair %#x\n", fl)
			rd, wr, err := vp.ReaderWriterPair(ctx, vd.Mount(), vd.Dentry(), fl)
			if err != nil {
				fmt.Fprintf(w, "= %s\n", pipeErr(err))
				break
			}
			a := add(rd)
			b := add(wr)
			fmt.Fprintf(w, "= %s %s\n", a, b)
		case k < 15:
			fl := pipeOpenFlags[r.IntN(len(pipeOpenFlags))]
			fmt.Fprintf(w, "open %#x\n", fl)
			fd, err := vp.Open(ctx, vd.Mount(), vd.Dentry(), fl, &vfs.FileLocks{})
			if err != nil {
				fmt.Fprintf(w, "= %s\n", pipeErr(err))
				break
			}
			fmt.Fprintf(w, "= %s\n", add(fd))
		case k < 30:
			e := pick()
			n := sizes[r.IntN(len(sizes))]
			seed := r.Uint32() & 0xff
			fmt.Fprintf(w, "write %s %d %d\n", e.name, n, seed)
			c, err := e.fd.Write(ctx, usermem.BytesIOSequence(ipcText(int(n), seed)), vfs.WriteOptions{})
			fmt.Fprintf(w, "= %d %s\n", c, pipeErr(err))
		case k < 45:
			e := pick()
			n := sizes[r.IntN(len(sizes))]
			fmt.Fprintf(w, "read %s %d\n", e.name, n)
			buf := make([]byte, n)
			c, err := e.fd.Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
			fmt.Fprintf(w, "= %d %s %x\n", c, pipeErr(err), ipcFnv(buf[:c]))
		case k < 52:
			e := pick()
			fmt.Fprintf(w, "ready %s\n", e.name)
			fmt.Fprintf(w, "= %#x\n", uint64(e.fd.Readiness(waiter.AllEvents|waiter.EventInternal)))
		case k < 57:
			e := pick()
			if e.e != nil {
				break
			}
			mask := waiter.EventMask(r.Uint64() & uint64(waiter.AllEvents|waiter.EventInternal))
			fmt.Fprintf(w, "watch %s %#x\n", e.name, uint64(mask))
			e.e = &waiter.Entry{}
			e.e.Init(&pipeListener{w: w, name: e.name}, mask)
			err := e.fd.EventRegister(e.e)
			fmt.Fprintf(w, "= %s\n", pipeErr(err))
		case k < 63:
			e := pick()
			fmt.Fprintf(w, "close %s\n", e.name)
			if e.e != nil {
				e.fd.EventUnregister(e.e)
			}
			e.fd.DecRef(ctx)
			drop(e)
			fmt.Fprintf(w, "= ok\n")
		case k < 67:
			e := pick()
			cmd := []uint32{linux.FIONREAD, linux.TCGETS}[r.IntN(2)]
			fmt.Fprintf(w, "ioctl %s %#x\n", e.name, cmd)
			buf := make([]byte, 4)
			var args arch.SyscallArguments
			args[1].Value = uintptr(cmd)
			args[2].Value = 0
			ret, err := e.fd.Ioctl(ctx, &usermem.BytesIO{Bytes: buf}, 0, args)
			fmt.Fprintf(w, "= %d %s %x\n", ret, pipeErr(err), buf)
		case k < 72:
			e := pick()
			n := []int64{-1, 0, 100, 4096, 8192, 65536, 1 << 20, 1<<20 + 1}[r.IntN(8)]
			fmt.Fprintf(w, "setsize %s %d\n", e.name, n)
			got, err := e.pfd.SetPipeSize(n)
			fmt.Fprintf(w, "= %d %s size=%d\n", got, pipeErr(err), e.pfd.PipeSize())
		case k < 80:
			e := pick()
			tee := r.IntN(2) == 0
			toOther := r.IntN(2) == 0
			n := sizes[r.IntN(len(sizes))]
			fmt.Fprintf(w, "splice %s %v %v %d\n", e.name, tee, toOther, n)
			dst, src := p2w, e.pfd
			if !toOther {
				dst, src = e.pfd, p2r
			}
			var c int64
			if tee {
				c, err = pipe.Tee(ctx, dst, src, n)
			} else {
				c, err = pipe.Splice(ctx, dst, src, n)
			}
			fmt.Fprintf(w, "= %d %s other=%#x\n", c, pipeErr(err), uint64(r2.Readiness(waiter.AllEvents)))
		case k < 84:
			fmt.Fprintf(w, "drain\n")
			buf := make([]byte, 1<<17)
			c, err := r2.Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
			fmt.Fprintf(w, "= %d %s %x\n", c, pipeErr(err), ipcFnv(buf[:c]))
		case k < 92:
			e := pick()
			limit := []int64{1, 100, 4096, 1 << 20}[r.IntN(4)]
			n := sizes[r.IntN(len(sizes))]
			off := []int64{-1, -1, 0, 10}[r.IntN(4)]
			toFile := r.IntN(2) == 0
			fmt.Fprintf(w, "splicefile %s %v %d %d %d\n", e.name, toFile, limit, n, off)
			f := &pmFile{limit: limit}
			if !toFile {
				f.data = ipcText(70000, uint32(len(files)))
			}
			if err := f.vfsfd.Init(f, linux.O_RDWR, ctx.creds, vd.Mount(), vd.Dentry(), &vfs.FileDescriptionOptions{}); err != nil {
				panic(err)
			}
			files = append(files, f)
			fileFDs = append(fileFDs, &f.vfsfd)
			var c int64
			if toFile {
				c, err = e.pfd.SpliceToNonPipe(ctx, &f.vfsfd, off, n)
			} else {
				c, err = e.pfd.SpliceFromNonPipe(ctx, &f.vfsfd, off, n)
			}
			fmt.Fprintf(w, "= %d %s file=%d %x\n", c, pipeErr(err), len(f.data), ipcFnv(f.data))
		case k < 96:
			e := pick()
			dup := r.IntN(2) == 0
			n := sizes[r.IntN(len(sizes))]
			fmt.Fprintf(w, "writeto %s %v %d\n", e.name, dup, n)
			var b bytes.Buffer
			c, err := e.pfd.Pipe().WriteTo(ctx, &b, n, dup)
			fmt.Fprintf(w, "= %d %s %x\n", c, pipeErr(err), ipcFnv(b.Bytes()))
		case k < 98:
			e := pick()
			n := sizes[r.IntN(len(sizes))]
			avail := []int64{0, 5, 100, 70000}[r.IntN(4)]
			fmt.Fprintf(w, "readfrom %s %d %d\n", e.name, n, avail)
			c, err := e.pfd.Pipe().ReadFrom(ctx, bytes.NewReader(ipcText(int(avail), 3)), n)
			fmt.Fprintf(w, "= %d %s\n", c, pipeErr(err))
		default:
			e := pick()
			fmt.Fprintf(w, "seekish %s\n", e.name)
			buf := make([]byte, 8)
			c, err := e.fd.PRead(ctx, usermem.BytesIOSequence(buf), 0, vfs.ReadOptions{})
			c2, err2 := e.fd.PWrite(ctx, usermem.BytesIOSequence(buf), 0, vfs.WriteOptions{})
			err3 := e.fd.Allocate(ctx, 0, 0, 10)
			fmt.Fprintf(w, "= %d %s %d %s %s epollable=%v\n", c, pipeErr(err), c2, pipeErr(err2), pipeErr(err3), e.fd.Epollable())
		}
	}
	var names []string
	for _, e := range fds {
		names = append(names, e.name)
		if e.e != nil {
			e.fd.EventUnregister(e.e)
		}
	}
	fmt.Fprintf(w, "closeall %s\n", strings.Join(names, ","))
	for _, e := range fds {
		e.fd.DecRef(ctx)
	}
	fmt.Fprintf(w, "= ok\n")
	for _, fd := range fileFDs {
		fd.DecRef(ctx)
	}
	r2.DecRef(ctx)
	w2.DecRef(ctx)
}
