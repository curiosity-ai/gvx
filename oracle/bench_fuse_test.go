package main

// Go side of the FUSE comparison. The C# twin lives in
// bench/Gvx.Benchmarks/FuseBench.cs under the same names. The fixture is the
// kernel of bench_kernel_test.go with a FUSE filesystem mounted at /mnt over
// /dev/fuse and one open file. RoundTrip sends an async FUSE_FSYNC and
// answers it through the device on one goroutine. Read4K reads 4 KiB from
// the file on one goroutine while the benchmark goroutine serves FUSE_READ.

import (
	"encoding/binary"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/fuse"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"
)

var fuseBenchLE = binary.LittleEndian

// fuseBenchReply answers one request of the bench server, which serves a
// root directory and one 1 MiB regular file with node ID 2.
func fuseBenchReply(req []byte, out []byte) []byte {
	op := linux.FUSEOpcode(fuseBenchLE.Uint32(req[4:]))
	var payload int
	switch op {
	case linux.FUSE_INIT:
		p := out[16:80]
		clear(p)
		fuseBenchLE.PutUint32(p[0:], linux.FUSE_KERNEL_VERSION)
		fuseBenchLE.PutUint32(p[4:], linux.FUSE_KERNEL_MINOR_VERSION)
		fuseBenchLE.PutUint32(p[12:], fuseBenchLE.Uint32(req[52:]))
		fuseBenchLE.PutUint32(p[20:], 65536)
		fuseBenchLE.PutUint16(p[28:], 32)
		payload = 64
	case linux.FUSE_LOOKUP:
		p := out[16:144]
		clear(p)
		fuseBenchLE.PutUint64(p[0:], 2)
		fuseBenchLE.PutUint64(p[16:], 1<<30)
		fuseBenchLE.PutUint64(p[24:], 1<<30)
		a := p[40:]
		fuseBenchLE.PutUint64(a[0:], 2)
		fuseBenchLE.PutUint64(a[8:], 1<<20)
		fuseBenchLE.PutUint32(a[60:], linux.S_IFREG|0o644)
		fuseBenchLE.PutUint32(a[64:], 1)
		payload = 128
	case linux.FUSE_OPEN:
		p := out[16:32]
		clear(p)
		fuseBenchLE.PutUint64(p[0:], 1)
		payload = 16
	case linux.FUSE_READ:
		payload = int(fuseBenchLE.Uint32(req[56:]))
		clear(out[16 : 16+payload])
	}
	n := 16 + payload
	fuseBenchLE.PutUint32(out[0:], uint32(n))
	fuseBenchLE.PutUint32(out[4:], 0)
	fuseBenchLE.PutUint64(out[8:], fuseBenchLE.Uint64(req[8:]))
	return out[:n]
}

// fuseBenchServe answers requests on dev until done is closed.
func fuseBenchServe(b *testing.B, ctx context.Context, dev *vfs.FileDescription, done <-chan struct{}) {
	req := make([]byte, 135168)
	out := make([]byte, 135168)
	e, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
	if err := dev.EventRegister(&e); err != nil {
		b.Fatal(err)
	}
	defer dev.EventUnregister(&e)
	for {
		n, err := dev.Read(ctx, usermem.BytesIOSequence(req), vfs.ReadOptions{})
		if err == linuxerr.ErrWouldBlock {
			select {
			case <-ch:
				continue
			case <-done:
				return
			}
		}
		if err != nil {
			b.Fatal(err)
		}
		r := fuseBenchReply(req[:n], out)
		if _, err := dev.Write(ctx, usermem.BytesIOSequence(r), vfs.WriteOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkFuse(b *testing.B) {
	k, t := kernelBenchSetup(b)
	sctx := k.SupervisorContext()
	creds := t.Credentials()
	vfsObj := k.VFS()
	vfsObj.MustRegisterFilesystemType(fuse.Name, &fuse.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	if err := fuse.Register(vfsObj); err != nil {
		b.Fatal(err)
	}
	root := t.FSContext().RootDirectory()
	pop := func(p string) *vfs.PathOperation {
		return &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(p)}
	}
	if err := vfsObj.MknodAt(sctx, creds, pop("/fuse"), &vfs.MknodOptions{Mode: linux.ModeCharacterDevice | 0o666, DevMajor: linux.MISC_MAJOR, DevMinor: 229}); err != nil {
		b.Fatal(err)
	}
	if err := vfsObj.MkdirAt(sctx, creds, pop("/mnt"), &vfs.MkdirOptions{Mode: 0o755}); err != nil {
		b.Fatal(err)
	}
	dev, err := vfsObj.OpenAt(sctx, creds, pop("/fuse"), &vfs.OpenOptions{Flags: linux.O_RDWR})
	if err != nil {
		b.Fatal(err)
	}
	if _, err := t.FDTable().NewFDs(sctx, 0, []*vfs.FileDescription{dev}, kernel.FDFlags{}); err != nil {
		b.Fatal(err)
	}
	// GetFilesystem finds the device fd in the task's table.
	if _, err := vfsObj.MountAt(t, creds, "fuse", pop("/mnt"), fuse.Name, &vfs.MountOptions{GetFilesystemOptions: vfs.GetFilesystemOptions{Data: "fd=0,user_id=0,group_id=0,rootmode=40000"}}); err != nil {
		b.Fatal(err)
	}
	// Open the file on another goroutine while this one serves INIT,
	// ACCESS, LOOKUP, and OPEN.
	var file *vfs.FileDescription
	opened := make(chan struct{})
	go func() {
		defer close(opened)
		file, err = vfsObj.OpenAt(sctx, creds, pop("/mnt/f"), &vfs.OpenOptions{Flags: linux.O_RDWR})
	}()
	fuseBenchServe(b, sctx, dev, opened)
	if err != nil {
		b.Fatal(err)
	}
	root.DecRef(sctx)

	req := make([]byte, 135168)
	reqSeq := usermem.BytesIOSequence(req)
	reply := make([]byte, 16)
	replySeq := usermem.BytesIOSequence(reply)
	fuseBenchLE.PutUint32(reply[0:], 16)
	b.Run("RoundTrip", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if err := file.Sync(sctx); err != nil {
				b.Fatal(err)
			}
			if _, err := dev.Read(sctx, reqSeq, vfs.ReadOptions{}); err != nil {
				b.Fatal(err)
			}
			fuseBenchLE.PutUint64(reply[8:], fuseBenchLE.Uint64(req[8:]))
			if _, err := dev.Write(sctx, replySeq, vfs.WriteOptions{}); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Read4K", func(b *testing.B) {
		b.ReportAllocs()
		dst := usermem.BytesIOSequence(make([]byte, 4096))
		done := make(chan struct{})
		var rerr error
		go func() {
			defer close(done)
			for i := 0; i < b.N; i++ {
				if n, err := file.PRead(sctx, dst, 0, vfs.ReadOptions{}); err != nil || n != 4096 {
					rerr = err
					return
				}
			}
		}()
		fuseBenchServe(b, sctx, dev, done)
		if rerr != nil {
			b.Fatal(rerr)
		}
	})
	file.DecRef(sctx)
}
