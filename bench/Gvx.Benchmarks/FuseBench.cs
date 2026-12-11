// Twins of BenchmarkFuse in oracle/bench_fuse_test.go: a FUSE filesystem
// mounted at /mnt over /dev/fuse on the kernel of KernelBench, with one
// open file. RoundTrip sends an async FUSE_FSYNC and answers it through the
// device on one thread. Read4K reads 4 KiB on another thread while the
// benchmark thread serves FUSE_READ. Linux only.

using System.Buffers.Binary;
using BenchmarkDotNet.Attributes;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Vfs;
using Gvx.Sync;
using Gvx.Usermem;
using Gvx.Waiter;
using FileMode = Gvx.Abi.FileMode;
using FusePkg = Gvx.Sentry.Fsimpl.Fuse.Fuse;
using FuseType = Gvx.Sentry.Fsimpl.Fuse.FilesystemType;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using TaskContext = Gvx.IContext;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class FuseBench
{
    private KernelT _k = null!;
    private KTask _t = null!;
    private TaskContext _sctx = null!;
    private FileDescription _dev = null!;
    private FileDescription _file = null!;
    private readonly byte[] _req = new byte[135168];
    private readonly byte[] _out = new byte[135168];
    private readonly byte[] _reply = new byte[16];
    private IOSequence _reqSeq;
    private IOSequence _replySeq;
    private IOSequence _dst;

    private static Errno Check(Errno err, string what) =>
        err == Errno.NOERRNO ? err : throw new InvalidOperationException($"{what}: {err}");

    // Answers one request of the bench server, which serves a root directory
    // and one 1 MiB regular file with node ID 2 (Go fuseBenchReply).
    private static int Reply(ReadOnlySpan<byte> req, Span<byte> @out)
    {
        uint op = BinaryPrimitives.ReadUInt32LittleEndian(req[4..]);
        int payload = 0;
        switch (op)
        {
            case Linux.FUSE_INIT:
                {
                    Span<byte> p = @out[16..80];
                    p.Clear();
                    BinaryPrimitives.WriteUInt32LittleEndian(p, Linux.FUSE_KERNEL_VERSION);
                    BinaryPrimitives.WriteUInt32LittleEndian(p[4..], Linux.FUSE_KERNEL_MINOR_VERSION);
                    BinaryPrimitives.WriteUInt32LittleEndian(p[12..], BinaryPrimitives.ReadUInt32LittleEndian(req[52..]));
                    BinaryPrimitives.WriteUInt32LittleEndian(p[20..], 65536);
                    BinaryPrimitives.WriteUInt16LittleEndian(p[28..], 32);
                    payload = 64;
                    break;
                }
            case Linux.FUSE_LOOKUP:
                {
                    Span<byte> p = @out[16..144];
                    p.Clear();
                    BinaryPrimitives.WriteUInt64LittleEndian(p, 2);
                    BinaryPrimitives.WriteUInt64LittleEndian(p[16..], 1UL << 30);
                    BinaryPrimitives.WriteUInt64LittleEndian(p[24..], 1UL << 30);
                    Span<byte> a = p[40..];
                    BinaryPrimitives.WriteUInt64LittleEndian(a, 2);
                    BinaryPrimitives.WriteUInt64LittleEndian(a[8..], 1UL << 20);
                    BinaryPrimitives.WriteUInt32LittleEndian(a[60..], Linux.S_IFREG | 0x1A4 /* 0644 */);
                    BinaryPrimitives.WriteUInt32LittleEndian(a[64..], 1);
                    payload = 128;
                    break;
                }
            case Linux.FUSE_OPEN:
                {
                    Span<byte> p = @out[16..32];
                    p.Clear();
                    BinaryPrimitives.WriteUInt64LittleEndian(p, 1);
                    payload = 16;
                    break;
                }
            case Linux.FUSE_READ:
                payload = (int)BinaryPrimitives.ReadUInt32LittleEndian(req[56..]);
                @out.Slice(16, payload).Clear();
                break;
        }
        int n = 16 + payload;
        BinaryPrimitives.WriteUInt32LittleEndian(@out, (uint)n);
        BinaryPrimitives.WriteUInt32LittleEndian(@out[4..], 0);
        BinaryPrimitives.WriteUInt64LittleEndian(@out[8..], BinaryPrimitives.ReadUInt64LittleEndian(req[8..]));
        return n;
    }

    // Answers requests on the device until done is signalled (Go fuseBenchServe).
    private void Serve(Notification done)
    {
        var e = Entry.NewChannelEntry(EventMask.ReadableEvents, out Notification ch);
        Check(_dev.EventRegister(e), "register");
        try
        {
            while (true)
            {
                Errno err = _dev.Read(_sctx, _reqSeq, default, out long n);
                if (err == Errno.EAGAIN)
                {
                    if (Notification.ReceiveAny(ch, done, -1) == 1)
                    {
                        return;
                    }
                    continue;
                }
                Check(err, "read");
                int r = Reply(_req.AsSpan(0, (int)n), _out);
                Check(_dev.Write(_sctx, IOSequence.OfBytes(_out).TakeFirst(r), default, out _), "write");
            }
        }
        finally
        {
            _dev.EventUnregister(e);
        }
    }

    [GlobalSetup]
    public void GlobalSetup()
    {
        (_k, _t) = KernelBench.Setup();
        _sctx = _k.SupervisorContext();
        var creds = _t.Credentials();
        var vfsObj = _k.VFS();
        vfsObj.MustRegisterFilesystemType(FusePkg.Name, new FuseType(), new RegisterFilesystemTypeOptions { AllowUserMount = true });
        FusePkg.Register(vfsObj);
        var root = _t.FSContext().RootDirectory();
        var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse("/fuse"u8) };
        Check(vfsObj.MknodAt(_sctx, creds, ref pop, new MknodOptions { Mode = new FileMode((ushort)(Linux.ModeCharacterDevice | 0x1B6)), DevMajor = Linux.MISC_MAJOR, DevMinor = 229 }), "mknod");
        pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse("/mnt"u8) };
        var mopts = new MkdirOptions { Mode = new FileMode(0x1ED) };
        Check(vfsObj.MkdirAt(_sctx, creds, ref pop, ref mopts), "mkdir");
        pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse("/fuse"u8) };
        var opts = new OpenOptions { Flags = (uint)Linux.O_RDWR };
        Check(vfsObj.OpenAt(_sctx, creds, ref pop, ref opts, out var dev), "open /fuse");
        _dev = dev!;
        Check(_t.FDTable()!.NewFDs(_sctx, 0, [_dev], default, out _), "newfds");
        // GetFilesystem finds the device fd in the task's table.
        pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse("/mnt"u8) };
        Check(vfsObj.MountAt(_t, creds, "fuse", ref pop, FusePkg.Name, new MountOptions { GetFilesystemOptions = new GetFilesystemOptions { Data = "fd=0,user_id=0,group_id=0,rootmode=40000" } }, out _), "mount");

        _reqSeq = IOSequence.OfBytes(_req);
        // Open the file on another thread while this one serves INIT,
        // ACCESS, LOOKUP, and OPEN.
        var opened = new Notification();
        FileDescription? file = null;
        Errno oerr = Errno.NOERRNO;
        var opener = new Thread(() =>
        {
            var fpop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse("/mnt/f"u8) };
            var fopts = new OpenOptions { Flags = (uint)Linux.O_RDWR };
            oerr = vfsObj.OpenAt(_sctx, creds, ref fpop, ref fopts, out file);
            opened.Notify();
        });
        opener.Start();
        Serve(opened);
        opener.Join();
        Check(oerr, "open /mnt/f");
        _file = file!;
        root.DecRef(_sctx);

        BinaryPrimitives.WriteUInt32LittleEndian(_reply, 16);
        _replySeq = IOSequence.OfBytes(_reply);
        _dst = IOSequence.OfBytes(new byte[4096]);
    }

    [GlobalCleanup]
    public void GlobalCleanup() => _file.DecRef(_sctx);

    [Benchmark(Description = "Fuse/RoundTrip")]
    public void RoundTrip()
    {
        Check(_file.Sync(_sctx), "sync");
        Check(_dev.Read(_sctx, _reqSeq, default, out _), "read");
        BinaryPrimitives.WriteUInt64LittleEndian(_reply.AsSpan(8), BinaryPrimitives.ReadUInt64LittleEndian(_req.AsSpan(8)));
        Check(_dev.Write(_sctx, _replySeq, default, out _), "write");
    }

    /// <summary>The iterations of one Read4K invocation; Go runs b.N of them.</summary>
    public const int Read4KOps = 256;

    [Benchmark(Description = "Fuse/Read4K", OperationsPerInvoke = Read4KOps)]
    public void Read4K()
    {
        var done = new Notification();
        Errno rerr = Errno.NOERRNO;
        var reader = new Thread(() =>
        {
            for (int i = 0; i < Read4KOps; i++)
            {
                rerr = _file.PRead(_sctx, _dst, 0, default, out long n);
                if (rerr != Errno.NOERRNO || n != 4096)
                {
                    break;
                }
            }
            done.Notify();
        });
        reader.Start();
        Serve(done);
        reader.Join();
        Check(rerr, "pread");
    }
}
