// Port of pkg/sentry/syscalls/linux/sys_getdents.go. Go pools the callback
// with sync.Pool; the port keeps one per thread.

using System.Buffers.Binary;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Vfs;
using KTask = Gvx.Sentry.Kernel.Task;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    /// <summary>The size of a dirent without its name (Go: DirentStructBytesWithoutName).</summary>
    public const int DirentStructBytesWithoutName = 8 + 8 + 2 + 1 + 1;

    [ThreadStatic]
    private static GetdentsCallback? t_getdentsCallback;

    /// <summary>getdents(2).</summary>
    public static Errno Getdents(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        GetdentsImpl(t, args, false, out rval, out ctrl);

    /// <summary>getdents64(2).</summary>
    public static Errno Getdents64(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        GetdentsImpl(t, args, true, out rval, out ctrl);

    private static Errno GetdentsImpl(KTask t, in SyscallArguments args, bool isGetdents64, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var addr = args[1].Pointer();
        int size = args[2].Int();
        if (size < DirentStructBytesWithoutName)
        {
            return Errno.EINVAL;
        }
        var file = t.GetFile(args[0].Int());
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            var err = t.MemoryManager()!.EnsurePMAsExist(t, addr, size, default, out long allowedSize);
            if (allowedSize == 0)
            {
                return err;
            }
            var cb = t_getdentsCallback ?? new GetdentsCallback();
            t_getdentsCallback = null;
            cb.Reset(t, (int)allowedSize, size, isGetdents64);
            err = file.IterDirents(t, cb);
            t.CopyOutBytes(addr, cb.Buf.AsSpan(0, cb.Copied), out int n);
            cb.T = null;
            t_getdentsCallback = cb;
            if (n == 0)
            {
                return err;
            }
            rval = (ulong)n;
            return Errno.NOERRNO;
        }
        finally
        {
            file.DecRef(t);
        }
    }

    private sealed class GetdentsCallback : IIterDirentsCallback
    {
        public KTask? T;
        public byte[] Buf = [];
        private int _size;
        public int Copied;
        private int _userReportedSize;
        private bool _isGetdents64;

        public void Reset(KTask t, int size, int userReportedSize, bool isGetdents64)
        {
            if (Buf.Length < size)
            {
                Buf = new byte[size];
            }
            T = t;
            _size = size;
            Copied = 0;
            _userReportedSize = userReportedSize;
            _isGetdents64 = isGetdents64;
        }

        public Errno Handle(Dirent dirent)
        {
            int remaining = _size - Copied;
            var name = dirent.Name.Span;
            int size = (DirentStructBytesWithoutName + name.Length + 7) & ~7;
            if (size > remaining)
            {
                if (Copied == 0 && _userReportedSize >= size)
                {
                    return Errno.EFAULT;
                }
                return Errno.EINVAL;
            }
            var buf = Buf.AsSpan(Copied, size);
            BinaryPrimitives.WriteUInt64LittleEndian(buf, dirent.Ino);
            BinaryPrimitives.WriteUInt64LittleEndian(buf[8..], (ulong)dirent.NextOff);
            BinaryPrimitives.WriteUInt16LittleEndian(buf[16..], (ushort)size);
            if (_isGetdents64)
            {
                buf[18] = dirent.Type;
                name.CopyTo(buf[19..]);
                buf[(19 + name.Length)..].Clear();
            }
            else
            {
                if (T!.Arch().Width() != 8)
                {
                    throw new InvalidOperationException($"unsupported sizeof(unsigned long): {T.Arch().Width()}");
                }
                name.CopyTo(buf[18..]);
                buf[(18 + name.Length)..(size - 1)].Clear();
                buf[size - 1] = dirent.Type;
            }
            Copied += size;
            return Errno.NOERRNO;
        }
    }
}
