// Port of pkg/sentry/devices/memdev/kmsg_xplat.go: /dev/kmsg, which reads
// and writes the kernel log of the opening task's kernel.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using KernelT = Gvx.Sentry.Kernel.Kernel;

namespace Gvx.Sentry.Devices.Memdev;

public static partial class Memdev
{
    internal const uint KmsgDevMinor = 11;

    /// <summary>Registers /dev/kmsg in vfsObj (Go: RegisterKmsg).</summary>
    public static void RegisterKmsg(VirtualFilesystem vfsObj) =>
        vfsObj.RegisterDevice(DeviceKind.CharDevice, Linux.MEM_MAJOR, KmsgDevMinor, new KmsgDevice(), new RegisterDeviceOptions
        {
            GroupName = "mem",
            Pathname = "kmsg",
            FilePerms = 0x1A4, // 0644
        });
}

/// <summary>The /dev/kmsg device (Go: kmsgDevice).</summary>
internal sealed class KmsgDevice : IDevice
{
    public Errno Open(IContext ctx, Mount mnt, Dentry vfsd, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        var k = KernelT.KernelFromContext(ctx);
        if (k is null)
        {
            return Errno.ENODEV;
        }
        var creds = AuthPkg.CredentialsFromContext(ctx);
        var klog = k.KernelLog();
        if (klog.DevkmsgMode() == KernelLog.DevkmsgOff)
        {
            return Errno.EPERM;
        }
        if ((opts.Flags & Linux.O_ACCMODE) != Linux.O_WRONLY && klog.DmesgRestrict() && !KernelLog.CanReadKernelLog(creds, k))
        {
            return Errno.EPERM;
        }
        var impl = new KmsgFD(klog, klog.FirstSeq());
        var err = impl.Vfsfd.Init(impl, opts.Flags, creds, mnt, vfsd, new FileDescriptionOptions
        {
            UseDentryMetadata = true,
            SpecialFile = true,
        });
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fd = impl.Vfsfd;
        return Errno.NOERRNO;
    }
}

/// <summary>
/// A /dev/kmsg file description (Go: kmsgFD). Each read returns one record
/// from seq; a reader that the ring overran gets EPIPE once.
/// </summary>
internal sealed class KmsgFD(KernelLog log, ulong seq) : FileDescriptionImpl
{
    public readonly FileDescription Vfsfd = new();
    private readonly LogRateLimit _limit = new();
    private readonly System.Threading.Lock _mu = new();
    private ulong _seq = seq;

    public override void Release(IContext ctx)
    {
        string comm = KernelT.TaskFromContext(ctx) is { } t ? t.Name() : "kernel";
        log.ReleaseDevkmsg(_limit, comm);
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();

    public override EventMask Readiness(EventMask mask)
    {
        lock (_mu)
        {
            if (!log.Lookup(_seq, out var rec))
            {
                return 0;
            }
            EventMask ready = EventMask.ReadableEvents;
            if (rec.Seq != _seq)
            {
                ready |= EventMask.EventErr | EventMask.EventPri;
            }
            return ready & mask;
        }
    }

    public override Errno EventRegister(Entry e) => log.EventRegister(e);

    public override void EventUnregister(Entry e) => log.EventUnregister(e);

    public override bool Epollable() => true;

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        n = 0;
        lock (_mu)
        {
            if (!log.Lookup(_seq, out var rec))
            {
                return Errno.EWOULDBLOCK;
            }
            if (rec.Seq != _seq)
            {
                // The reader fell behind the ring; report it once and
                // continue from the oldest record.
                _seq = rec.Seq;
                return Errno.EPIPE;
            }
            var line = new List<byte>();
            rec.AppendKmsg(line);
            _seq = rec.Seq + 1;
            if (line.Count > dst.NumBytes)
            {
                return Errno.EINVAL;
            }
            var err = dst.CopyOut(ctx, System.Runtime.InteropServices.CollectionsMarshal.AsSpan(line), out int c);
            n = c;
            return err;
        }
    }

    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        return Errno.ESPIPE;
    }

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.ESPIPE;
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        n = 0;
        long size = src.NumBytes;
        if (size > KernelLogConsts.KernelLogRecordMax)
        {
            return Errno.EINVAL;
        }
        var buf = new byte[size];
        var err = src.CopyIn(ctx, buf, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = log.WriteDevkmsg(_limit, buf);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        n = size;
        return Errno.NOERRNO;
    }

    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        result = 0;
        if (offset != 0)
        {
            return Errno.ESPIPE;
        }
        lock (_mu)
        {
            switch (whence)
            {
                case Linux.SEEK_SET:
                    _seq = log.FirstSeq();
                    break;
                case Linux.SEEK_DATA:
                    _seq = log.ClearSeq();
                    break;
                case Linux.SEEK_END:
                    _seq = log.NextSeq();
                    break;
                default:
                    return Errno.EINVAL;
            }
            return Errno.NOERRNO;
        }
    }
}
