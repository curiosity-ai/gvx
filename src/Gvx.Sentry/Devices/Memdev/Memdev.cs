// Port of pkg/sentry/devices/memdev: memdev.go, null.go, zero.go, full.go,
// and random.go. /dev/kmsg is in Kmsg.cs.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using AtomicInt64 = Gvx.AtomicBitops.Int64;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using RandPkg = Gvx.Rand;
using TmpfsPkg = Gvx.Sentry.Fsimpl.Tmpfs.Tmpfs;

namespace Gvx.Sentry.Devices.Memdev;

/// <summary>Package functions of memdev.</summary>
public static partial class Memdev
{
    internal const uint NullDevMinor = 3;
    internal const uint ZeroDevMinor = 5;
    internal const uint FullDevMinor = 7;
    internal const uint RandomDevMinor = 8;
    internal const uint UrandomDevMinor = 9;

    /// <summary>Registers null, zero, full, random, and urandom in vfsObj (Go Register).</summary>
    public static void Register(VirtualFilesystem vfsObj)
    {
        // Go ranges over a map; registration order is not observable.
        (uint Minor, IDevice Dev, string Path)[] specs =
        [
            (NullDevMinor, new NullDevice(), "null"),
            (ZeroDevMinor, new ZeroDevice(), "zero"),
            (FullDevMinor, new FullDevice(), "full"),
            (RandomDevMinor, new RandomDevice(), "random"),
            (UrandomDevMinor, new RandomDevice(), "urandom"),
        ];
        foreach (var (minor, dev, path) in specs)
        {
            vfsObj.RegisterDevice(DeviceKind.CharDevice, Linux.MEM_MAJOR, minor, dev, new RegisterDeviceOptions
            {
                GroupName = "mem",
                Pathname = path,
                FilePerms = 0x1B6, // 0666
            });
        }
    }

    /// <summary>Returns a file description for /dev/null (Go NewNullFD).</summary>
    public static Errno NewNullFD(IContext ctx, Mount mnt, Dentry vfsd, OpenOptions opts, out FileDescription? fd) =>
        MemFD.Open(new NullFD(), ctx, mnt, vfsd, opts, out fd);
}

/// <summary>The common part of the memdev file descriptions.</summary>
internal abstract class MemFD : FileDescriptionImpl
{
    public readonly FileDescription Vfsfd = new();

    internal static Errno Open(MemFD impl, IContext ctx, Mount mnt, Dentry vfsd, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        Errno err = impl.Vfsfd.Init(impl, opts.Flags, AuthPkg.CredentialsFromContext(ctx), mnt, vfsd, new FileDescriptionOptions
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

    public override void Release(IContext ctx)
    {
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();

    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        result = 0;
        return Errno.NOERRNO;
    }
}

/// <summary>The /dev/null device (Go nullDevice).</summary>
internal sealed class NullDevice : IDevice
{
    public Errno Open(IContext ctx, Mount mnt, Dentry d, OpenOptions opts, out FileDescription? fd) =>
        Memdev.NewNullFD(ctx, mnt, d, opts, out fd);
}

/// <summary>A /dev/null file description (Go nullFD).</summary>
internal sealed class NullFD : MemFD
{
    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        return GoErr.EOF;
    }

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        n = 0;
        return GoErr.EOF;
    }

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        n = src.NumBytes;
        return Errno.NOERRNO;
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        n = src.NumBytes;
        return Errno.NOERRNO;
    }
}

/// <summary>The /dev/zero device (Go zeroDevice).</summary>
internal sealed class ZeroDevice : IDevice
{
    public Errno Open(IContext ctx, Mount mnt, Dentry d, OpenOptions opts, out FileDescription? fd) =>
        MemFD.Open(new ZeroFD(), ctx, mnt, d, opts, out fd);
}

/// <summary>A /dev/zero file description (Go zeroFD).</summary>
internal sealed class ZeroFD : MemFD
{
    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n) =>
        dst.ZeroOut(ctx, dst.NumBytes, out n);

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n) =>
        dst.ZeroOut(ctx, dst.NumBytes, out n);

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        n = src.NumBytes;
        return Errno.NOERRNO;
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        n = src.NumBytes;
        return Errno.NOERRNO;
    }

    public override Errno ConfigureMMap(IContext ctx, MMapOpts opts)
    {
        if (opts.Private || !opts.MaxPerms.Write)
        {
            // The mapping never writes the "underlying file" (it is not
            // VM_SHARED), so it is anonymous but backed by this fd, as in
            // Linux; /proc/[pid]/maps then shows this file's path.
            opts.Offset = 0;
            opts.MappingIdentity = Vfsfd;
            opts.SentryOwnedContent = true;
            Vfsfd.IncRef();
            return Errno.NOERRNO;
        }
        Errno err = TmpfsPkg.NewZeroFile(ctx, AuthPkg.CredentialsFromContext(ctx), KernelT.KernelFromContext(ctx)!.ShmMount()!, opts.Length, out FileDescription? tmpfsFD);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return tmpfsFD!.ConfigureMMap(ctx, opts);
        }
        finally
        {
            tmpfsFD!.DecRef(ctx);
        }
    }
}

/// <summary>The /dev/full device (Go fullDevice).</summary>
internal sealed class FullDevice : IDevice
{
    public Errno Open(IContext ctx, Mount mnt, Dentry d, OpenOptions opts, out FileDescription? fd) =>
        MemFD.Open(new FullFD(), ctx, mnt, d, opts, out fd);
}

/// <summary>A /dev/full file description (Go fullFD).</summary>
internal sealed class FullFD : MemFD
{
    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n) =>
        dst.ZeroOut(ctx, dst.NumBytes, out n);

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n) =>
        dst.ZeroOut(ctx, dst.NumBytes, out n);

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.ENOSPC;
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.ENOSPC;
    }
}

/// <summary>The /dev/random and /dev/urandom device (Go randomDevice).</summary>
internal sealed class RandomDevice : IDevice
{
    public Errno Open(IContext ctx, Mount mnt, Dentry d, OpenOptions opts, out FileDescription? fd) =>
        MemFD.Open(new RandomFD(), ctx, mnt, d, opts, out fd);
}

/// <summary>A /dev/random file description (Go randomFD).</summary>
internal sealed class RandomFD : MemFD
{
    // The file offset, for the state model.
    internal long Off { get => _off.Load(); set => _off.Store(value); }

    // The "file offset".
    private AtomicInt64 _off;

    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n) =>
        dst.CopyOutFrom(ctx, new FromIOReader(RandPkg.Reader), out n);

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        Errno err = dst.CopyOutFrom(ctx, new FromIOReader(RandPkg.Reader), out n);
        _off.Add(n);
        return err;
    }

    /// <summary>Linux mixes written bytes into the entropy pool; they are discarded here.</summary>
    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        n = src.NumBytes;
        return Errno.NOERRNO;
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        _off.Add(src.NumBytes);
        n = src.NumBytes;
        return Errno.NOERRNO;
    }

    /// <summary>random_fops.llseek is noop_llseek.</summary>
    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        result = _off.Load();
        return Errno.NOERRNO;
    }
}
