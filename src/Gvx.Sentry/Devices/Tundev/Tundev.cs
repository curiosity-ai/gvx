// Port of pkg/sentry/devices/tundev/tundev.go: /dev/net/tun.

using System.Buffers.Binary;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using NetstackPkg = Gvx.Sentry.Socket.Netstack.Netstack;
using NetstackStack = Gvx.Sentry.Socket.Netstack.Stack;
using TunDeviceT = Gvx.Tcpip.Link.Tun.Device;

namespace Gvx.Sentry.Devices.Tundev;

/// <summary>Package functions of tundev.</summary>
public static class Tundev
{
    internal const uint NetTunDevMajor = 10;
    internal const uint NetTunDevMinor = 200;

    // Go: warnRateLimiter, one warning per second.
    internal static readonly RateLimiter WarnRateLimiter = new(1_000_000_000, 1);

    /// <summary>Reports whether /dev/net/tun works with stack s (Go: IsNetTunSupported).</summary>
    public static bool IsNetTunSupported(Gvx.Sentry.Inet.IStack? s) => s is NetstackStack;

    /// <summary>Registers /dev/net/tun in vfsObj (Go: Register).</summary>
    public static void Register(VirtualFilesystem vfsObj) =>
        vfsObj.RegisterDevice(DeviceKind.CharDevice, NetTunDevMajor, NetTunDevMinor, new TunDevice(), new RegisterDeviceOptions
        {
            Pathname = "net/tun",
            FilePerms = 0x1B6, // 0666
        });
}

/// <summary>The /dev/net/tun device (Go: tunDevice).</summary>
internal sealed class TunDevice : IDevice
{
    public Errno Open(IContext ctx, Mount mnt, Dentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        var impl = new TunFD();
        Errno err = impl.Vfsfd.Init(impl, opts.Flags, AuthPkg.CredentialsFromContext(ctx), mnt, d, new FileDescriptionOptions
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

/// <summary>A /dev/net/tun file description (Go: tunFD).</summary>
internal sealed class TunFD : FileDescriptionImpl
{
    public readonly FileDescription Vfsfd = new();

    private readonly TunDeviceT _device = new();

    public TunFD()
    {
        // Go embeds vfs.NoLockFD: no locks.
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();

    public override Errno Ioctl(IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result)
    {
        result = 0;
        uint request = args[1].Uint();
        Addr data = args[2].Pointer();
        var t = KernelT.TaskFromContext(ctx) ?? throw new InvalidOperationException("Ioctl should be called from a task context");

        if (request == Linux.TUNSETIFF)
        {
            if (t.NetworkNamespace() is not { } ns || !ns.HasCapability(ctx, Linux.CAP_NET_ADMIN))
            {
                return Errno.EPERM;
            }
            if (t.NetworkContext() is not NetstackStack stack)
            {
                return Errno.EINVAL;
            }
            var req = default(IFReq);
            Errno err = t.CopyInBytes(data, Marshaller.AsBytes(ref req), out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            // Validate the flags.
            ReadOnlySpan<byte> d = req.Data;
            ushort linuxFlags = BinaryPrimitives.ReadUInt16LittleEndian(d);
            if (NetstackPkg.LinuxToTUNFlags(linuxFlags, out var flags) != Errno.NOERRNO && Tundev.WarnRateLimiter.Allow())
            {
                Log.Warningf($"Unsupported tun flags: {linuxFlags:x}");
            }
            return _device.SetIff(stack.TcpipStack, Encoding.UTF8.GetString(req.Name().Span), flags);
        }
        if (request == Linux.TUNSETPERSIST)
        {
            uint v = args[2].Uint();
            return _device.SetPersistent(v != 0);
        }
        if (request == Linux.TUNGETIFF)
        {
            var req = default(IFReq);
            Span<byte> name = req.IFName;
            byte[] devName = Encoding.UTF8.GetBytes(_device.Name());
            devName.AsSpan(0, Math.Min(devName.Length, name.Length)).CopyTo(name);
            Span<byte> d = req.Data;
            BinaryPrimitives.WriteUInt16LittleEndian(d, NetstackPkg.TUNFlagsToLinux(_device.Flags()));
            return t.CopyOutBytes(data, Marshaller.AsBytes(ref req), out _);
        }
        return Errno.ENOTTY;
    }

    public override void Release(IContext ctx) => _device.Release();

    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n) => Read(ctx, dst, opts, out n);

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        n = 0;
        Errno err = _device.Read(out View? data);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            int size = data!.Size;
            // io.CopyN(dst, data, dst.NumBytes()).
            int want = (int)Math.Min(size, dst.NumBytes);
            err = dst.CopyOut(ctx, data.AsSlice()[..want], out int copied);
            n = copied;
            if (err == Errno.NOERRNO && copied < dst.NumBytes)
            {
                // The packet ended before dst did.
                err = GoErr.EOF;
            }
            if (n > 0 && n < size)
            {
                // A truncated packet is not an error.
                err = Errno.NOERRNO;
            }
            return err;
        }
        finally
        {
            data!.Release();
        }
    }

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n) => Write(ctx, src, opts, out n);

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        n = 0;
        if (src.NumBytes == 0)
        {
            return Errno.EINVAL;
        }
        Errno err = _device.MTU(out uint mtu);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (mtu < src.NumBytes)
        {
            return Errno.EMSGSIZE;
        }
        View data = View.NewSize((int)src.NumBytes);
        try
        {
            err = src.CopyIn(ctx, data.AsSlice(), out int copied);
            if (err == Errno.NOERRNO && copied < src.NumBytes)
            {
                err = GoErr.EOF;
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return _device.Write(data, out n);
        }
        finally
        {
            data.Release();
        }
    }

    public override EventMask Readiness(EventMask mask) => _device.Readiness(mask);

    public override Errno EventRegister(Entry e)
    {
        _device.EventRegister(e);
        return Errno.NOERRNO;
    }

    public override void EventUnregister(Entry e) => _device.EventUnregister(e);

    public override bool Epollable() => true;
}
