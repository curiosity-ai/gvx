// Port of the ioctls of pkg/sentry/socket/netstack/netstack.go: sock.Ioctl,
// Ioctl (shared with Unix sockets), interfaceIoctl, ifconfIoctl, and
// interfaceStatusFlags.

using System.Buffers.Binary;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Inet;
using Gvx.Tcpip;
using Gvx.Usermem;
using InetPkg = Gvx.Sentry.Inet.Inet;
using InetStack = Gvx.Sentry.Inet.IStack;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using SysErr = Gvx.Syserr.Error;

namespace Gvx.Sentry.Socket.Netstack;

public sealed partial class Sock
{
    public override Errno Ioctl(IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result)
    {
        result = 0;
        KTask t = KernelT.TaskFromContext(ctx) ?? throw new InvalidOperationException("ioctl(2) may only be called from a task goroutine");
        // SIOCGSTAMP is netstack's alone.
        switch (args[1].Int())
        {
            case Linux.SIOCGSTAMP:
                lock (_readMu)
                {
                    if (!_timestampValid)
                    {
                        return Errno.ENOENT;
                    }
                    Timeval tv = Linux.NsecToTimeval((_timestamp - DateTime.UnixEpoch).Ticks * 100);
                    return t.CopyOutBytes(args[2].Pointer(), Marshaller.AsBytes(ref tv), out _);
                }
            case Linux.TIOCINQ:
            {
                if (Endpoint.GetSockOptInt(SockOptInt.ReceiveQueueSizeOption, out long v) is { } terr)
                {
                    return SyserrNetstack.TranslateNetstackError(terr).ToError();
                }
                return Netstack.CopyOutInt32(t, args[2].Pointer(), (int)Math.Min(v, int.MaxValue));
            }
        }
        return Netstack.Ioctl(ctx, new TcpipCommonEndpoint(Endpoint), uio, sysno, args, out result);
    }
}

public static partial class Netstack
{
    internal static Errno CopyOutInt32(KTask t, Addr addr, int v)
    {
        Span<byte> b = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(b, v);
        return t.CopyOutBytes(addr, b, out _);
    }

    private static string IfName(in IFReq ifr) => Encoding.UTF8.GetString(ifr.Name().Span);

    /// <summary>Performs a socket ioctl (Go: Ioctl).</summary>
    public static Errno Ioctl(IContext ctx, ICommonEndpoint ep, IIO io, ulong sysno, in SyscallArguments args, out ulong result)
    {
        result = 0;
        KTask t = KernelT.TaskFromContext(ctx) ?? throw new InvalidOperationException("ioctl(2) may only be called from a task goroutine");
        int arg = args[1].Int();
        switch (arg)
        {
            case Linux.SIOCGIFFLAGS:
            case Linux.SIOCGIFADDR:
            case Linux.SIOCGIFBRDADDR:
            case Linux.SIOCGIFDSTADDR:
            case Linux.SIOCGIFHWADDR:
            case Linux.SIOCGIFINDEX:
            case Linux.SIOCGIFMAP:
            case Linux.SIOCGIFMETRIC:
            case Linux.SIOCGIFMTU:
            case Linux.SIOCGIFNAME:
            case Linux.SIOCGIFNETMASK:
            case Linux.SIOCGIFTXQLEN:
            {
                var ifr = default(IFReq);
                Errno err = t.CopyInBytes(args[2].Pointer(), Marshaller.AsBytes(ref ifr), out _);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (InterfaceIoctl(ctx, arg, ref ifr) is { } ierr)
                {
                    return ierr.ToError();
                }
                return t.CopyOutBytes(args[2].Pointer(), Marshaller.AsBytes(ref ifr), out _);
            }
            case Linux.SIOCETHTOOL:
                return Stack.EthtoolIoctl(ctx, t, args[2].Pointer(), out result);
            case Linux.SIOCSIFMTU:
            {
                var ifr = default(IFReq);
                Errno err = t.CopyInBytes(args[2].Pointer(), Marshaller.AsBytes(ref ifr), out _);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                return Stack.SetInterfaceMTUIoctl(ctx, t, ifr).ToError();
            }
            case Linux.SIOCSIFFLAGS:
            {
                var ifr = default(IFReq);
                Errno err = t.CopyInBytes(args[2].Pointer(), Marshaller.AsBytes(ref ifr), out _);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                // The capability is checked before the device lookup, and
                // the ifreq is not copied back.
                if (!t.HasCapabilityIn(Linux.CAP_NET_ADMIN, t.NetworkNamespace()!.UserNamespace()))
                {
                    return Errno.EPERM;
                }
                return InterfaceIoctl(ctx, arg, ref ifr).ToError();
            }
            case Linux.SIOCGIFCONF:
            {
                // Return a list of interface addresses or the buffer size
                // needed to hold the list.
                var ifc = default(IFConf);
                Errno err = t.CopyInBytes(args[2].Pointer(), Marshaller.AsBytes(ref ifc), out _);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = IfconfIoctl(ctx, t, ref ifc);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                return t.CopyOutBytes(args[2].Pointer(), Marshaller.AsBytes(ref ifc), out _);
            }
            case Linux.TIOCINQ:
            {
                if (ep.GetSockOptInt(SockOptInt.ReceiveQueueSizeOption, out long v) is { } terr)
                {
                    return SyserrNetstack.TranslateNetstackError(terr).ToError();
                }
                return CopyOutInt32(t, args[2].Pointer(), (int)Math.Min(v, int.MaxValue));
            }
            case Linux.TIOCOUTQ:
            {
                if (ep.GetSockOptInt(SockOptInt.SendQueueSizeOption, out long v) is { } terr)
                {
                    return SyserrNetstack.TranslateNetstackError(terr).ToError();
                }
                return CopyOutInt32(t, args[2].Pointer(), (int)Math.Min(v, int.MaxValue));
            }
            default:
                // SIOCGIFMEM, SIOCGIFPFLAGS, SIOCGMIIPHY, and SIOCGMIIREG are
                // not supported either.
                return Errno.ENOTTY;
        }
    }

    // Implements interface requests (Go: interfaceIoctl).
    private static SysErr? InterfaceIoctl(IContext ctx, int arg, ref IFReq ifr)
    {
        InetStack? stk = InetPkg.StackFromContext(ctx);
        if (stk is null)
        {
            return Syserr.ErrNoDevice;
        }
        // SIOCGIFNAME identifies the device by ifr_ifindex, not ifr_name.
        if (arg == Linux.SIOCGIFNAME)
        {
            int idx = (int)BinaryPrimitives.ReadUInt32LittleEndian(ifr.Data);
            if (stk.Interfaces().TryGetValue(idx, out Interface ifc))
            {
                ifr.SetName(Encoding.UTF8.GetBytes(ifc.Name));
                return null;
            }
            return Syserr.ErrNoDevice;
        }
        // Find the device. Go iterates a map; names are unique.
        int index = 0;
        Interface iface = default;
        bool found = false;
        string name = IfName(ifr);
        foreach (var (i, ifa) in stk.Interfaces())
        {
            if (ifa.Name == name)
            {
                (index, iface, found) = (i, ifa, true);
                break;
            }
        }
        if (!found)
        {
            return Syserr.ErrNoDevice;
        }
        Span<byte> data = ifr.Data;
        switch (arg)
        {
            case Linux.SIOCGIFINDEX:
                BinaryPrimitives.WriteUInt32LittleEndian(data, (uint)index);
                break;
            case Linux.SIOCGIFHWADDR:
            {
                // sa_family holds the ARPHRD_* type and sa_data the address.
                BinaryPrimitives.WriteUInt16LittleEndian(data, iface.DeviceType);
                byte[] a = iface.Addr ?? [];
                int n = Math.Min(a.Length, data.Length - 2);
                a.AsSpan(0, n).CopyTo(data[2..]);
                data[(2 + n)..].Clear();
                break;
            }
            case Linux.SIOCGIFFLAGS:
            {
                SysErr? err = InterfaceStatusFlags(stk, iface.Name ?? "", out uint f);
                if (err is not null)
                {
                    return err;
                }
                // Drop the flags that do not fit, as Linux does.
                BinaryPrimitives.WriteUInt16LittleEndian(data, (ushort)f);
                break;
            }
            case Linux.SIOCSIFFLAGS:
            {
                if (stk is not Stack epstack)
                {
                    return ErrStackType;
                }
                uint flags = BinaryPrimitives.ReadUInt16LittleEndian(data);
                return epstack.SetInterfaceFlags(ctx, (NICID)index, flags);
            }
            case Linux.SIOCGIFADDR:
                // Only AF_INET addresses.
                if (stk.InterfaceAddrs().TryGetValue(index, out InterfaceAddr[]? addrs))
                {
                    foreach (InterfaceAddr addr in addrs)
                    {
                        if (addr.Family != Linux.AF_INET)
                        {
                            continue;
                        }
                        (addr.Addr ?? []).AsSpan(0, Math.Min(4, addr.Addr?.Length ?? 0)).CopyTo(data[4..8]);
                        break;
                    }
                }
                break;
            case Linux.SIOCGIFMETRIC:
                // As netdevice(7) says, ifr_metric is always 0.
                BinaryPrimitives.WriteUInt32LittleEndian(data, 0);
                break;
            case Linux.SIOCGIFMTU:
                BinaryPrimitives.WriteUInt32LittleEndian(data, iface.MTU);
                break;
            case Linux.SIOCGIFMAP:
            case Linux.SIOCGIFTXQLEN:
            case Linux.SIOCGIFDSTADDR:
            case Linux.SIOCGIFBRDADDR:
                // Not implemented, as in Go.
                break;
            case Linux.SIOCGIFNETMASK:
                if (stk.InterfaceAddrs().TryGetValue(index, out InterfaceAddr[]? maddrs))
                {
                    foreach (InterfaceAddr addr in maddrs)
                    {
                        if (addr.Family != Linux.AF_INET)
                        {
                            continue;
                        }
                        // ifr_netmask is a sockaddr with a big-endian mask.
                        BinaryPrimitives.WriteUInt16LittleEndian(data, Linux.AF_INET);
                        BinaryPrimitives.WriteUInt16LittleEndian(data[2..], 0);
                        int shift = (byte)(32 - addr.PrefixLen);
                        uint mask = shift >= 32 ? 0 : 0xffffffffu << shift;
                        BinaryPrimitives.WriteUInt32BigEndian(data[4..], mask);
                        break;
                    }
                }
                break;
            default:
                return Syserr.ErrInvalidArgument;
        }
        return null;
    }

    private static readonly SysErr ErrStackType = Syserr.New("expected but did not receive a netstack.Stack", Errno.EINVAL);

    // Populates a struct ifconf for SIOCGIFCONF (Go: ifconfIoctl).
    private static Errno IfconfIoctl(IContext ctx, KTask t, ref IFConf ifc)
    {
        InetStack? stk = InetPkg.StackFromContext(ctx);
        if (stk is null)
        {
            return Syserr.ErrNoDevice.ToError();
        }
        // With a NULL Ptr, return the needed buffer size in Len.
        if (ifc.Ptr == 0)
        {
            ifc.Len = stk.Interfaces().Count * Marshaller.SizeBytes<IFReq>();
            return Errno.NOERRNO;
        }
        int max = ifc.Len;
        ifc.Len = 0;
        var ifAddrs = stk.InterfaceAddrs();
        int ifreqSize = Marshaller.SizeBytes<IFReq>();
        foreach (int key in stk.InterfaceIDs())
        {
            Interface iface = stk.Interfaces()[key];
            if (!ifAddrs.TryGetValue(key, out InterfaceAddr[]? addrs))
            {
                continue;
            }
            foreach (InterfaceAddr ifaceAddr in addrs)
            {
                // Do not write past the end of the buffer.
                if (ifc.Len + ifreqSize > max)
                {
                    break;
                }
                if (ifaceAddr.Family != Linux.AF_INET)
                {
                    continue;
                }
                var ifr = default(IFReq);
                ifr.SetName(Encoding.UTF8.GetBytes(iface.Name));
                Span<byte> data = ifr.Data;
                BinaryPrimitives.WriteUInt16LittleEndian(data, ifaceAddr.Family);
                BinaryPrimitives.WriteUInt16LittleEndian(data[2..], 0);
                ifaceAddr.Addr.AsSpan(0, 4).CopyTo(data[4..8]);
                var dst = new Addr(ifc.Ptr + (ulong)ifc.Len);
                ifc.Len += ifreqSize;
                Errno err = t.CopyOutBytes(dst, Marshaller.AsBytes(ref ifr), out _);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
        }
        return Errno.NOERRNO;
    }

    // Status flags of an interface, as SIOCGIFFLAGS reports them.
    private static SysErr? InterfaceStatusFlags(InetStack stack, string name, out uint flags)
    {
        flags = 0;
        if (stack is not Stack epstack)
        {
            return ErrStackType;
        }
        foreach (Tcpip.Stack.NICInfo info in epstack.TcpipStack.NICInfo().Values)
        {
            if (info.Name == name)
            {
                flags = Stack.LinuxFlags(info);
                return null;
            }
        }
        return Syserr.ErrNoDevice;
    }
}
