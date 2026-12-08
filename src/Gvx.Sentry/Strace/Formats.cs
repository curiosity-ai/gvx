// Port of the formatting helpers of pkg/sentry/strace: epoll.go, futex.go,
// open.go, poll.go, select.go, signal.go, and socket.go.

using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using MessageHeader64 = Gvx.Sentry.Syscalls.Linux.MessageHeader64;
using FileMode = Gvx.Abi.FileMode;
using KTask = Gvx.Sentry.Kernel.Task;
using SLinux = Gvx.Sentry.Syscalls.Linux.Linux;
using SocketPkg = Gvx.Sentry.Socket.Socket;
using UnixPkg = Gvx.Sentry.Socket.Unix.Unix;
using NetlinkPkg = Gvx.Sentry.Socket.Netlink.Netlink;

namespace Gvx.Sentry.Strace;

public static partial class Strace
{
    private static string Dec(long v) => v.ToString(CultureInfo.InvariantCulture);

    // Go: epollEvent.
    private static string EpollEventString(KTask t, Addr eventAddr, bool arm64)
    {
        Errno err = CopyInEpollEvent(t, eventAddr, arm64, out uint events, out int d0, out int d1);
        if (err != Errno.NOERRNO)
        {
            return Hex(eventAddr.Value) + " {error reading event: " + Err(err) + "}";
        }
        var sb = new StringBuilder();
        sb.Append(Hex(eventAddr.Value)).Append(' ');
        WriteEpollEvent(sb, events, d0, d1);
        return sb.ToString();
    }

    private static Errno CopyInEpollEvent(KTask t, Addr addr, bool arm64, out uint events, out int d0, out int d1)
    {
        Errno err;
        if (arm64)
        {
            Abi.Arm64.EpollEvent e = default;
            err = t.CopyIn(addr, ref e, out _);
            (events, d0, d1) = (e.Events, e.Data[0], e.Data[1]);
        }
        else
        {
            Abi.Amd64.EpollEvent e = default;
            err = t.CopyIn(addr, ref e, out _);
            (events, d0, d1) = (e.Events, e.Data[0], e.Data[1]);
        }
        return err;
    }

    // Go: epollEvents.
    private static string EpollEventsString(KTask t, Addr eventsAddr, ulong numEvents, ulong maxBytes, bool arm64)
    {
        var sb = new StringBuilder();
        sb.Append(Hex(eventsAddr.Value)).Append(" {");
        ulong addr = eventsAddr.Value;
        ulong size = arm64 ? 16UL : 12UL;
        for (ulong i = 0; i < numEvents; i++)
        {
            Errno err = CopyInEpollEvent(t, new Addr(addr), arm64, out uint events, out int d0, out int d1);
            if (err != Errno.NOERRNO)
            {
                sb.Append("{error reading event at ").Append(Hex(addr)).Append(": ").Append(Err(err)).Append('}');
                continue;
            }
            WriteEpollEvent(sb, events, d0, d1);
            if ((ulong)sb.Length >= maxBytes)
            {
                sb.Append("...");
                break;
            }
            // Overflow is harmless: the next CopyIn fails with EFAULT, as
            // in Linux.
            addr += size;
        }
        sb.Append('}');
        return sb.ToString();
    }

    private static void WriteEpollEvent(StringBuilder sb, uint events, int d0, int d1) =>
        sb.Append("{events=").Append(EpollEventEvents.Parse(events)).Append(" data=[")
            .Append(HexSigned(d0)).Append(", ").Append(HexSigned(d1)).Append("]}");

    // Go: futex.
    private static string Futex(ulong op)
    {
        ulong cmd = op & ~(ulong)(Linux.FUTEX_PRIVATE_FLAG | Linux.FUTEX_CLOCK_REALTIME);
        bool clockRealtime = (op & Linux.FUTEX_CLOCK_REALTIME) == Linux.FUTEX_CLOCK_REALTIME;
        bool priv = (op & Linux.FUTEX_PRIVATE_FLAG) == Linux.FUTEX_PRIVATE_FLAG;

        string s = FutexCmd.Parse(cmd);
        if (clockRealtime)
        {
            s += "|FUTEX_CLOCK_REALTIME";
        }
        if (priv)
        {
            s += "|FUTEX_PRIVATE_FLAG";
        }
        return s;
    }

    // Go: open.
    private static string Open(ulong val)
    {
        string s = OpenMode.Parse(val & Linux.O_ACCMODE);
        string flags = OpenFlagSet.Parse(val & ~(ulong)Linux.O_ACCMODE);
        if (flags != "")
        {
            s += "|" + flags;
        }
        return s;
    }

    // Go: openHow.
    private static string OpenHowString(KTask t, Addr addr, ulong size)
    {
        if (addr.Value == 0)
        {
            return "<null>";
        }
        long s = (long)size;
        if (s < 0)
        {
            return "<invalid size>";
        }
        OpenHow how = default;
        Errno err = t.CopyInN(addr, (int)Math.Min(s, Linux.OPEN_HOW_SIZE_LATEST), ref how, out _);
        if (err != Errno.NOERRNO)
        {
            return Hex(addr.Value) + " (error decoding OpenHow: " + Err(err) + ")";
        }
        return Hex(addr.Value) + " flags " + Open(how.Flags) + " mode " + new FileMode((ushort)how.Mode).ToString() +
            " resolve " + ResolveFlagSet.Parse(how.Resolve);
    }

    // Go: pollFD.
    private static string PollFD(KTask t, in PollFD pfd, bool post)
    {
        string revents = post ? PollEventSet.Parse((ulong)(long)pfd.REvents) : "...";
        return "{FD: " + Fd(t, pfd.FD) + ", Events: " + PollEventSet.Parse((ulong)(long)pfd.Events) + ", REvents: " + revents + "}";
    }

    // Go: pollFDs.
    private static string PollFDs(KTask t, Addr addr, uint nfds, bool post)
    {
        if (addr.Value == 0)
        {
            return "null";
        }
        Errno err = SLinux.CopyInPollFDs(t, addr, nfds, out var pfds);
        if (err != Errno.NOERRNO)
        {
            return Hex(addr.Value) + " (error decoding pollfds: " + Err(err) + ")";
        }
        var s = new List<string>(pfds.Length);
        foreach (var p in pfds)
        {
            s.Add(PollFD(t, p, post));
        }
        return Hex(addr.Value) + " [" + string.Join(", ", s) + "]";
    }

    // Go: fdSet.
    private static string FdSet(KTask t, int nfds, Addr addr)
    {
        if (nfds < 0)
        {
            return Hex(addr.Value) + " (negative nfds)";
        }
        if (addr.Value == 0)
        {
            return "null";
        }

        // One bit per fd.
        int nBytes = (nfds + 7) / 8;
        int nBitsInLastPartialByte = nfds % 8;

        Errno err = SLinux.CopyInFDSet(t, addr, nBytes, nBitsInLastPartialByte, out byte[] set);
        if (err != Errno.NOERRNO)
        {
            return Hex(addr.Value) + " (error decoding fdset: " + Err(err) + ")";
        }

        // Go's %v of a []int: "[1 2 3]".
        var fds = new List<string>();
        for (int i = 0; i < set.Length; i++)
        {
            for (int j = 0; j < 8; j++)
            {
                if (((set[i] >> j) & 1) == 1)
                {
                    fds.Add(Dec(i * 8 + j));
                }
            }
        }
        return Hex(addr.Value) + " [" + string.Join(' ', fds) + "]";
    }

    // Go: sigSet.
    private static string SigSet(KTask t, Addr addr)
    {
        if (addr.Value == 0)
        {
            return "null";
        }
        Span<byte> b = stackalloc byte[Linux.SignalSetSize];
        Errno err = t.CopyInBytes(addr, b, out _);
        if (err != Errno.NOERRNO)
        {
            return Hex(addr.Value) + " (error copying sigset: " + Err(err) + ")";
        }
        return Hex(addr.Value) + " " + FormatSigSet(BinaryPrimitives.ReadUInt64LittleEndian(b));
    }

    // Go: formatSigSet.
    private static string FormatSigSet(ulong set)
    {
        var signals = new List<string>();
        foreach (var sig in Linux.ForEachSignal(new SignalSet(set)))
        {
            signals.Add(SignalNames.ParseDecimal((ulong)sig.Value));
        }
        return "[" + string.Join(' ', signals) + "]";
    }

    // Go: sigAction.
    private static string SigAction(KTask t, Addr addr)
    {
        if (addr.Value == 0)
        {
            return "null";
        }
        Abi.SigAction sa = default;
        Errno err = t.CopyIn(addr, ref sa, out _);
        if (err != Errno.NOERRNO)
        {
            return Hex(addr.Value) + " (error copying sigaction: " + Err(err) + ")";
        }
        string handler = sa.Handler switch
        {
            Linux.SIG_IGN => "SIG_IGN",
            Linux.SIG_DFL => "SIG_DFL",
            _ => Hex(sa.Handler),
        };
        return Hex(addr.Value) + " {Handler: " + handler + ", Flags: " + SigActionFlags.Parse(sa.Flags) + ", Restorer: " +
            Hex(sa.Restorer) + ", Mask: " + FormatSigSet(sa.Mask) + "}";
    }

    // Go: SocketProtocol.
    private static ValueSet? SocketProtocolSet(int family) => family switch
    {
        Linux.AF_INET => IPProtocol,
        Linux.AF_INET6 => IPProtocol,
        Linux.AF_NETLINK => SocketProtocolNetlink,
        _ => null,
    };

    private static readonly ValueSet s_emptyValueSet = [];

    // Go: sockOptNames[level]; a missing level is a nil ValueSet.
    private static ValueSet SockOptNameSet(ulong level) => level switch
    {
        Linux.SOL_IP => SockOptNames_SOL_IP,
        Linux.SOL_SOCKET => SockOptNames_SOL_SOCKET,
        Linux.SOL_TCP => SockOptNames_SOL_TCP,
        Linux.SOL_IPV6 => SockOptNames_SOL_IPV6,
        Linux.SOL_NETLINK => SockOptNames_SOL_NETLINK,
        _ => s_emptyValueSet,
    };

    // Go: controlMessageType.
    private static string? ControlMessageType(int typ) => typ switch
    {
        Linux.SCM_RIGHTS => "SCM_RIGHTS",
        Linux.SCM_CREDENTIALS => "SCM_CREDENTIALS",
        Linux.SO_TIMESTAMP => "SO_TIMESTAMP",
        _ => null,
    };

    // Go: cmsghdr.
    private static string Cmsghdr(KTask t, Addr addr, ulong length, ulong maxBytes)
    {
        if (length > maxBytes)
        {
            return Hex(addr.Value) + " (error decoding control: invalid length (" + length.ToString(CultureInfo.InvariantCulture) + "))";
        }

        var all = new byte[length];
        Errno err = t.CopyInBytes(addr, all, out _);
        if (err != Errno.NOERRNO)
        {
            return Hex(addr.Value) + " (error decoding control: " + Err(err) + ")";
        }
        ReadOnlySpan<byte> buf = all;

        var strs = new List<string>();
        int hdrSize = Linux.SizeOfControlMessageHeader;
        while (buf.Length > 0)
        {
            if (hdrSize > buf.Length)
            {
                strs.Add("{invalid control message (too short)}");
                break;
            }

            var h = System.Runtime.InteropServices.MemoryMarshal.Read<ControlMessageHeader>(buf);
            buf = buf[hdrSize..];

            bool skipData = false;
            string level = "SOL_SOCKET";
            if (h.Level != Linux.SOL_SOCKET)
            {
                skipData = true;
                level = Dec(h.Level);
            }

            string? typ = ControlMessageType(h.Type);
            if (typ is null)
            {
                skipData = true;
                typ = Dec(h.Type);
            }

            long width = (long)t.Arch().Width();
            long len = (long)h.Length - hdrSize;
            string hlen = h.Length.ToString(CultureInfo.InvariantCulture);
            if (len > buf.Length)
            {
                strs.Add("{level=" + level + ", type=" + typ + ", length=" + hlen + ", content extends beyond buffer}");
                break;
            }

            if (len < 0)
            {
                strs.Add("{level=" + level + ", type=" + typ + ", length=" + hlen + ", content too short}");
                break;
            }

            if (skipData)
            {
                strs.Add("{level=" + level + ", type=" + typ + ", length=" + hlen + "}");
            }
            else
            {
                switch (h.Type)
                {
                    case Linux.SCM_RIGHTS:
                        {
                            long rightsSize = len / Linux.SizeOfControlMessageRight * Linux.SizeOfControlMessageRight;
                            var rights = new List<string>();
                            for (int i = 0; i + 4 <= rightsSize; i += 4)
                            {
                                rights.Add(Dec(BinaryPrimitives.ReadInt32LittleEndian(buf[i..])));
                            }
                            strs.Add("{level=" + level + ", type=" + typ + ", length=" + hlen + ", content: " + string.Join(',', rights) + "}");
                            break;
                        }
                    case Linux.SCM_CREDENTIALS:
                        {
                            if (len < Linux.SizeOfControlMessageCredentials)
                            {
                                strs.Add("{level=" + level + ", type=" + typ + ", length=" + hlen + ", content too short}");
                                break;
                            }
                            var creds = System.Runtime.InteropServices.MemoryMarshal.Read<ControlMessageCredentials>(buf);
                            strs.Add("{level=" + level + ", type=" + typ + ", length=" + hlen + ", pid: " + Dec(creds.PID) +
                                ", uid: " + Dec(creds.UID) + ", gid: " + Dec(creds.GID) + "}");
                            break;
                        }
                    case Linux.SO_TIMESTAMP:
                        {
                            if (len < Linux.SizeOfTimeval)
                            {
                                strs.Add("{level=" + level + ", type=" + typ + ", length=" + hlen + ", content too short}");
                                break;
                            }
                            var tv = System.Runtime.InteropServices.MemoryMarshal.Read<Abi.Timeval>(buf);
                            strs.Add("{level=" + level + ", type=" + typ + ", length=" + hlen + ", Sec: " + Dec(tv.Sec) +
                                ", Usec: " + Dec(tv.Usec) + "}");
                            break;
                        }
                    default:
                        throw new InvalidOperationException("unreachable");
                }
            }
            long shift = (len + width - 1) / width * width;
            buf = shift > buf.Length ? [] : buf[(int)shift..];
        }

        return Hex(addr.Value) + " " + string.Join(", ", strs);
    }

    // Go: msghdr.
    private static string Msghdr(KTask t, Addr addr, bool printContent, ulong maxBytes)
    {
        MessageHeader64 msg = default;
        Errno err = t.CopyIn(addr, ref msg, out _);
        if (err != Errno.NOERRNO)
        {
            return Hex(addr.Value) + " (error decoding msghdr: " + Err(err) + ")";
        }
        string s = Hex(addr.Value) + " {name=" + Hex(msg.Name) + ", namelen=" + Dec(msg.NameLen) + ", iovecs=" +
            Iovecs(t, new Addr(msg.Iov), (long)msg.IovLen, printContent, maxBytes);
        if (printContent)
        {
            s += ", control={" + Cmsghdr(t, new Addr(msg.Control), msg.ControlLen, maxBytes) + "}";
        }
        else
        {
            s += ", control=" + Hex(msg.Control) + ", control_len=" + msg.ControlLen.ToString(CultureInfo.InvariantCulture);
        }
        return s + ", flags=" + Dec(msg.Flags) + "}";
    }

    // Go: sockAddr.
    private static string SockAddr(KTask t, Addr addr, uint length)
    {
        if (addr.Value == 0)
        {
            return "null";
        }

        Errno err = SLinux.CaptureAddress(t, addr, length, out var b);
        if (err != Errno.NOERRNO)
        {
            return Hex(addr.Value) + " {error reading address: " + Err(err) + "}";
        }

        // Extract the address family.
        if (b!.Length < 2)
        {
            return Hex(addr.Value) + " {address too short: " + Dec(b.Length) + " bytes}";
        }
        ushort family = BinaryPrimitives.ReadUInt16LittleEndian(b);

        string familyStr = SocketFamily.Parse(family);

        switch (family)
        {
            case Linux.AF_INET:
            case Linux.AF_INET6:
            case Linux.AF_PACKET:
                {
                    var serr = SocketPkg.AddressAndFamily(b, out var fa, out _);
                    if (serr is not null)
                    {
                        return Hex(addr.Value) + " {Family: " + familyStr + ", error extracting address: " + serr.ToString() + "}";
                    }
                    return Hex(addr.Value) + " {Family: " + familyStr + ", Addr: " + fa.Addr.ToString() + ", Port: " + Dec(fa.Port) + "}";
                }
            case Linux.AF_UNIX:
                {
                    var serr = UnixPkg.AddressAndFamily(b, out var fa, out _);
                    if (serr is not null)
                    {
                        return Hex(addr.Value) + " {Family: " + familyStr + ", error extracting address: " + serr.ToString() + "}";
                    }
                    return Hex(addr.Value) + " {Family: " + familyStr + ", Addr: " + Q(fa.Addr) + "}";
                }
            case Linux.AF_NETLINK:
                {
                    var serr = NetlinkPkg.ExtractSockAddr(b, out var sa);
                    if (serr is not null)
                    {
                        return Hex(addr.Value) + " {Family: " + familyStr + ", error extracting address: " + serr.ToString() + "}";
                    }
                    return Hex(addr.Value) + " {Family: " + familyStr + ", PortID: " + Dec(sa.PortID) + ", Groups: " + Dec(sa.Groups) + "}";
                }
            default:
                return Hex(addr.Value) + " {Family: " + familyStr + ", family addr format unknown}";
        }
    }

    // Go: postSockAddr.
    private static string PostSockAddr(KTask t, Addr addr, Addr lengthPtr)
    {
        if (addr.Value == 0)
        {
            return "null";
        }
        if (lengthPtr.Value == 0)
        {
            return Hex(addr.Value) + " {length null}";
        }
        Errno err = CopySockLen(t, lengthPtr, out uint l);
        if (err != Errno.NOERRNO)
        {
            return Hex(addr.Value) + " {error reading length: " + Err(err) + "}";
        }
        return SockAddr(t, addr, l);
    }

    // socklen_t is 32 bits.
    private static Errno CopySockLen(KTask t, Addr addr, out uint l)
    {
        l = 0;
        return t.CopyIn(addr, ref l, out _);
    }

    // Go: sockLenPointer.
    private static string SockLenPointer(KTask t, Addr addr)
    {
        if (addr.Value == 0)
        {
            return "null";
        }
        Errno err = CopySockLen(t, addr, out uint l);
        if (err != Errno.NOERRNO)
        {
            return Hex(addr.Value) + " {error reading length: " + Err(err) + "}";
        }
        return Hex(addr.Value) + " {length=" + Dec(l) + "}";
    }

    // Go: sockType.
    private static string SockType(int stype)
    {
        string s = SocketType.Parse((ulong)(long)(stype & Linux.SOCK_TYPE_MASK));
        string flags = SocketFlagSet.Parse((ulong)(long)(stype & ~Linux.SOCK_TYPE_MASK));
        if (flags != "")
        {
            s += "|" + flags;
        }
        return s;
    }

    // Go: sockProtocol.
    private static string SockProtocol(int family, int protocol)
    {
        var protocols = SocketProtocolSet(family);
        if (protocols is null)
        {
            return HexSigned(protocol);
        }
        return protocols.Parse((ulong)(long)protocol);
    }

    // Go: sockFlags.
    private static string SockFlags(int flags)
    {
        if (flags == 0)
        {
            return "0";
        }
        return SocketFlagSet.Parse((ulong)(long)flags);
    }

    // Go: getSockOptVal.
    private static string GetSockOptVal(KTask t, ulong level, ulong optname, Addr optVal, Addr optLen, ulong maximumBlobSize, ulong rval)
    {
        if ((long)rval < 0)
        {
            return HexNum(optVal.Value);
        }
        if (optVal.Value == 0)
        {
            return "null";
        }
        Errno err = CopySockLen(t, optLen, out uint l);
        if (err != Errno.NOERRNO)
        {
            return Hex(optLen.Value) + " {error reading length: " + Err(err) + "}";
        }
        return SockOptVal(t, level, optname, optVal, l, maximumBlobSize);
    }

    // Go: sockOptVal.
    private static string SockOptVal(KTask t, ulong level, ulong optname, Addr optVal, ulong optLen, ulong maximumBlobSize)
    {
        Errno err;
        ulong v;
        switch (optLen)
        {
            case 1:
                {
                    byte b = 0;
                    err = t.CopyIn(optVal, ref b, out _);
                    v = b;
                    break;
                }
            case 2:
                {
                    ushort s = 0;
                    err = t.CopyIn(optVal, ref s, out _);
                    v = s;
                    break;
                }
            case 4:
                {
                    uint u = 0;
                    err = t.CopyIn(optVal, ref u, out _);
                    v = u;
                    break;
                }
            default:
                return Dump(t, optVal, optLen, maximumBlobSize, true);
        }
        if (err != Errno.NOERRNO)
        {
            return Hex(optVal.Value) + " {error reading optval: " + Err(err) + "}";
        }
        return Hex(optVal.Value) + " {value=" + U(v) + "}";
    }
}
