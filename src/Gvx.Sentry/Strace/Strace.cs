// Port of pkg/sentry/strace/strace.go: argument formatting, the log and
// event output, the kernel Stracer hooks, and Initialize, Enable, Disable,
// and EnableAll.

using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Eventchannel;
using Gvx.Marshalling;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Strace.Proto;
using FileMode = Gvx.Abi.FileMode;
using KTask = Gvx.Sentry.Kernel.Task;
using OS = Gvx.Abi.OS;
using SLinux = Gvx.Sentry.Syscalls.Linux.Linux;

namespace Gvx.Sentry.Strace;

/// <summary>Where straces go (Go: SinkType).</summary>
[Flags]
public enum SinkType : uint
{
    /// <summary>The text log.</summary>
    SinkTypeLog = 1 << 0,

    /// <summary>The event channel.</summary>
    SinkTypeEvent = 1 << 1,
}

/// <summary>Package-level state and functions of pkg/sentry/strace.</summary>
public static partial class Strace
{
    /// <summary>The default <see cref="LogMaximumSize"/>.</summary>
    public const ulong DefaultLogMaximumSize = 1024;

    /// <summary>The largest data blob (read, write, ...) the log shows.</summary>
    public static ulong LogMaximumSize = DefaultLogMaximumSize;

    /// <summary>
    /// The largest data blob sent over the event channel. Zero by default:
    /// most clients cannot use binary dumps of byte arguments.
    /// </summary>
    public static ulong EventMaximumSize;

    /// <summary>Whether strace logs may print application data.</summary>
    public static bool LogAppDataAllowed = true;

    /// <summary>
    /// A monotonic nanosecond clock for elapsed times, or null for the host
    /// clock. Tests pin it, as the oracle runs in a synctest bubble.
    /// </summary>
    internal static Func<long>? ClockOverride;

    /// <summary>
    /// Prints stat times in UTC instead of the local zone. Tests set it; the
    /// oracle pins time.Local to UTC.
    /// </summary>
    internal static bool UtcOverride;

    // The format used when the actual format is unknown: six hex arguments.
    private static readonly FormatSpecifier[] s_defaultFormat =
        [FormatSpecifier.Hex, FormatSpecifier.Hex, FormatSpecifier.Hex, FormatSpecifier.Hex, FormatSpecifier.Hex, FormatSpecifier.Hex];

    private static long Now() => ClockOverride is { } c ? c() : (long)(Stopwatch.GetTimestamp() * (1e9 / Stopwatch.Frequency));

    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    internal static string Hex(ulong v) => "0x" + v.ToString("x", Inv);

    // Go's %#x of a signed integer.
    internal static string HexSigned(long v) => v < 0 ? "-0x" + ((ulong)-v).ToString("x", Inv) : Hex((ulong)v);

    internal static string HexNum(ulong num) => Hex(num);

    private static string HexArg(SyscallArgument arg) => HexNum(arg.Uint64());

    private static string D(long v) => v.ToString(Inv);

    private static string U(ulong v) => v.ToString(Inv);

    private static string Q(ReadOnlySpan<byte> b) => GoText.Quote(b);

    private static string Err(Errno e) => e.Message();

    private static string Iovecs(KTask t, Addr addr, long iovcnt, bool printContent, ulong maxBytes)
    {
        if (iovcnt < 0 || iovcnt > Linux.UIO_MAXIOV)
        {
            return Hex(addr.Value) + " (error decoding iovecs: invalid iovcnt)";
        }
        Errno err = t.CopyInIovecs(addr, (int)iovcnt, out var ars);
        if (err != Errno.NOERRNO)
        {
            return Hex(addr.Value) + " (error decoding iovecs: " + Err(err) + ")";
        }

        ulong totalBytes = 0;
        bool truncated = false;
        var iovs = new string[iovcnt];
        Array.Fill(iovs, "");
        for (int i = 0; !ars.IsEmpty; i++, ars = ars.Tail())
        {
            var ar = ars.Head();
            if (ar.Length() == 0 || !printContent)
            {
                iovs[i] = "{base=" + Hex(ar.Start.Value) + ", len=" + U(ar.Length()) + "}";
                continue;
            }

            ulong size = ar.Length();
            if (truncated || totalBytes + size > maxBytes)
            {
                truncated = true;
                size = maxBytes - totalBytes;
            }
            else
            {
                totalBytes += ar.Length();
            }

            var b = new byte[size];
            err = t.CopyInBytes(ar.Start, b, out int amt);
            if (err != Errno.NOERRNO)
            {
                iovs[i] = "{base=" + Hex(ar.Start.Value) + ", len=" + U(ar.Length()) + ", " + Q(b.AsSpan(0, amt)) + "..., error decoding string: " + Err(err) + "}";
                continue;
            }

            // "..." marks truncation.
            string dot = truncated ? "..." : "";
            iovs[i] = "{base=" + Hex(ar.Start.Value) + ", len=" + U(ar.Length()) + ", " + Q(b.AsSpan(0, amt)) + dot + "}";
        }

        return Hex(addr.Value) + " " + string.Join(", ", iovs);
    }

    private static string Dump(KTask t, Addr addr, ulong size, ulong maximumBlobSize, bool printContent)
    {
        if (!printContent)
        {
            return "{base=" + Hex(addr.Value) + ", len=" + U(size) + "}";
        }
        ulong origSize = size;
        if (size > maximumBlobSize)
        {
            size = maximumBlobSize;
        }
        if (size == 0)
        {
            return "";
        }

        var b = new byte[size];
        Errno err = t.CopyInBytes(addr, b, out int amt);
        if (err != Errno.NOERRNO)
        {
            return Hex(addr.Value) + " (error decoding string: " + Err(err) + ")";
        }

        // "..." marks a truncated dump.
        string dot = (ulong)amt < origSize ? "..." : "";
        return Hex(addr.Value) + " " + Q(b.AsSpan(0, amt)) + dot;
    }

    private static string Path(KTask t, Addr addr)
    {
        if (addr.Value == 0)
        {
            return "<null>";
        }
        Errno err = t.CopyInString(addr, Linux.PATH_MAX, out var path);
        if (err != Errno.NOERRNO)
        {
            return Hex(addr.Value) + " (error decoding path: " + Err(err) + ")";
        }
        return Hex(addr.Value) + " " + path.ToString();
    }

    internal static string Fd(KTask t, int fd)
    {
        var root = t.FSContext().RootDirectory();
        try
        {
            var vfsObj = t.Kernel().VFS();
            if (fd == Linux.AT_FDCWD)
            {
                var wd = t.FSContext().WorkingDirectory();
                try
                {
                    vfsObj.PathnameWithDeleted(t, root, wd, out var wname);
                    return "AT_FDCWD " + wname.ToString();
                }
                finally
                {
                    wd.DecRef(t);
                }
            }

            var file = t.GetFile(fd);
            if (file is null)
            {
                // Cast the FD to uint64 to avoid printing negative hex.
                return Hex((ulong)(long)fd) + " (bad FD)";
            }
            try
            {
                vfsObj.PathnameWithDeleted(t, root, file.VirtualDentry(), out var name);
                return HexSigned(fd) + " " + name.ToString();
            }
            finally
            {
                file.DecRef(t);
            }
        }
        finally
        {
            root.DecRef(t);
        }
    }

    private static string Fdpair(KTask t, Addr addr)
    {
        Span<int> fds = stackalloc int[2];
        Errno err = t.CopyInSpan(addr, fds, out _);
        if (err != Errno.NOERRNO)
        {
            return Hex(addr.Value) + " (error decoding fds: " + Err(err) + ")";
        }
        return Hex(addr.Value) + " [" + D(fds[0]) + " " + D(fds[1]) + "]";
    }

    private static string Uname(KTask t, Addr addr)
    {
        UtsName u = default;
        Errno err = t.CopyIn(addr, ref u, out _);
        if (err != Errno.NOERRNO)
        {
            return Hex(addr.Value) + " (error decoding utsname: " + Err(err) + ")";
        }
        return Hex(addr.Value) + " " + u.ToString();
    }

    private static string UtimensTimespec(KTask t, Addr addr)
    {
        if (addr.Value == 0)
        {
            return "null";
        }
        Abi.Timespec tim = default;
        Errno err = t.CopyIn(addr, ref tim, out _);
        if (err != Errno.NOERRNO)
        {
            return Hex(addr.Value) + " (error decoding timespec: " + Err(err) + ")";
        }
        string ns = tim.Nsec switch
        {
            Linux.UTIME_NOW => "UTIME_NOW",
            Linux.UTIME_OMIT => "UTIME_OMIT",
            _ => D(tim.Nsec),
        };
        return Hex(addr.Value) + " {sec=" + D(tim.Sec) + " nsec=" + ns + "}";
    }

    private static string Timespec(KTask t, Addr addr)
    {
        if (addr.Value == 0)
        {
            return "null";
        }
        Abi.Timespec tim = default;
        Errno err = t.CopyIn(addr, ref tim, out _);
        if (err != Errno.NOERRNO)
        {
            return Hex(addr.Value) + " (error decoding timespec: " + Err(err) + ")";
        }
        return Hex(addr.Value) + " {sec=" + D(tim.Sec) + " nsec=" + D(tim.Nsec) + "}";
    }

    private static string Timeval(KTask t, Addr addr)
    {
        if (addr.Value == 0)
        {
            return "null";
        }
        Abi.Timeval tim = default;
        Errno err = t.CopyIn(addr, ref tim, out _);
        if (err != Errno.NOERRNO)
        {
            return Hex(addr.Value) + " (error decoding timeval: " + Err(err) + ")";
        }
        return Hex(addr.Value) + " {sec=" + D(tim.Sec) + " usec=" + D(tim.Usec) + "}";
    }

    private static string Utimbuf(KTask t, Addr addr)
    {
        if (addr.Value == 0)
        {
            return "null";
        }
        Utime utim = default;
        Errno err = t.CopyIn(addr, ref utim, out _);
        if (err != Errno.NOERRNO)
        {
            return Hex(addr.Value) + " (error decoding utimbuf: " + Err(err) + ")";
        }
        return Hex(addr.Value) + " {actime=" + D(utim.Actime) + ", modtime=" + D(utim.Modtime) + "}";
    }

    // Go: time.Unix(sec, nsec).String().
    private static string UnixTime(Abi.Timespec ts) =>
        (UtcOverride ? Gvx.Time.GoTime.FromUnixUtc(ts.Sec, ts.Nsec) : Gvx.Time.GoTime.FromUnix(ts.Sec, ts.Nsec)).GoString();

    private static string Stat(KTask t, Addr addr, bool arm64)
    {
        if (addr.Value == 0)
        {
            return "null";
        }
        ulong dev, ino, nlink, rdev;
        uint mode, uid, gid;
        long size, blksize, blocks;
        Abi.Timespec atime, mtime, ctime;
        Errno err;
        if (arm64)
        {
            Abi.Arm64.Stat s = default;
            err = t.CopyIn(addr, ref s, out _);
            (dev, ino, mode, nlink, uid, gid, rdev, size, blksize, blocks, atime, mtime, ctime) =
                (s.Dev, s.Ino, s.Mode, s.Nlink, s.UID, s.GID, s.Rdev, s.Size, s.Blksize, s.Blocks, s.ATime, s.MTime, s.CTime);
        }
        else
        {
            Abi.Amd64.Stat s = default;
            err = t.CopyIn(addr, ref s, out _);
            (dev, ino, mode, nlink, uid, gid, rdev, size, blksize, blocks, atime, mtime, ctime) =
                (s.Dev, s.Ino, s.Mode, s.Nlink, s.UID, s.GID, s.Rdev, s.Size, s.Blksize, s.Blocks, s.ATime, s.MTime, s.CTime);
        }
        if (err != Errno.NOERRNO)
        {
            return Hex(addr.Value) + " (error decoding stat: " + Err(err) + ")";
        }
        return Hex(addr.Value) + " {dev=" + U(dev) + ", ino=" + U(ino) + ", mode=" + new FileMode((ushort)mode).ToString() +
            ", nlink=" + U(nlink) + ", uid=" + U(uid) + ", gid=" + U(gid) + ", rdev=" + U(rdev) + ", size=" + D(size) +
            ", blksize=" + D(blksize) + ", blocks=" + D(blocks) + ", atime=" + UnixTime(atime) + ", mtime=" + UnixTime(mtime) +
            ", ctime=" + UnixTime(ctime) + "}";
    }

    private static string Itimerval(KTask t, Addr addr)
    {
        if (addr.Value == 0)
        {
            return "null";
        }
        string interval = Timeval(t, addr);
        string value = Timeval(t, new Addr(addr.Value + 16));
        return Hex(addr.Value) + " {interval=" + interval + ", value=" + value + "}";
    }

    private static string Itimerspec(KTask t, Addr addr)
    {
        if (addr.Value == 0)
        {
            return "null";
        }
        string interval = Timespec(t, addr);
        string value = Timespec(t, new Addr(addr.Value + 16));
        return Hex(addr.Value) + " {interval=" + interval + ", value=" + value + "}";
    }

    private static string StringVector(KTask t, Addr addr)
    {
        Errno err = t.CopyInVector(addr, SLinux.ExecMaxElemSize, SLinux.ExecMaxTotalSize, out var vec);
        if (err != Errno.NOERRNO)
        {
            return Hex(addr.Value) + " {error copying vector: " + Err(err) + "}";
        }
        var sb = new StringBuilder();
        sb.Append(Hex(addr.Value)).Append(" [");
        for (int i = 0; i < vec.Count; i++)
        {
            if (i != 0)
            {
                sb.Append(", ");
            }
            sb.Append(Q(vec[i]));
        }
        sb.Append(']');
        return sb.ToString();
    }

    private static string TimevalPlus(Abi.Timeval tv) => "{_:{_:{}} Sec:" + D(tv.Sec) + " Usec:" + D(tv.Usec) + "}";

    private static string Rusage(KTask t, Addr addr)
    {
        if (addr.Value == 0)
        {
            return "null";
        }
        Abi.Rusage ru = default;
        Errno err = t.CopyIn(addr, ref ru, out _);
        if (err != Errno.NOERRNO)
        {
            return Hex(addr.Value) + " (error decoding rusage: " + Err(err) + ")";
        }
        // Go's %+v, including the blank structs.HostLayout fields.
        return Hex(addr.Value) + " {_:{_:{}} UTime:" + TimevalPlus(ru.UTime) + " STime:" + TimevalPlus(ru.STime) +
            " MaxRSS:" + D(ru.MaxRSS) + " IXRSS:" + D(ru.IXRSS) + " IDRSS:" + D(ru.IDRSS) + " ISRSS:" + D(ru.ISRSS) +
            " MinFlt:" + D(ru.MinFlt) + " MajFlt:" + D(ru.MajFlt) + " NSwap:" + D(ru.NSwap) + " InBlock:" + D(ru.InBlock) +
            " OuBlock:" + D(ru.OuBlock) + " MsgSnd:" + D(ru.MsgSnd) + " MsgRcv:" + D(ru.MsgRcv) + " NSignals:" + D(ru.NSignals) +
            " NVCSw:" + D(ru.NVCSw) + " NIvCSw:" + D(ru.NIvCSw) + "}";
    }

    private static string CapHeader(KTask t, Addr addr)
    {
        if (addr.Value == 0)
        {
            return "null";
        }
        CapUserHeader hdr = default;
        Errno err = t.CopyIn(addr, ref hdr, out _);
        if (err != Errno.NOERRNO)
        {
            return Hex(addr.Value) + " (error decoding header: " + Err(err) + ")";
        }
        string version = hdr.Version switch
        {
            Linux.LINUX_CAPABILITY_VERSION_1 => "1",
            Linux.LINUX_CAPABILITY_VERSION_2 => "2",
            Linux.LINUX_CAPABILITY_VERSION_3 => "3",
            _ => ((ulong)hdr.Version).ToString("x", Inv),
        };
        return Hex(addr.Value) + " {Version: " + version + ", Pid: " + D(hdr.Pid) + "}";
    }

    private static string CapData(KTask t, Addr hdrAddr, Addr dataAddr)
    {
        if (dataAddr.Value == 0)
        {
            return "null";
        }
        CapUserHeader hdr = default;
        Errno err = t.CopyIn(hdrAddr, ref hdr, out _);
        if (err != Errno.NOERRNO)
        {
            return Hex(dataAddr.Value) + " (error decoding header: " + Err(err) + ")";
        }

        ulong p, i, e;
        switch (hdr.Version)
        {
            case Linux.LINUX_CAPABILITY_VERSION_1:
                {
                    CapUserData data = default;
                    err = t.CopyIn(dataAddr, ref data, out _);
                    if (err != Errno.NOERRNO)
                    {
                        return Hex(dataAddr.Value) + " (error decoding data: " + Err(err) + ")";
                    }
                    p = data.Permitted;
                    i = data.Inheritable;
                    e = data.Effective;
                    break;
                }
            case Linux.LINUX_CAPABILITY_VERSION_2:
            case Linux.LINUX_CAPABILITY_VERSION_3:
                {
                    Span<CapUserData> data = stackalloc CapUserData[2];
                    err = t.CopyInSpan(dataAddr, data, out _);
                    if (err != Errno.NOERRNO)
                    {
                        return Hex(dataAddr.Value) + " (error decoding data: " + Err(err) + ")";
                    }
                    p = data[0].Permitted | ((ulong)data[1].Permitted << 32);
                    i = data[0].Inheritable | ((ulong)data[1].Inheritable << 32);
                    e = data[0].Effective | ((ulong)data[1].Effective << 32);
                    break;
                }
            default:
                return Hex(dataAddr.Value) + " (unknown version " + U(hdr.Version) + ")";
        }

        return Hex(dataAddr.Value) + " {Permitted: " + CapabilityBitset.Parse(p) + ", Inheritable: " + CapabilityBitset.Parse(i) +
            ", Effective: " + CapabilityBitset.Parse(e) + "}";
    }

    /// <summary>
    /// Formats the arguments before the syscall runs (Go: pre). Arguments
    /// that need the result print as hex for now. The output has one entry
    /// per formatted argument.
    /// </summary>
    internal static string[] Pre(SyscallInfo info, KTask t, in SyscallArguments args, ulong maximumBlobSize, bool arm64)
    {
        var fmt = info.Format;
        int n = Math.Min(fmt.Length, 6);
        var output = new string[n];
        for (int arg = 0; arg < n; arg++)
        {
            output[arg] = fmt[arg] switch
            {
                FormatSpecifier.FD => Fd(t, args[arg].Int()),
                FormatSpecifier.WriteBuffer => Dump(t, args[arg].Pointer(), args[arg + 1].SizeT(), maximumBlobSize, LogAppDataAllowed),
                FormatSpecifier.WriteIOVec => Iovecs(t, args[arg].Pointer(), args[arg + 1].Int(), LogAppDataAllowed, maximumBlobSize),
                FormatSpecifier.ReadIOVec or FormatSpecifier.IOVec => Iovecs(t, args[arg].Pointer(), args[arg + 1].Int(), false, maximumBlobSize),
                FormatSpecifier.SendMsgHdr => Msghdr(t, args[arg].Pointer(), LogAppDataAllowed, maximumBlobSize),
                FormatSpecifier.RecvMsgHdr => Msghdr(t, args[arg].Pointer(), false, maximumBlobSize),
                FormatSpecifier.Path => Path(t, args[arg].Pointer()),
                FormatSpecifier.ExecveStringVector => StringVector(t, args[arg].Pointer()),
                FormatSpecifier.SetSockOptVal => SockOptVal(t, args[arg - 2].Uint64(), args[arg - 1].Uint64(), args[arg].Pointer(), args[arg + 1].Uint64(), maximumBlobSize),
                FormatSpecifier.SockOptLevel => SockOptLevels.Parse(args[arg].Uint64()),
                FormatSpecifier.SockOptName => SockOptNameSet(args[arg - 1].Uint64()).Parse(args[arg].Uint64()),
                FormatSpecifier.SockAddr => SockAddr(t, args[arg].Pointer(), (uint)args[arg + 1].Uint64()),
                FormatSpecifier.SockLen => SockLenPointer(t, args[arg].Pointer()),
                FormatSpecifier.SockFamily => SocketFamily.Parse(unchecked((ulong)(long)args[arg].Int())),
                FormatSpecifier.SockType => SockType(args[arg].Int()),
                FormatSpecifier.SockProtocol => SockProtocol(args[arg - 2].Int(), args[arg].Int()),
                FormatSpecifier.SockFlags => SockFlags(args[arg].Int()),
                FormatSpecifier.Timespec => Timespec(t, args[arg].Pointer()),
                FormatSpecifier.UTimeTimespec => UtimensTimespec(t, args[arg].Pointer()),
                FormatSpecifier.ItimerVal => Itimerval(t, args[arg].Pointer()),
                FormatSpecifier.ItimerSpec => Itimerspec(t, args[arg].Pointer()),
                FormatSpecifier.Timeval => Timeval(t, args[arg].Pointer()),
                FormatSpecifier.Utimbuf => Utimbuf(t, args[arg].Pointer()),
                FormatSpecifier.CloneFlags => CloneFlagSet.Parse(args[arg].Uint()),
                FormatSpecifier.OpenFlags => Open(args[arg].Uint()),
                FormatSpecifier.OpenHow => OpenHowString(t, args[arg].Pointer(), args[arg + 1].SizeT()),
                FormatSpecifier.Mode => new FileMode((ushort)args[arg].ModeT()).ToString(),
                FormatSpecifier.FutexOp => Futex(args[arg].Uint()),
                FormatSpecifier.PtraceRequest => PtraceRequestSet.Parse(args[arg].Uint64()),
                FormatSpecifier.ItimerType => ItimerTypes.Parse(unchecked((ulong)(long)args[arg].Int())),
                FormatSpecifier.Signal => SignalNames.ParseDecimal(args[arg].Uint64()),
                FormatSpecifier.SignalMaskAction => SignalMaskActions.Parse(unchecked((ulong)(long)args[arg].Int())),
                FormatSpecifier.SigSet => SigSet(t, args[arg].Pointer()),
                FormatSpecifier.SigAction => SigAction(t, args[arg].Pointer()),
                FormatSpecifier.CapHeader => CapHeader(t, args[arg].Pointer()),
                FormatSpecifier.CapData => CapData(t, args[arg - 1].Pointer(), args[arg].Pointer()),
                FormatSpecifier.PollFDs => PollFDs(t, args[arg].Pointer(), args[arg + 1].Uint(), false),
                FormatSpecifier.EpollCtlOp => EpollCtlOps.Parse(unchecked((ulong)(long)args[arg].Int())),
                FormatSpecifier.EpollEvent => EpollEventString(t, args[arg].Pointer(), arm64),
                FormatSpecifier.EpollEvents => EpollEventsString(t, args[arg].Pointer(), 0, maximumBlobSize, arm64),
                FormatSpecifier.SelectFDSet => FdSet(t, args[0].Int(), args[arg].Pointer()),
                FormatSpecifier.MmapProt => ProtectionFlagSet.Parse(args[arg].Uint()),
                FormatSpecifier.MmapFlags => MmapFlagSet.Parse(args[arg].Uint()),
                FormatSpecifier.CloseRangeFlags => CloseRangeFlagSet.Parse(args[arg].Uint()),
                FormatSpecifier.Oct => "0o" + Convert.ToString((long)args[arg].Uint64(), 8),
                _ => HexArg(args[arg]),
            };
        }
        return output;
    }

    /// <summary>
    /// Fills in the arguments that only the result explains (Go: post). It
    /// modifies output in place.
    /// </summary>
    internal static void Post(SyscallInfo info, KTask t, in SyscallArguments args, ulong rval, string[] output, ulong maximumBlobSize, bool arm64)
    {
        var fmt = info.Format;
        for (int arg = 0; arg < output.Length; arg++)
        {
            if (arg >= fmt.Length)
            {
                break;
            }
            switch (fmt[arg])
            {
                case FormatSpecifier.ReadBuffer:
                    output[arg] = Dump(t, args[arg].Pointer(), rval, maximumBlobSize, LogAppDataAllowed);
                    break;
                case FormatSpecifier.ReadIOVec:
                    {
                        ulong printLength = rval;
                        if (printLength > maximumBlobSize)
                        {
                            printLength = maximumBlobSize;
                        }
                        output[arg] = Iovecs(t, args[arg].Pointer(), args[arg + 1].Int(), LogAppDataAllowed, printLength);
                        break;
                    }
                case FormatSpecifier.WriteIOVec:
                case FormatSpecifier.IOVec:
                case FormatSpecifier.WriteBuffer:
                    // Write already printed a big blast.
                    output[arg] = "...";
                    break;
                case FormatSpecifier.SendMsgHdr:
                    output[arg] = Msghdr(t, args[arg].Pointer(), false, maximumBlobSize);
                    break;
                case FormatSpecifier.RecvMsgHdr:
                    output[arg] = Msghdr(t, args[arg].Pointer(), LogAppDataAllowed, maximumBlobSize);
                    break;
                case FormatSpecifier.PostPath:
                    output[arg] = Path(t, args[arg].Pointer());
                    break;
                case FormatSpecifier.PipeFDs:
                    output[arg] = Fdpair(t, args[arg].Pointer());
                    break;
                case FormatSpecifier.Uname:
                    output[arg] = Uname(t, args[arg].Pointer());
                    break;
                case FormatSpecifier.Stat:
                    output[arg] = Stat(t, args[arg].Pointer(), arm64);
                    break;
                case FormatSpecifier.PostSockAddr:
                    output[arg] = PostSockAddr(t, args[arg].Pointer(), args[arg + 1].Pointer());
                    break;
                case FormatSpecifier.SockLen:
                    output[arg] = SockLenPointer(t, args[arg].Pointer());
                    break;
                case FormatSpecifier.PostTimespec:
                    output[arg] = Timespec(t, args[arg].Pointer());
                    break;
                case FormatSpecifier.PostItimerVal:
                    output[arg] = Itimerval(t, args[arg].Pointer());
                    break;
                case FormatSpecifier.PostItimerSpec:
                    output[arg] = Itimerspec(t, args[arg].Pointer());
                    break;
                case FormatSpecifier.Timeval:
                    output[arg] = Timeval(t, args[arg].Pointer());
                    break;
                case FormatSpecifier.Rusage:
                    output[arg] = Rusage(t, args[arg].Pointer());
                    break;
                case FormatSpecifier.PostSigSet:
                    output[arg] = SigSet(t, args[arg].Pointer());
                    break;
                case FormatSpecifier.PostSigAction:
                    output[arg] = SigAction(t, args[arg].Pointer());
                    break;
                case FormatSpecifier.PostCapData:
                    output[arg] = CapData(t, args[arg - 1].Pointer(), args[arg].Pointer());
                    break;
                case FormatSpecifier.PollFDs:
                    output[arg] = PollFDs(t, args[arg].Pointer(), args[arg + 1].Uint(), true);
                    break;
                case FormatSpecifier.EpollEvents:
                    output[arg] = EpollEventsString(t, args[arg].Pointer(), rval, maximumBlobSize, arm64);
                    break;
                case FormatSpecifier.GetSockOptVal:
                    output[arg] = GetSockOptVal(t, args[arg - 2].Uint64(), args[arg - 1].Uint64(), args[arg].Pointer(), args[arg + 1].Pointer(), maximumBlobSize, rval);
                    break;
                case FormatSpecifier.SetSockOptVal:
                    // The value is not printed again: its string can be long.
                    output[arg] = HexArg(args[arg]);
                    break;
            }
        }
    }

    // "<name>(a, b, c)".
    private static string Call(string name, string[] output) => name + "(" + string.Join(", ", output) + ")";

    // Go: printEnter.
    private static string[] PrintEnter(SyscallInfo info, KTask t, in SyscallArguments args, bool arm64)
    {
        var output = Pre(info, t, args, LogMaximumSize, arm64);
        t.Infof(t.Name() + " E " + Call(info.Name, output));
        return output;
    }

    // Go: printExit.
    private static void PrintExit(SyscallInfo info, KTask t, long elapsed, string[] output, in SyscallArguments args, ulong retval, Errno err, int errno, bool arm64)
    {
        string rval;
        if (err == Errno.NOERRNO)
        {
            // Fill in the output after successful execution.
            Post(info, t, args, retval, output, LogMaximumSize, arm64);
            rval = U(retval) + " (" + Hex(retval) + ") (" + new Gvx.Time.Duration(elapsed).ToString() + ")";
        }
        else
        {
            rval = "-1 errno=" + D(errno) + " (" + Err(err) + ") (" + new Gvx.Time.Duration(elapsed).ToString() + ")";
        }
        t.Infof(t.Name() + " X " + Call(info.Name, output) + " = " + rval);
    }

    // Go: sendEnter.
    private static string[] SendEnter(SyscallInfo info, KTask t, in SyscallArguments args, bool arm64)
    {
        var output = Pre(info, t, args, EventMaximumSize, arm64);
        var ev = new Proto.Strace
        {
            Process = t.Name(),
            Function = info.Name,
            Tid = t.ThreadID().Value,
            Enter = new StraceEnter(),
        };
        ev.Args.AddRange(output);
        Eventchannel.Eventchannel.Emit(ev);
        return output;
    }

    // Go: sendExit.
    private static void SendExit(SyscallInfo info, KTask t, long elapsed, string[] output, in SyscallArguments args, ulong rval, Errno err, int errno, bool arm64)
    {
        if (err == Errno.NOERRNO)
        {
            // Fill in the output after successful execution.
            Post(info, t, args, rval, output, EventMaximumSize, arm64);
        }
        var exit = new StraceExit
        {
            Return = Hex(rval),
            ElapsedNs = elapsed,
        };
        if (err != Errno.NOERRNO)
        {
            exit.Error = Err(err);
            exit.ErrNo = errno;
        }
        var ev = new Proto.Strace
        {
            Process = t.Name(),
            Function = info.Name,
            Tid = t.ThreadID().Value,
            Exit = exit,
        };
        ev.Args.AddRange(output);
        Eventchannel.Eventchannel.Emit(ev);
    }

    // Go: syscallContext.
    private sealed class SyscallContext
    {
        public required SyscallInfo Info;
        public SyscallArguments Args;
        public long Start;
        public string[]? LogOutput;
        public string[]? EventOutput;
        public uint Flags;
    }

    internal static object SyscallEnter(SyscallMap s, KTask t, ulong sysno, in SyscallArguments args, uint flags)
    {
        if (!s.TryGetValue(sysno, out var info))
        {
            info = new SyscallInfo("sys_" + U(sysno), s_defaultFormat);
        }

        string[]? output = null, eventOutput = null;
        if ((flags & SyscallFlags.StraceEnableLog) != 0)
        {
            output = PrintEnter(info, t, args, s.Arm64);
        }
        if ((flags & SyscallFlags.StraceEnableEvent) != 0)
        {
            eventOutput = SendEnter(info, t, args, s.Arm64);
        }

        return new SyscallContext
        {
            Info = info,
            Args = args,
            Start = Now(),
            LogOutput = output,
            EventOutput = eventOutput,
            Flags = flags,
        };
    }

    internal static void SyscallExit(SyscallMap s, object? context, KTask t, ulong sysno, ulong rval, Errno err)
    {
        int errno = KTask.ExtractErrno(err);
        var c = (SyscallContext)context!;

        long elapsed = Now() - c.Start;
        if ((c.Flags & SyscallFlags.StraceEnableLog) != 0)
        {
            PrintExit(c.Info, t, elapsed, c.LogOutput!, c.Args, rval, err, errno, s.Arm64);
        }
        if ((c.Flags & SyscallFlags.StraceEnableEvent) != 0)
        {
            SendExit(c.Info, t, elapsed, c.EventOutput!, c.Args, rval, err, errno, s.Arm64);
        }
    }

    /// <summary>
    /// Gives seccomp debugging the host table's syscall names, best effort
    /// (Go does this in the package's init). Call it at startup.
    /// </summary>
    public static void Register()
    {
        var host = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.Arm64
            ? Arch.Arch.ARM64 : Arch.Arch.AMD64;
        if (Lookup(OS.Linux, host, out var t))
        {
            Gvx.Seccomp.Seccomp.SyscallName = t!.Name;
        }
    }

    /// <summary>
    /// Prepares every registered syscall table for strace (Go: Initialize).
    /// Not run at startup: the tables may not be registered yet.
    /// </summary>
    public static void Initialize()
    {
        foreach (var table in SyscallTable.SyscallTables())
        {
            if (!Lookup(table.OS, table.Arch, out var sys))
            {
                continue;
            }
            table.Stracer = sys;
        }
    }

    private static uint ConvertToSyscallFlag(SinkType sinks)
    {
        uint ret = 0;
        if ((sinks & SinkType.SinkTypeLog) != 0)
        {
            ret |= SyscallFlags.StraceEnableLog;
        }
        if ((sinks & SinkType.SinkTypeEvent) != 0)
        {
            ret |= SyscallFlags.StraceEnableEvent;
        }
        return ret;
    }

    /// <summary>
    /// Enables the syscalls of allowlist in every syscall table (Go:
    /// Enable). Returns Go's error text, or null. Preconditions: Initialize
    /// has run.
    /// </summary>
    public static string? Enable(string[]? allowlist, SinkType sinks)
    {
        uint flags = ConvertToSyscallFlag(sinks);
        foreach (var table in SyscallTable.SyscallTables())
        {
            if (!Lookup(table.OS, table.Arch, out var sys))
            {
                continue;
            }
            // Convert to a set of system call numbers.
            string? err = sys!.ConvertToSysnoMap(allowlist, out var wl);
            if (err is not null)
            {
                return err;
            }
            table.FeatureEnable.Enable(flags, wl, true);
        }
        return null;
    }

    /// <summary>
    /// Disables strace for every syscall, missing ones included (Go:
    /// Disable). Preconditions: Initialize has run.
    /// </summary>
    public static void Disable(SinkType sinks)
    {
        uint flags = ConvertToSyscallFlag(sinks);
        foreach (var table in SyscallTable.SyscallTables())
        {
            table.FeatureEnable.Enable(flags, null, false);
        }
    }

    /// <summary>Enables every syscall in every syscall table (Go: EnableAll).</summary>
    public static void EnableAll(SinkType sinks)
    {
        uint flags = ConvertToSyscallFlag(sinks);
        foreach (var table in SyscallTable.SyscallTables())
        {
            if (!Lookup(table.OS, table.Arch, out _))
            {
                continue;
            }
            table.FeatureEnable.EnableAll(flags);
        }
    }
}

public sealed partial class SyscallMap : IStracer
{
    /// <summary>Logs the syscall entry (Go: SyscallEnter).</summary>
    public object? SyscallEnter(KTask t, ulong sysno, in SyscallArguments args, uint flags) =>
        Strace.SyscallEnter(this, t, sysno, args, flags);

    /// <summary>Logs the syscall exit (Go: SyscallExit).</summary>
    public void SyscallExit(object? context, KTask t, ulong sysno, ulong rval, Errno err) =>
        Strace.SyscallExit(this, context, t, sysno, rval, err);

    /// <summary>
    /// Converts names to a set of syscall numbers for
    /// SyscallFlagsTable.Enable (Go: ConvertToSysnoMap). A null list gives a
    /// null set. Returns Go's error text, or null.
    /// </summary>
    public string? ConvertToSysnoMap(string[]? syscalls, out HashSet<ulong>? set)
    {
        set = null;
        if (syscalls is null)
        {
            // Sentinel: no list.
            return null;
        }
        var l = new HashSet<ulong>();
        foreach (string sc in syscalls)
        {
            if (!ConvertToSysno(sc, out ulong sysno))
            {
                return "syscall " + GoText.Quote(sc) + " not found";
            }
            l.Add(sysno);
        }
        set = l;
        return null;
    }

    /// <summary>The number of the syscall named syscall (Go: ConvertToSysno).</summary>
    public bool ConvertToSysno(string syscall, out ulong sysno)
    {
        foreach (var (num, info) in Entries)
        {
            if (info.Name != "" && info.Name == syscall)
            {
                sysno = num;
                return true;
            }
        }
        sysno = 0;
        return false;
    }

    /// <summary>The syscall name (Go: Name).</summary>
    public string Name(ulong sysno) =>
        TryGetValue(sysno, out var info) ? info.Name : "sys_" + sysno.ToString(CultureInfo.InvariantCulture);
}
