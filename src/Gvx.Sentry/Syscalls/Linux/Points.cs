// Port of pkg/sentry/syscalls/linux/points.go: the seccheck point callbacks
// that turn syscall arguments into protos for seccheck sinks.

using Google.Protobuf;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Seccheck;
using Gvx.Sentry.Seccheck.Points.Proto;
using KTask = Gvx.Sentry.Kernel.Task;
using LimitsPkg = Gvx.Sentry.Limits.Limits;
using PbByteString = Google.Protobuf.ByteString;
using PbTimespec = Gvx.Sentry.Seccheck.Points.Proto.Timespec;
using SocketPkg = Gvx.Sentry.Socket;
using PbEventfd = Gvx.Sentry.Seccheck.Points.Proto.Eventfd;
using PbSocket = Gvx.Sentry.Seccheck.Points.Proto.Socket;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    // Go: newExitMaybe.
    private static Exit? NewExitMaybe(in SyscallInfo info) =>
        info.Exit ? new Exit { Result = (long)info.Rval, Errorno = info.Errno } : null;

    // Go: getFilePath.
    private static string GetFilePath(KTask t, int fd)
    {
        if (fd < 0)
        {
            return "";
        }
        var fdt = t.FDTable();
        if (fdt is null)
        {
            return "[err: no FD table]";
        }
        var file = fdt.Get(fd, out _);
        if (file is null)
        {
            return "[err: FD not found]";
        }
        try
        {
            var root = t.MountNamespace()!.Root(t);
            try
            {
                Errno err = t.Kernel().VFS().PathnameWithDeleted(t, root, file.VirtualDentry(), out var path);
                if (err != Errno.NOERRNO)
                {
                    return "[err: " + err.Message() + "]";
                }
                return path.ToString();
            }
            finally
            {
                root.DecRef(t);
            }
        }
        finally
        {
            file.DecRef(t);
        }
    }

    // Go: getIovecSize.
    private static ulong GetIovecSize(KTask t, Addr addr, int iovcnt) =>
        t.IovecsIOSequence(addr, iovcnt, default, out var dst) != Errno.NOERRNO ? 0 : (ulong)dst.NumBytes;

    // A path copied in, or "" on error.
    private static string PathOrEmpty(KTask t, Addr addr) =>
        t.CopyInString(addr, Abi.Linux.PATH_MAX, out var s) == Errno.NOERRNO ? s.ToString() : "";

    private static bool WantPath(FieldSet fields) => fields.Local.Contains(Field.SyscallPath);

    /// <summary>Go: PointOpen.</summary>
    public static IMessage PointOpen(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType)
    {
        var p = new Open
        {
            ContextData = cxtData,
            Sysno = info.Sysno,
            Fd = Abi.Linux.AT_FDCWD,
            Flags = info.Args[1].Uint(),
            Mode = (uint)info.Args[2].ModeT(),
        };
        var addr = info.Args[0].Pointer();
        if (addr.Value > 0)
        {
            p.Pathname = PathOrEmpty(t, addr);
        }
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallOpen;
        return p;
    }

    /// <summary>Go: PointOpenat.</summary>
    public static IMessage PointOpenat(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType)
    {
        var p = new Open
        {
            ContextData = cxtData,
            Sysno = info.Sysno,
            Fd = info.Args[0].Int(),
            Flags = info.Args[2].Uint(),
        };
        var addr = info.Args[1].Pointer();
        if (addr.Value > 0)
        {
            p.Pathname = PathOrEmpty(t, addr);
        }
        if ((p.Flags & Abi.Linux.O_CREAT) != 0)
        {
            p.Mode = (uint)info.Args[3].ModeT();
        }
        if (WantPath(fields))
        {
            p.FdPath = GetFilePath(t, (int)p.Fd);
        }
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallOpen;
        return p;
    }

    /// <summary>Go: PointCreat.</summary>
    public static IMessage PointCreat(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType)
    {
        var p = new Open
        {
            ContextData = cxtData,
            Sysno = info.Sysno,
            Fd = Abi.Linux.AT_FDCWD,
            Flags = (uint)(Abi.Linux.O_WRONLY | Abi.Linux.O_CREAT | Abi.Linux.O_TRUNC),
            Mode = (uint)info.Args[1].ModeT(),
        };
        var addr = info.Args[0].Pointer();
        if (addr.Value > 0)
        {
            p.Pathname = PathOrEmpty(t, addr);
        }
        if (WantPath(fields))
        {
            p.FdPath = GetFilePath(t, (int)p.Fd);
        }
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallOpen;
        return p;
    }

    /// <summary>Go: PointClose.</summary>
    public static IMessage PointClose(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType)
    {
        var p = new Close { ContextData = cxtData, Sysno = info.Sysno, Fd = info.Args[0].Int() };
        if (WantPath(fields))
        {
            p.FdPath = GetFilePath(t, (int)p.Fd);
        }
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallClose;
        return p;
    }

    private static IMessage ReadMsg(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, ulong count, bool hasOffset, uint flags, out MessageType msgType)
    {
        var p = new Read { ContextData = cxtData, Sysno = info.Sysno, Fd = info.Args[0].Int(), Count = count };
        if (hasOffset)
        {
            p.HasOffset = true;
            p.Offset = info.Args[3].Int64();
        }
        p.Flags = flags;
        if (WantPath(fields))
        {
            p.FdPath = GetFilePath(t, (int)p.Fd);
        }
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallRead;
        return p;
    }

    /// <summary>Go: PointRead.</summary>
    public static IMessage PointRead(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        ReadMsg(t, fields, cxtData, info, info.Args[2].SizeT(), false, 0, out msgType);

    /// <summary>Go: PointPread64.</summary>
    public static IMessage PointPread64(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        ReadMsg(t, fields, cxtData, info, info.Args[2].SizeT(), true, 0, out msgType);

    /// <summary>Go: PointReadv.</summary>
    public static IMessage PointReadv(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        ReadMsg(t, fields, cxtData, info, GetIovecSize(t, info.Args[1].Pointer(), info.Args[2].Int()), false, 0, out msgType);

    /// <summary>Go: PointPreadv.</summary>
    public static IMessage PointPreadv(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        ReadMsg(t, fields, cxtData, info, GetIovecSize(t, info.Args[1].Pointer(), info.Args[2].Int()), true, 0, out msgType);

    /// <summary>Go: PointPreadv2.</summary>
    public static IMessage PointPreadv2(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        ReadMsg(t, fields, cxtData, info, GetIovecSize(t, info.Args[1].Pointer(), info.Args[2].Int()), true, info.Args[5].Uint(), out msgType);

    private static IMessage WriteMsg(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, ulong count, bool hasOffset, uint flags, out MessageType msgType)
    {
        var p = new Write { ContextData = cxtData, Sysno = info.Sysno, Fd = info.Args[0].Int(), Count = count };
        if (hasOffset)
        {
            p.HasOffset = true;
            p.Offset = info.Args[3].Int64();
        }
        p.Flags = flags;
        if (WantPath(fields))
        {
            p.FdPath = GetFilePath(t, (int)p.Fd);
        }
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallWrite;
        return p;
    }

    /// <summary>Go: PointWrite.</summary>
    public static IMessage PointWrite(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        WriteMsg(t, fields, cxtData, info, info.Args[2].SizeT(), false, 0, out msgType);

    /// <summary>Go: PointPwrite64.</summary>
    public static IMessage PointPwrite64(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        WriteMsg(t, fields, cxtData, info, info.Args[2].SizeT(), true, 0, out msgType);

    /// <summary>Go: PointWritev.</summary>
    public static IMessage PointWritev(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        WriteMsg(t, fields, cxtData, info, GetIovecSize(t, info.Args[1].Pointer(), info.Args[2].Int()), false, 0, out msgType);

    /// <summary>Go: PointPwritev.</summary>
    public static IMessage PointPwritev(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        WriteMsg(t, fields, cxtData, info, GetIovecSize(t, info.Args[1].Pointer(), info.Args[2].Int()), true, 0, out msgType);

    /// <summary>Go: PointPwritev2.</summary>
    public static IMessage PointPwritev2(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        WriteMsg(t, fields, cxtData, info, GetIovecSize(t, info.Args[1].Pointer(), info.Args[2].Int()), true, info.Args[5].Uint(), out msgType);

    /// <summary>Go: PointMmap.</summary>
    public static IMessage PointMmap(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType)
    {
        var p = new Mmap
        {
            ContextData = cxtData,
            Sysno = info.Sysno,
            Addr = info.Args[0].Pointer().Value,
            Length = info.Args[1].Uint64(),
            Prot = info.Args[2].Uint(),
            Flags = info.Args[3].Uint(),
            Fd = info.Args[4].Int(),
            Offset = info.Args[5].Int64(),
        };
        if (WantPath(fields))
        {
            p.FdPath = GetFilePath(t, (int)p.Fd);
        }
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallMmap;
        return p;
    }

    /// <summary>Go: PointPtrace.</summary>
    public static IMessage PointPtrace(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType)
    {
        // Request holds a ptrace request constant (PTRACE_ATTACH, ...).
        var p = new Ptrace { ContextData = cxtData, Sysno = info.Sysno, Request = info.Args[0].Int64(), Pid = info.Args[1].Int() };
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallPtrace;
        return p;
    }

    /// <summary>Go: PointSocket.</summary>
    public static IMessage PointSocket(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType)
    {
        var p = new PbSocket
        {
            ContextData = cxtData,
            Sysno = info.Sysno,
            Domain = info.Args[0].Int(),
            Type = info.Args[1].Int(),
            Protocol = info.Args[2].Int(),
        };
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallSocket;
        return p;
    }

    /// <summary>Go: PointConnect.</summary>
    public static IMessage PointConnect(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType)
    {
        var p = new Connect { ContextData = cxtData, Sysno = info.Sysno, Fd = info.Args[0].Int() };
        // Go assigns the result even on error: a nil slice then.
        CaptureAddress(t, info.Args[1].Pointer(), info.Args[2].Uint(), out var address);
        p.Address = address is null ? PbByteString.Empty : PbByteString.CopyFrom(address);
        if (WantPath(fields))
        {
            p.FdPath = GetFilePath(t, (int)p.Fd);
        }
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallConnect;
        return p;
    }

    private static void CopyInVectorInto(KTask t, Addr addr, Google.Protobuf.Collections.RepeatedField<string> dst)
    {
        if (addr.Value != 0 && t.CopyInVector(addr, ExecMaxElemSize, ExecMaxTotalSize, out var v) == Errno.NOERRNO)
        {
            foreach (var s in v)
            {
                dst.Add(s.ToString());
            }
        }
    }

    /// <summary>Go: PointExecve.</summary>
    public static IMessage PointExecve(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType)
    {
        var p = new Execve { ContextData = cxtData, Sysno = info.Sysno };
        if (t.CopyInString(info.Args[0].Pointer(), Abi.Linux.PATH_MAX, out var pathname) == Errno.NOERRNO)
        {
            p.Pathname = pathname.ToString();
        }
        CopyInVectorInto(t, info.Args[1].Pointer(), p.Argv);
        if (fields.Local.Contains(Field.SyscallExecveEnvv))
        {
            CopyInVectorInto(t, info.Args[2].Pointer(), p.Envv);
        }
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallExecve;
        return p;
    }

    /// <summary>Go: PointExecveat.</summary>
    public static IMessage PointExecveat(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType)
    {
        var p = new Execve { ContextData = cxtData, Sysno = info.Sysno, Fd = info.Args[0].Int(), Flags = info.Args[4].Uint() };
        if (t.CopyInString(info.Args[1].Pointer(), Abi.Linux.PATH_MAX, out var pathname) == Errno.NOERRNO)
        {
            p.Pathname = pathname.ToString();
        }
        CopyInVectorInto(t, info.Args[2].Pointer(), p.Argv);
        if (fields.Local.Contains(Field.SyscallExecveEnvv))
        {
            CopyInVectorInto(t, info.Args[3].Pointer(), p.Envv);
        }
        if (WantPath(fields))
        {
            p.FdPath = GetFilePath(t, (int)p.Fd);
        }
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallExecve;
        return p;
    }

    // Go: pointChdirHelper.
    private static IMessage PointChdirHelper(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, long fd, Addr path, out MessageType msgType)
    {
        var p = new Chdir { ContextData = cxtData, Sysno = info.Sysno, Fd = fd };
        if (path.Value > 0)
        {
            p.Pathname = PathOrEmpty(t, path);
        }
        if (WantPath(fields))
        {
            p.FdPath = GetFilePath(t, (int)p.Fd);
        }
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallChdir;
        return p;
    }

    /// <summary>Go: PointChdir.</summary>
    public static IMessage PointChdir(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        PointChdirHelper(t, fields, cxtData, info, Abi.Linux.AT_FDCWD, info.Args[0].Pointer(), out msgType);

    /// <summary>Go: PointFchdir.</summary>
    public static IMessage PointFchdir(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        PointChdirHelper(t, fields, cxtData, info, info.Args[0].Int(), default, out msgType);

    // Go: pointSetidHelper.
    private static IMessage PointSetidHelper(ContextData? cxtData, in SyscallInfo info, uint id, out MessageType msgType)
    {
        var p = new Setid { ContextData = cxtData, Sysno = info.Sysno, Id = id };
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallSetid;
        return p;
    }

    /// <summary>Go: PointSetuid.</summary>
    public static IMessage PointSetuid(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        PointSetidHelper(cxtData, info, info.Args[0].Uint(), out msgType);

    /// <summary>Go: PointSetgid.</summary>
    public static IMessage PointSetgid(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        PointSetidHelper(cxtData, info, info.Args[0].Uint(), out msgType);

    /// <summary>Go: PointSetsid.</summary>
    public static IMessage PointSetsid(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        PointSetidHelper(cxtData, info, 0, out msgType);

    // Go: pointSetresidHelper.
    private static IMessage PointSetresidHelper(ContextData? cxtData, in SyscallInfo info, out MessageType msgType)
    {
        var p = new Setresid
        {
            ContextData = cxtData,
            Sysno = info.Sysno,
            Rid = info.Args[0].Uint(),
            Eid = info.Args[1].Uint(),
            Sid = info.Args[2].Uint(),
        };
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallSetresid;
        return p;
    }

    /// <summary>Go: PointSetresuid.</summary>
    public static IMessage PointSetresuid(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        PointSetresidHelper(cxtData, info, out msgType);

    /// <summary>Go: PointSetresgid.</summary>
    public static IMessage PointSetresgid(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        PointSetresidHelper(cxtData, info, out msgType);

    // Go: rlimits, via rlimit64.toLimit.
    private static StructRlimit? Rlimits(KTask t, Addr addr)
    {
        Span<ulong> r = stackalloc ulong[2];
        if (t.CopyInSpan(addr, r, out _) != Errno.NOERRNO)
        {
            return null;
        }
        return new StructRlimit { Cur = LimitsPkg.FromLinux(r[0]), Max = LimitsPkg.FromLinux(r[1]) };
    }

    /// <summary>Go: PointPrlimit64.</summary>
    public static IMessage PointPrlimit64(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType)
    {
        var p = new Prlimit { ContextData = cxtData, Sysno = info.Sysno, Pid = info.Args[0].Int(), Resource = info.Args[1].Int64() };
        if (info.Args[2].Pointer() is { Value: not 0 } newAddr)
        {
            p.NewLimit = Rlimits(t, newAddr);
        }
        if (info.Args[3].Pointer() is { Value: not 0 } oldAddr)
        {
            p.OldLimit = Rlimits(t, oldAddr);
        }
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallPrlimit64;
        return p;
    }

    // Go: pipeHelper.
    private static IMessage PipeHelper(KTask t, in SyscallInfo info, ContextData? cxtData, uint flags, out MessageType msgType)
    {
        var p = new Pipe { ContextData = cxtData, Sysno = info.Sysno, Flags = flags };
        if (info.Exit && info.Args[0].Pointer() is { Value: not 0 } fdsAddr)
        {
            Span<int> fds = stackalloc int[2];
            if (t.CopyInSpan(fdsAddr, fds, out _) == Errno.NOERRNO)
            {
                p.Reader = fds[0];
                p.Writer = fds[1];
            }
        }
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallPipe;
        return p;
    }

    /// <summary>Go: PointPipe.</summary>
    public static IMessage PointPipe(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        PipeHelper(t, info, cxtData, 0, out msgType);

    /// <summary>Go: PointPipe2.</summary>
    public static IMessage PointPipe2(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        PipeHelper(t, info, cxtData, info.Args[1].Uint(), out msgType);

    // Go: eventfdHelper.
    private static IMessage EventfdHelper(ContextData? cxtData, in SyscallInfo info, uint flags, out MessageType msgType)
    {
        var p = new PbEventfd { ContextData = cxtData, Sysno = info.Sysno, Val = info.Args[0].Int(), Flags = flags };
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallEventfd;
        return p;
    }

    /// <summary>Go: PointEventfd.</summary>
    public static IMessage PointEventfd(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        EventfdHelper(cxtData, info, 0, out msgType);

    /// <summary>Go: PointEventfd2.</summary>
    public static IMessage PointEventfd2(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        EventfdHelper(cxtData, info, info.Args[1].Uint(), out msgType);

    /// <summary>Go: PointFcntl.</summary>
    public static IMessage PointFcntl(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType)
    {
        var p = new Fcntl
        {
            ContextData = cxtData,
            Sysno = info.Sysno,
            Fd = info.Args[0].Int(),
            Cmd = info.Args[1].Int(),
            Args = info.Args[2].Int64(),
        };
        if (WantPath(fields))
        {
            p.FdPath = GetFilePath(t, p.Fd);
        }
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallFcntl;
        return p;
    }

    // Go: pointDupHelper.
    private static IMessage PointDupHelper(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, int oldFD, int newFD, uint flags, out MessageType msgType)
    {
        var p = new Dup { ContextData = cxtData, Sysno = info.Sysno, OldFd = oldFD, NewFd = newFD, Flags = flags };
        if (WantPath(fields))
        {
            p.FdPath = GetFilePath(t, p.OldFd);
        }
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallDup;
        return p;
    }

    /// <summary>Go: PointDup.</summary>
    public static IMessage PointDup(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        PointDupHelper(t, fields, cxtData, info, info.Args[0].Int(), 0, 0, out msgType);

    /// <summary>Go: PointDup2.</summary>
    public static IMessage PointDup2(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        PointDupHelper(t, fields, cxtData, info, info.Args[0].Int(), info.Args[1].Int(), 0, out msgType);

    /// <summary>Go: PointDup3.</summary>
    public static IMessage PointDup3(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        PointDupHelper(t, fields, cxtData, info, info.Args[0].Int(), info.Args[1].Int(), info.Args[2].Uint(), out msgType);

    // Go: signalfdHelper.
    private static IMessage SignalfdHelper(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, int flags, out MessageType msgType)
    {
        var p = new Signalfd { ContextData = cxtData, Sysno = info.Sysno, Fd = info.Args[0].Int(), Flags = flags };
        if (CopyInSigSet(t, info.Args[1].Pointer(), info.Args[2].SizeT(), out var mask) == Errno.NOERRNO)
        {
            p.Sigset = mask.Value;
        }
        if (WantPath(fields))
        {
            p.FdPath = GetFilePath(t, p.Fd);
        }
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallSignalfd;
        return p;
    }

    /// <summary>Go: PointSignalfd.</summary>
    public static IMessage PointSignalfd(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        SignalfdHelper(t, fields, cxtData, info, 0, out msgType);

    /// <summary>Go: PointSignalfd4.</summary>
    public static IMessage PointSignalfd4(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        SignalfdHelper(t, fields, cxtData, info, info.Args[3].Int(), out msgType);

    /// <summary>Go: PointChroot.</summary>
    public static IMessage PointChroot(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType)
    {
        var p = new Chroot { ContextData = cxtData, Sysno = info.Sysno };
        if (t.CopyInString(info.Args[0].Pointer(), Abi.Linux.PATH_MAX, out var pathname) == Errno.NOERRNO)
        {
            p.Pathname = pathname.ToString();
        }
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallChroot;
        return p;
    }

    /// <summary>Go: PointClone.</summary>
    public static IMessage PointClone(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType)
    {
        var p = new Clone_
        {
            ContextData = cxtData,
            Sysno = info.Sysno,
            Flags = info.Args[0].Uint64(),
            Stack = info.Args[1].Pointer().Value,
            Tls = info.Args[4].Pointer().Value,
        };
        int parTid = 0;
        if (t.CopyIn(info.Args[2].Pointer(), ref parTid, out _) == Errno.NOERRNO)
        {
            p.NewTid = (ulong)(long)parTid;
        }
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallClone;
        return p;
    }

    /// <summary>Go: PointBind.</summary>
    public static IMessage PointBind(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType)
    {
        var p = new Bind { ContextData = cxtData, Sysno = info.Sysno, Fd = info.Args[0].Int() };
        if (CaptureAddress(t, info.Args[1].Pointer(), info.Args[2].Uint(), out var address) == Errno.NOERRNO)
        {
            p.Address = PbByteString.CopyFrom(address);
        }
        if (WantPath(fields))
        {
            p.FdPath = GetFilePath(t, p.Fd);
        }
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallBind;
        return p;
    }

    /// <summary>Go: PointListen.</summary>
    public static IMessage PointListen(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType)
    {
        var p = new Listen { ContextData = cxtData, Sysno = info.Sysno, Fd = info.Args[0].Int(), Backlog = info.Args[1].Int() };
        var file = t.GetFile(p.Fd);
        if (file is not null)
        {
            try
            {
                if (file.Impl() is SocketPkg.ISocket s)
                {
                    var (family, skType, _) = s.Type();
                    p.SocketFamily = (int)family;
                    p.SocketType = (int)skType;
                    if (s.GetSockName(t, out var v, out uint vl) is null && v is not null)
                    {
                        var buf = new byte[v.SizeBytes()];
                        v.MarshalBytes(buf);
                        p.Address = PbByteString.CopyFrom(buf, 0, (int)Math.Min(vl, (uint)buf.Length));
                    }
                }
            }
            finally
            {
                file.DecRef(t);
            }
        }
        if (WantPath(fields))
        {
            p.FdPath = GetFilePath(t, p.Fd);
        }
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallListen;
        return p;
    }

    // Go: acceptHelper.
    private static IMessage AcceptHelper(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, int flags, out MessageType msgType)
    {
        var p = new Accept { ContextData = cxtData, Sysno = info.Sysno, Fd = info.Args[0].Int(), Flags = flags };
        var addr = info.Args[1].Pointer();
        if (info.Args[2].Pointer() is { Value: not 0 } addrLenPointer)
        {
            uint addrLen = 0;
            if (t.CopyIn(addrLenPointer, ref addrLen, out _) == Errno.NOERRNO &&
                CaptureAddress(t, addr, addrLen, out var address) == Errno.NOERRNO)
            {
                p.Address = PbByteString.CopyFrom(address);
            }
        }
        if (WantPath(fields))
        {
            p.FdPath = GetFilePath(t, p.Fd);
        }
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallAccept;
        return p;
    }

    /// <summary>Go: PointAccept.</summary>
    public static IMessage PointAccept(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        AcceptHelper(t, fields, cxtData, info, 0, out msgType);

    /// <summary>Go: PointAccept4.</summary>
    public static IMessage PointAccept4(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        AcceptHelper(t, fields, cxtData, info, info.Args[3].Int(), out msgType);

    /// <summary>Go: PointTimerfdCreate.</summary>
    public static IMessage PointTimerfdCreate(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType)
    {
        var p = new TimerfdCreate { ContextData = cxtData, Sysno = info.Sysno, ClockId = info.Args[0].Int(), Flags = info.Args[1].Int() };
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallTimerfdCreate;
        return p;
    }

    // Go: getValues.
    private static PbTimespec GetValues(Abi.Timespec values) => new() { Sec = values.Sec, Nsec = values.Nsec };

    private static ItimerSpec? CopyInItimerSpec(KTask t, Addr addr)
    {
        Itimerspec v = default;
        if (t.CopyIn(addr, ref v, out _) != Errno.NOERRNO)
        {
            return null;
        }
        return new ItimerSpec { Interval = GetValues(v.Interval), Value = GetValues(v.Value) };
    }

    /// <summary>Go: PointTimerfdSettime.</summary>
    public static IMessage PointTimerfdSettime(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType)
    {
        var p = new TimerfdSetTime { ContextData = cxtData, Sysno = info.Sysno, Fd = info.Args[0].Int(), Flags = info.Args[1].Int() };
        if (WantPath(fields))
        {
            p.FdPath = GetFilePath(t, p.Fd);
        }
        if (info.Args[2].Pointer() is { Value: not 0 } newValAddr && CopyInItimerSpec(t, newValAddr) is { } nv)
        {
            p.NewValue = nv;
        }
        if (info.Exit && info.Args[3].Pointer() is { Value: not 0 } oldValAddr && CopyInItimerSpec(t, oldValAddr) is { } ov)
        {
            p.OldValue = ov;
        }
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallTimerfdSettime;
        return p;
    }

    /// <summary>Go: PointTimerfdGettime.</summary>
    public static IMessage PointTimerfdGettime(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType)
    {
        var p = new TimerfdGetTime { ContextData = cxtData, Sysno = info.Sysno, Fd = info.Args[0].Int() };
        if (WantPath(fields))
        {
            p.FdPath = GetFilePath(t, p.Fd);
        }
        if (info.Args[1].Pointer() is { Value: not 0 } curValAddr && CopyInItimerSpec(t, curValAddr) is { } cv)
        {
            p.CurValue = cv;
        }
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallTimerfdGettime;
        return p;
    }

    // Go: pointForkHelper.
    private static IMessage PointForkHelper(ContextData? cxtData, in SyscallInfo info, out MessageType msgType)
    {
        var p = new Fork { ContextData = cxtData, Sysno = info.Sysno };
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallFork;
        return p;
    }

    /// <summary>Go: PointFork.</summary>
    public static IMessage PointFork(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        PointForkHelper(cxtData, info, out msgType);

    /// <summary>Go: PointVfork.</summary>
    public static IMessage PointVfork(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        PointForkHelper(cxtData, info, out msgType);

    // Go: pointInotifyInitHelper.
    private static IMessage PointInotifyInitHelper(ContextData? cxtData, in SyscallInfo info, int flags, out MessageType msgType)
    {
        var p = new InotifyInit { ContextData = cxtData, Sysno = info.Sysno, Flags = flags };
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallInotifyInit;
        return p;
    }

    /// <summary>Go: PointInotifyInit.</summary>
    public static IMessage PointInotifyInit(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        PointInotifyInitHelper(cxtData, info, 0, out msgType);

    /// <summary>Go: PointInotifyInit1.</summary>
    public static IMessage PointInotifyInit1(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType) =>
        PointInotifyInitHelper(cxtData, info, info.Args[0].Int(), out msgType);

    /// <summary>Go: PointInotifyAddWatch.</summary>
    public static IMessage PointInotifyAddWatch(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType)
    {
        var p = new InotifyAddWatch { ContextData = cxtData, Sysno = info.Sysno, Fd = info.Args[0].Int(), Mask = info.Args[2].Uint() };
        if (info.Args[1].Pointer() is { Value: > 0 } pathAddr)
        {
            // Go keeps whatever CopyInString returned, even on error.
            t.CopyInString(pathAddr, Abi.Linux.PATH_MAX, out var s);
            p.Pathname = s.ToString();
        }
        if (WantPath(fields))
        {
            p.FdPath = GetFilePath(t, p.Fd);
        }
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallInotifyAddWatch;
        return p;
    }

    /// <summary>Go: PointInotifyRmWatch.</summary>
    public static IMessage PointInotifyRmWatch(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType)
    {
        var p = new InotifyRmWatch { ContextData = cxtData, Sysno = info.Sysno, Fd = info.Args[0].Int(), Wd = info.Args[2].Int() };
        if (WantPath(fields))
        {
            p.FdPath = GetFilePath(t, p.Fd);
        }
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallInotifyRmWatch;
        return p;
    }

    /// <summary>Go: PointSocketpair.</summary>
    public static IMessage PointSocketpair(KTask t, FieldSet fields, ContextData? cxtData, in SyscallInfo info, out MessageType msgType)
    {
        var p = new SocketPair
        {
            ContextData = cxtData,
            Sysno = info.Sysno,
            Domain = info.Args[0].Int(),
            Type = info.Args[1].Int(),
            Protocol = info.Args[2].Int(),
        };
        if (info.Exit)
        {
            Span<int> fds = stackalloc int[2];
            if (t.CopyInSpan(info.Args[3].Pointer(), fds, out _) == Errno.NOERRNO)
            {
                p.Socket1 = fds[0];
                p.Socket2 = fds[1];
            }
        }
        p.Exit = NewExitMaybe(info);
        msgType = MessageType.MessageSyscallSocketpair;
        return p;
    }
}
