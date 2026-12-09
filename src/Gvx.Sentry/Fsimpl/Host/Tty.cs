// Port of pkg/sentry/fsimpl/host/tty.go: a host fd that wraps a terminal.

using System.Buffers.Binary;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using Marshaller = Gvx.Marshalling.Marshaller;
using SyscallArguments = Gvx.Sentry.Arch.SyscallArguments;
using UnimplPkg = Gvx.Sentry.Unimpl.Unimpl;

namespace Gvx.Sentry.Fsimpl.Host;

/// <summary>A file description of a host terminal (Go TTYFileDescription).</summary>
public sealed partial class TTYFileDescription : HostFileDescription
{
    internal TTYFileDescription(HostInode inode)
        : base(inode)
    {
    }

    /// <summary>Drops the inode reference taken by OpenTTY.</summary>
    public override void Release(IContext ctx) => Inode.DecRef(ctx);

    /// <summary>The kernel TTY.</summary>
    public TTY TTY() => Inode.Tty!;

    /// <summary>The file description in the VFS.</summary>
    public FileDescription VFSFileDescription() => Vfsfd;

    /// <summary>Sets the node that exposes the TTY, replacing any previous one without removing it (Go SetTTYNode).</summary>
    public void SetTTYNode(ITTYNode? node) => Inode.SetTTYNode(node);

    /// <summary>The thread group the TTY controls.</summary>
    public ThreadGroup? ThreadGroup() => Inode.Tty!.ThreadGroup();

    /// <summary>Background process groups get EIO or SIGTTIN (n_tty_read via tty_check_change).</summary>
    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        Errno err = TTY().CheckChange(ctx, new Signal(Linux.SIGTTIN));
        if (err != Errno.NOERRNO)
        {
            n = 0;
            return err;
        }
        return base.PRead(ctx, dst, offset, opts, out n);
    }

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        Errno err = TTY().CheckChange(ctx, new Signal(Linux.SIGTTIN));
        if (err != Errno.NOERRNO)
        {
            n = 0;
            return err;
        }
        return base.Read(ctx, dst, opts, out n);
    }

    /// <summary>With TOSTOP, background writes get SIGTTOU (n_tty_write).</summary>
    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        lock (Inode.TermiosMu)
        {
            if (Inode.Termios.LEnabled(Linux.TOSTOP))
            {
                Errno err = TTY().CheckChange(ctx, new Signal(Linux.SIGTTOU));
                if (err != Errno.NOERRNO)
                {
                    n = 0;
                    return err;
                }
            }
            return base.PWrite(ctx, src, offset, opts, out n);
        }
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        lock (Inode.TermiosMu)
        {
            if (Inode.Termios.LEnabled(Linux.TOSTOP))
            {
                Errno err = TTY().CheckChange(ctx, new Signal(Linux.SIGTTOU));
                if (err != Errno.NOERRNO)
                {
                    n = 0;
                    return err;
                }
            }
            return base.Write(ctx, src, opts, out n);
        }
    }

    public override Errno Ioctl(IContext ctx, IIO io, ulong sysno, in SyscallArguments args, out ulong result)
    {
        result = 0;
        var task = KernelT.TaskFromContext(ctx);
        if (task is null)
        {
            return Errno.ENOTTY;
        }
        // args[0] is ignored; this is the real fd.
        int fd = Inode.HostFD;
        ulong ioctl = args[1].Value;
        switch (ioctl)
        {
            case Linux.FIONREAD:
                {
                    Errno err = HostSys.IoctlFionread(fd, out uint v);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    Span<byte> buf = stackalloc byte[4];
                    BinaryPrimitives.WriteUInt32LittleEndian(buf, v);
                    return io.CopyOut(ctx, args[2].Pointer(), buf, default, out _);
                }
            case Linux.TCGETS:
                {
                    Termios t = default;
                    Errno err = HostSys.Ioctl(fd, Linux.TCGETS, ref t);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    return Marshaller.CopyOut(task, args[2].Pointer(), in t);
                }
            case Linux.TCGETS2:
                {
                    KernelTermios t = default;
                    Errno err = HostSys.Ioctl(fd, Linux.TCGETS2, ref t);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    return Marshaller.CopyOut(task, args[2].Pointer(), in t);
                }
            case Linux.TCSETS:
            case Linux.TCSETSW:
            case Linux.TCSETSF:
                lock (Inode.TermiosMu)
                {
                    Errno err = Inode.Tty!.CheckChange(ctx, new Signal(Linux.SIGTTOU));
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    err = Marshaller.CopyIn(task, args[2].Pointer(), out Termios t);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    err = HostSys.Ioctl(fd, ioctl, ref t);
                    if (err == Errno.NOERRNO)
                    {
                        Inode.Termios.FromTermios(in t);
                    }
                    return err;
                }
            case Linux.TCSETS2:
            case Linux.TCSETSW2:
            case Linux.TCSETSF2:
                lock (Inode.TermiosMu)
                {
                    Errno err = Inode.Tty!.CheckChange(ctx, new Signal(Linux.SIGTTOU));
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    err = Marshaller.CopyIn(task, args[2].Pointer(), out KernelTermios t);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    err = HostSys.Ioctl(fd, ioctl, ref t);
                    if (err == Errno.NOERRNO)
                    {
                        Inode.Termios = t;
                    }
                    return err;
                }
            case Linux.TIOCGPGRP:
                {
                    // tcgetpgrp: the foreground group in the caller's PID namespace.
                    var pidns = KernelT.PIDNamespaceFromContext(ctx);
                    if (pidns is null)
                    {
                        return Errno.ENOTTY;
                    }
                    var tg = ThreadGroup();
                    if (tg is null)
                    {
                        return Errno.ENOTTY;
                    }
                    Errno err = tg.ForegroundProcessGroup(TTY(), out ProcessGroup? fgpg);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    int pgID = fgpg is null ? 0 : pidns.IDOfProcessGroup(fgpg).Value;
                    return Marshaller.CopyOut(task, args[2].Pointer(), in pgID);
                }
            case Linux.TIOCSPGRP:
                {
                    // tcsetpgrp.
                    Errno err = Marshaller.CopyIn(task, args[2].Pointer(), out int pgIDP);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    var tg = ThreadGroup();
                    if (tg is null)
                    {
                        return Errno.ENOTTY;
                    }
                    return tg.SetForegroundProcessGroupID(ctx, TTY(), new ProcessGroupID(pgIDP));
                }
            case Linux.TIOCGSID:
                {
                    // tcgetsid: the TTY must be the caller's controlling terminal.
                    Errno err = task.ThreadGroup().SessionID(TTY(), true, out SessionID sid);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    int sidP = sid.Value;
                    return Marshaller.CopyOut(task, args[2].Pointer(), in sidP);
                }
            case Linux.TIOCGWINSZ:
                {
                    Winsize w = default;
                    Errno err = HostSys.Ioctl(fd, Linux.TIOCGWINSZ, ref w);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    return Marshaller.CopyOut(task, args[2].Pointer(), in w);
                }
            case Linux.TIOCSWINSZ:
                {
                    // Any process group, background ones too, may set the size.
                    Errno err = Marshaller.CopyIn(task, args[2].Pointer(), out Winsize winsize);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    Winsize oldSize = default;
                    err = HostSys.Ioctl(fd, Linux.TIOCGWINSZ, ref oldSize);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    err = HostSys.Ioctl(fd, Linux.TIOCSWINSZ, ref winsize);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    if (oldSize.Row != winsize.Row || oldSize.Col != winsize.Col || oldSize.Xpixel != winsize.Xpixel || oldSize.Ypixel != winsize.Ypixel)
                    {
                        TTY().SignalForegroundProcessGroup(Signals.SignalInfoPriv(new Signal(Linux.SIGWINCH)));
                    }
                    return Errno.NOERRNO;
                }
            case Linux.TIOCSCTTY:
                return task.ThreadGroup().SetControllingTTY(ctx, TTY(), args[2].Int() == 1, Vfsfd.IsReadable());
            case Linux.TIOCNOTTY:
                return task.ThreadGroup().ReleaseControllingTTY(ctx, TTY());
            case Linux.TIOCSETD:
            case Linux.TIOCSBRK:
            case Linux.TIOCCBRK:
            case Linux.TCSBRK:
            case Linux.TCSBRKP:
            case Linux.TIOCSTI:
            case Linux.TIOCCONS:
            case Linux.FIONBIO:
            case Linux.TIOCEXCL:
            case Linux.TIOCNXCL:
            case Linux.TIOCGEXCL:
            case Linux.TIOCGETD:
            case Linux.TIOCVHANGUP:
            case Linux.TIOCGDEV:
            case Linux.TIOCMGET:
            case Linux.TIOCMSET:
            case Linux.TIOCMBIC:
            case Linux.TIOCMBIS:
            case Linux.TIOCGICOUNT:
            case Linux.TCFLSH:
            case Linux.TIOCSSERIAL:
            case Linux.TIOCGPTPEER:
                UnimplPkg.EmitUnimplementedEvent(ctx, sysno);
                return Errno.ENOTTY;
            default:
                return Errno.ENOTTY;
        }
    }
}
