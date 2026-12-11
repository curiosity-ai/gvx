// Port of pkg/sentry/fsimpl/cgroup2fs/base_files.go and event.go.

using System.Buffers;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using AtomicUint64 = Gvx.AtomicBitops.Uint64;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KTask = Gvx.Sentry.Kernel.Task;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;
using VfsFns = Gvx.Sentry.Vfs.Vfs;
using static Gvx.Sentry.Fsimpl.Cgroup2fs.CgText;

namespace Gvx.Sentry.Fsimpl.Cgroup2fs;

/// <summary>A control file of a cgroup (Go: cgroupInterfaceFile).</summary>
internal sealed partial class CgroupInterfaceFile(CgroupNode c) : Kernfs.DynamicBytesFile
{
    internal CgroupNode SavedC => c;

    /// <inheritdoc/>
    public override bool Valid(IContext ctx, KDentry parent, ReadOnlySpan<byte> name) => !c.Deleted();

    /// <inheritdoc/>
    public override Errno SetStat(IContext ctx, VfsFilesystem fs, Credentials creds, SetStatOptions opts) => SetStatAttrs(ctx, fs, creds, opts);

    /// <inheritdoc/>
    public override Errno StatFS(IContext ctx, VfsFilesystem fs, out Statfs statfs)
    {
        statfs = VfsFns.GenericStatFS(Linux.CGROUP2_SUPER_MAGIC);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        Errno err = Data(ctx, out IDynamicBytesSource? data);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        CgroupNamespace? ns = KernelT.TaskFromContext(ctx)?.GetCgroupNamespace();
        var ifd = new InterfaceFD { Ns = ns };
        err = ifd.Init(rp.Mount(), d, data!, Locks(), opts.Flags, rp.Credentials());
        if (err != Errno.NOERRNO)
        {
            ns?.DecRef(ctx);
            return err;
        }
        fd = ifd.VFSFileDescription();
        return Errno.NOERRNO;
    }
}

/// <summary>
/// A control file description that remembers the cgroup namespace of the
/// opener, for nsdelegate checks (Go: interfaceFD).
/// </summary>
internal sealed partial class InterfaceFD : Kernfs.DynamicBytesFD
{
    public CgroupNamespace? Ns;

    /// <inheritdoc/>
    public override void Release(IContext ctx)
    {
        Ns?.DecRef(ctx);
        base.Release(ctx);
    }
}

/// <summary>Wraps a read-only source to fail once the cgroup or controller is gone (Go: cgroupSourceReadOnly).</summary>
internal sealed partial class CgroupSourceReadOnly(CgroupNode c, IController? ctrl, IDynamicBytesSource src) : IDynamicBytesSource
{
    internal (CgroupNode C, IController? Ctrl, IDynamicBytesSource Src) Saved => (c, ctrl, src);

    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        if (c.Deleted())
        {
            return Errno.ENODEV;
        }
        if (ctrl is not null && !ctrl.IsActive())
        {
            return Errno.ENODEV;
        }
        return src.Generate(ctx, buf);
    }
}

/// <summary>Wraps a writable source (Go: cgroupSourceWritable).</summary>
internal sealed partial class CgroupSourceWritable(CgroupNode c, IController? ctrl, IWritableDynamicBytesSource src, bool nsDelegatable) : IWritableDynamicBytesSource
{
    internal (CgroupNode C, IController? Ctrl, IWritableDynamicBytesSource Src, bool NsDelegatable) Saved => (c, ctrl, src, nsDelegatable);

    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        if (c.Deleted())
        {
            return Errno.ENODEV;
        }
        if (ctrl is not null && !ctrl.IsActive())
        {
            return Errno.ENODEV;
        }
        return src.Generate(ctx, buf);
    }

    public Errno Write(IContext ctx, FileDescription fd, IOSequence srcSeq, long offset, out long n)
    {
        n = 0;
        if (c.Deleted())
        {
            return Errno.ENODEV;
        }
        if (ctrl is not null && !ctrl.IsActive())
        {
            return Errno.ENODEV;
        }
        if (!nsDelegatable)
        {
            Errno err = c.CheckNSDelegateWrite(ctx, fd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        return src.Write(ctx, fd, srcSeq, offset, out n);
    }
}

/// <summary>cgroup.procs (Go: cgroupProcs).</summary>
internal sealed partial class CgroupProcs(CgroupNode c) : IWritableDynamicBytesSource
{
    internal CgroupNode SavedC => c;

    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        if (c.Deleted())
        {
            return Errno.ENODEV;
        }
        PIDNamespace? currPidns = KernelT.TaskFromContext(ctx)?.PIDNamespace() ?? KernelT.KernelFromContext(ctx)?.RootPIDNamespace();
        foreach (int pid in c.GetPIDsInNamespace(currPidns))
        {
            W(buf, $"{pid}\n");
        }
        return Errno.NOERRNO;
    }

    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        n = 0;
        if (c.Deleted())
        {
            return Errno.ENODEV;
        }
        Errno err = CopyAll(ctx, src, out byte[] data, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!ParseInt(Trim(data), 32, out long pid) || pid < 0)
        {
            return Errno.EINVAL;
        }
        CgroupNode? nsRoot = null;
        Credentials creds;
        if (fd is not null)
        {
            creds = fd.Credentials();
            if (fd.Impl() is InterfaceFD ifd && ifd.Ns is not null)
            {
                nsRoot = (CgroupNode)ifd.Ns.Root();
            }
        }
        else
        {
            creds = ctx.Value(Kernel.Auth.ContextID.CtxCredentials) as Credentials ?? Credentials.NewAnonymousCredentials();
        }
        err = c.AttachProcess(ctx, creds, nsRoot, (int)pid);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        n = src.NumBytes;
        return Errno.NOERRNO;
    }
}

/// <summary>cgroup.controllers (Go: cgroupControllers).</summary>
internal sealed partial class CgroupControllers(CgroupNode c) : IWritableDynamicBytesSource
{
    internal CgroupNode SavedC => c;

    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        if (c.Deleted())
        {
            return Errno.ENODEV;
        }
        var available = new List<string>();
        c.Fs.TreeMu.RLock();
        try
        {
            for (int ctl = 0; ctl < Cgroup2Consts.NumControllers; ctl++)
            {
                if (c.IsControllerAvailableLocked((Cgroup2Ctrl)ctl))
                {
                    available.Add(Xplat.CtrlTypeStr((Cgroup2Ctrl)ctl));
                }
            }
        }
        finally
        {
            c.Fs.TreeMu.RUnlock();
        }
        if (available.Count > 0)
        {
            W(buf, string.Join(" ", available) + "\n");
        }
        return Errno.NOERRNO;
    }

    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        n = 0;
        return Errno.EINVAL;
    }
}

/// <summary>cgroup.subtree_control (Go: cgroupSubtreeControl).</summary>
internal sealed partial class CgroupSubtreeControl(CgroupNode c) : IWritableDynamicBytesSource
{
    internal CgroupNode SavedC => c;

    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        var enabled = new List<string>();
        c.Fs.TreeMu.RLock();
        try
        {
            for (int ctl = 0; ctl < Cgroup2Consts.NumControllers; ctl++)
            {
                if (c.SubtreeCtrls[ctl])
                {
                    enabled.Add(Xplat.CtrlTypeStr((Cgroup2Ctrl)ctl));
                }
            }
        }
        finally
        {
            c.Fs.TreeMu.RUnlock();
        }
        if (enabled.Count > 0)
        {
            W(buf, string.Join(" ", enabled) + "\n");
        }
        return Errno.NOERRNO;
    }

    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        n = 0;
        if (c.Deleted())
        {
            return Errno.ENODEV;
        }
        Errno err = CopyAll(ctx, src, out byte[] data, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        string str = Trim(data);
        if (str == "")
        {
            n = src.NumBytes;
            return Errno.NOERRNO;
        }
        var enable = new List<Cgroup2Ctrl>();
        var disable = new List<Cgroup2Ctrl>();
        foreach (string ctrl in str.Split(' '))
        {
            if (ctrl == "")
            {
                continue;
            }
            if (System.Text.Encoding.UTF8.GetByteCount(ctrl) < 2)
            {
                return Errno.EINVAL;
            }
            char op = ctrl[0];
            if (op != '+' && op != '-')
            {
                return Errno.EINVAL;
            }
            if (!Xplat.TryCtrlName(ctrl[1..], out Cgroup2Ctrl cType))
            {
                return Errno.EINVAL;
            }
            (op == '+' ? enable : disable).Add(cType);
        }
        err = c.SetSubtreeControl(ctx, enable, disable);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        n = src.NumBytes;
        return Errno.NOERRNO;
    }
}

/// <summary>cgroup.stat (Go: cgroupStat).</summary>
internal sealed partial class CgroupStat(CgroupNode c) : IDynamicBytesSource
{
    internal CgroupNode SavedC => c;

    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        if (c.Deleted())
        {
            return Errno.ENODEV;
        }
        long descendants;
        c.Fs.TreeMu.RLock();
        c.Fs.TasksMu.RLock();
        try
        {
            descendants = c.NrDescendants.Load();
        }
        finally
        {
            c.Fs.TasksMu.RUnlock();
            c.Fs.TreeMu.RUnlock();
        }
        W(buf, $"nr_descendants {descendants}\nnr_dying_descendants 0\n");
        return Errno.NOERRNO;
    }
}

/// <summary>cgroup.type (Go: cgroupType).</summary>
internal sealed partial class CgroupType(CgroupNode c) : IDynamicBytesSource
{
    internal CgroupNode SavedC => c;

    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        if (c.Deleted())
        {
            return Errno.ENODEV;
        }
        W(buf, "domain\n");
        return Errno.NOERRNO;
    }
}

/// <summary>cgroup.max.descendants and cgroup.max.depth (Go: cgroupMaxDescendants, cgroupMaxDepth).</summary>
internal abstract class CgroupLimitFile(CgroupNode c) : IWritableDynamicBytesSource
{
    internal CgroupNode SavedC => c;

    protected abstract ref AtomicBitops.Int64 Field(CgroupNode c);

    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        if (c.Deleted())
        {
            return Errno.ENODEV;
        }
        long val = Field(c).Load();
        W(buf, val == CgroupNode.LimitMax ? "max\n" : $"{val}\n");
        return Errno.NOERRNO;
    }

    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        n = 0;
        if (c.Deleted())
        {
            return Errno.ENODEV;
        }
        Errno err = CopyAll(ctx, src, out byte[] data, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        string str = Trim(data);
        long val;
        if (str == "max")
        {
            val = CgroupNode.LimitMax;
        }
        else if (!ParseInt(str, 64, out val) || val < 0)
        {
            return Errno.EINVAL;
        }
        c.Fs.TreeMu.Lock();
        try
        {
            Field(c).Store(val);
        }
        finally
        {
            c.Fs.TreeMu.Unlock();
        }
        n = src.NumBytes;
        return Errno.NOERRNO;
    }
}

internal sealed partial class CgroupMaxDescendants(CgroupNode c) : CgroupLimitFile(c)
{
    protected override ref AtomicBitops.Int64 Field(CgroupNode c) => ref c.MaxDescendants;
}

internal sealed partial class CgroupMaxDepth(CgroupNode c) : CgroupLimitFile(c)
{
    protected override ref AtomicBitops.Int64 Field(CgroupNode c) => ref c.MaxDepth;
}

/// <summary>cgroup.kill (Go: cgroupKill).</summary>
internal sealed partial class CgroupKill(CgroupNode c) : IWritableDynamicBytesSource
{
    internal CgroupNode SavedC => c;

    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf) => c.Deleted() ? Errno.ENODEV : Errno.NOERRNO;

    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        n = 0;
        if (c.Deleted())
        {
            return Errno.ENODEV;
        }
        Errno err = CopyAll(ctx, src, out byte[] data, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!Atoi(Trim(data), out long val))
        {
            return Errno.EINVAL;
        }
        if (val != 1)
        {
            return Errno.ERANGE;
        }
        err = c.Kill(ctx);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        n = src.NumBytes;
        return Errno.NOERRNO;
    }
}

/// <summary>cgroup.freeze (Go: cgroupFreeze).</summary>
internal sealed partial class CgroupFreeze(CgroupNode c) : IWritableDynamicBytesSource
{
    internal CgroupNode SavedC => c;

    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        if (c.Deleted())
        {
            return Errno.ENODEV;
        }
        W(buf, c.FreezeRequestedForRead() ? "1\n" : "0\n");
        return Errno.NOERRNO;
    }

    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        n = 0;
        if (c.Deleted())
        {
            return Errno.ENODEV;
        }
        Errno err = CopyAll(ctx, src, out byte[] data, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!Atoi(Trim(data), out long val))
        {
            return Errno.EINVAL;
        }
        if (val != 0 && val != 1)
        {
            return Errno.ERANGE;
        }
        err = c.Freeze(ctx, val == 1);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        n = src.NumBytes;
        return Errno.NOERRNO;
    }
}

/// <summary>cgroup.events (Go: cgroupEvents).</summary>
internal sealed partial class CgroupEvents(CgroupNode c) : IDynamicBytesSource
{
    internal CgroupNode SavedC => c;

    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        if (c.Deleted())
        {
            return Errno.ENODEV;
        }
        int populated = c.Populated() ? 1 : 0;
        int frozen = c.Frozen() ? 1 : 0;
        W(buf, $"populated {populated}\nfrozen {frozen}\n");
        return Errno.NOERRNO;
    }
}

/// <summary>A pollable read-only event file (Go: eventFile).</summary>
public sealed partial class EventFile : Kernfs.DynamicBytesFile
{
    private readonly CgroupNode _c;
    internal readonly Queue NotifyQueue = new();
    internal AtomicUint64 EventSeq;

    internal EventFile(CgroupNode c)
    {
        _c = c;
        EventSeq.Store(1);
    }

    /// <inheritdoc/>
    public override bool Valid(IContext ctx, KDentry parent, ReadOnlySpan<byte> name) => !_c.Deleted();

    /// <inheritdoc/>
    public override Errno SetStat(IContext ctx, VfsFilesystem fs, Credentials creds, SetStatOptions opts) => SetStatAttrs(ctx, fs, creds, opts);

    /// <inheritdoc/>
    public override Errno StatFS(IContext ctx, VfsFilesystem fs, out Statfs statfs)
    {
        statfs = VfsFns.GenericStatFS(Linux.CGROUP2_SUPER_MAGIC);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        Errno err = Data(ctx, out IDynamicBytesSource? data);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var efd = new EventFD(this, data!);
        err = efd.Init(rp.Mount(), d, efd, Locks(), opts.Flags, rp.Credentials());
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fd = efd.VFSFileDescription();
        return Errno.NOERRNO;
    }

    /// <summary>Signals a change to pollers and inotify watchers.</summary>
    public void Notify(IContext ctx)
    {
        EventSeq.Add(1);
        NotifyQueue.Notify(EventMask.EventPri | EventMask.ReadableEvents);
        Watches().Notify(ctx, default, Linux.IN_MODIFY, 0, EventType.InodeEvent, false);
    }
}

/// <summary>A description of an event file (Go: eventFD).</summary>
internal sealed partial class EventFD(EventFile ep, IDynamicBytesSource data) : Kernfs.DynamicBytesFD, IDynamicBytesSource
{
    private AtomicUint64 _lastEventSeq;

    internal EventFile SavedEp => ep;

    internal IDynamicBytesSource SavedData => data;

    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        _lastEventSeq.Store(ep.EventSeq.Load());
        return data.Generate(ctx, buf);
    }

    /// <inheritdoc/>
    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.EBADF;
    }

    /// <inheritdoc/>
    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.EBADF;
    }

    /// <inheritdoc/>
    public override EventMask Readiness(EventMask mask)
    {
        EventMask ready = EventMask.ReadableEvents;
        if (_lastEventSeq.Load() < ep.EventSeq.Load())
        {
            ready |= EventMask.EventPri | EventMask.EventErr;
        }
        return ready & mask;
    }

    /// <inheritdoc/>
    public override Errno EventRegister(Entry e)
    {
        ep.NotifyQueue.EventRegister(e);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override void EventUnregister(Entry e) => ep.NotifyQueue.EventUnregister(e);
}
