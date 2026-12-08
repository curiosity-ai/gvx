// Port of pkg/sentry/kernel/tty.go: the relationship between a thread group
// and its controlling terminal.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Vfs;
using AtomicUint32 = Gvx.AtomicBitops.Uint32;
using Lock = System.Threading.Lock;

namespace Gvx.Sentry.Kernel;

/// <summary>
/// Operations on a terminal (Go TTYOperations). It is a small subset of
/// Linux's struct tty_operations.
/// </summary>
public interface ITTYOperations
{
    /// <summary>Opens the terminal.</summary>
    Errno OpenTTY(IContext ctx, Mount mnt, Dentry vfsd, OpenOptions opts, out FileDescription? fd);

    /// <summary>Takes a reference.</summary>
    void IncRef();

    /// <summary>Drops a reference taken by IncRef.</summary>
    void DecRef(IContext ctx);
}

/// <summary>
/// The relationship between a thread group and its controlling terminal
/// (Go TTY).
/// </summary>
public sealed partial class TTY(uint index, ITTYOperations ops)
{
    /// <summary>The terminal operations. Immutable.</summary>
    public ITTYOperations Operations { get; } = ops;

    private readonly uint _index = index;
    private AtomicUint32 _devID;

    // Lock order: Mu, then TaskSet.Mu, then SignalHandlers.Mu.
    internal readonly Lock Mu = new();

    // The controlling thread group. Protected by Mu.
    internal ThreadGroup? Tg;

    /// <summary>Returns a new TTY (Go NewTTY).</summary>
    public static TTY NewTTY(uint index, ITTYOperations ops) => new(index, ops);

    /// <summary>The terminal index.</summary>
    public uint Index() => _index;

    /// <summary>The device number as linux.MakeDeviceID encodes it, or 0.</summary>
    public uint DeviceID() => _devID.Load();

    /// <summary>Sets the device number.</summary>
    public void SetDeviceID(ushort major, uint minor) => _devID.Store(Linux.MakeDeviceID(major, minor));

    /// <summary>Opens the terminal through its operations.</summary>
    public Errno OpenTTY(IContext ctx, Mount mnt, Dentry vfsd, OpenOptions opts, out FileDescription? fd) =>
        Operations.OpenTTY(ctx, mnt, vfsd, opts, out fd);

    /// <summary>Takes a reference on the operations.</summary>
    public void IncRef() => Operations.IncRef();

    /// <summary>Drops a reference on the operations.</summary>
    public void DecRef(IContext ctx) => Operations.DecRef(ctx);

    /// <summary>The thread group this TTY is the controlling terminal of.</summary>
    public ThreadGroup? ThreadGroup()
    {
        lock (Mu)
        {
            return Tg;
        }
    }

    /// <summary>Sends info to the foreground process group of the TTY.</summary>
    public void SignalForegroundProcessGroup(in SignalInfo info)
    {
        lock (Mu)
        {
            var tg = Tg;
            if (tg is null)
            {
                // Not a controlling terminal: opened with O_NOCTTY, or
                // SetControllingTTY refused it. Nothing to signal.
                return;
            }
            ProcessGroup? fg;
            tg.Pidns.Owner.Mu.Lock();
            try
            {
                fg = tg.ProcessGroupField!.SessionField.Foreground;
            }
            finally
            {
                tg.Pidns.Owner.Mu.Unlock();
            }
            if (fg is null)
            {
                return;
            }
            Errno err = fg.SendSignal(info);
            if (err != Errno.NOERRNO)
            {
                WarnSignal(fg, err);
            }
        }
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static void WarnSignal(ProcessGroup fg, Errno err) =>
        Log.Warningf($"failed to signal foreground process group (pgid={fg.Id.Value}): {err}");

    /// <summary>
    /// Checks that the calling task may read, write, or change the state of
    /// the TTY (Go CheckChange; Linux tty_check_change).
    /// </summary>
    public Errno CheckChange(IContext ctx, Signal sig)
    {
        var task = Kernel.TaskFromContext(ctx);
        if (task is null)
        {
            // Linux has no analog; tty_check_change is permissive, so allow.
            return Errno.NOERRNO;
        }
        var tg = task.ThreadGroup();
        var pg = tg.ProcessGroup();
        var ttyTG = ThreadGroup();

        // A task of another session may change the TTY, as in Linux.
        if (ttyTG is null || tg.Session() != ttyTG.Session())
        {
            return Errno.NOERRNO;
        }

        // The foreground process group may change it.
        ttyTG.ForegroundProcessGroup(this, out var fgpg);
        if (pg == fgpg)
        {
            return Errno.NOERRNO;
        }

        // A blocked or ignored signal: reads fail, writes are allowed.
        if ((task.SignalMask().Value & Linux.SignalSetOf(sig).Value) != 0 || tg.SignalHandlers().IsIgnored(sig))
        {
            return sig.Value == Linux.SIGTTIN ? Errno.EIO : Errno.NOERRNO;
        }

        if (pg!.IsOrphan())
        {
            return Errno.EIO;
        }

        // Signal the process group and restart. Linux ignores the result of
        // kill_pgrp().
        _ = pg.SendSignal(Signals.SignalInfoPriv(sig));
        return Errno.ERESTARTSYS;
    }

    /// <summary>
    /// Releases the controlling terminal and sends SIGHUP and SIGCONT to the
    /// foreground process group. The pty master calls it on the replica when
    /// it closes (Linux pty_close calling tty_vhangup).
    /// </summary>
    public void Hangup(IContext ctx)
    {
        ThreadGroup? tg;
        lock (Mu)
        {
            tg = Tg;
        }
        if (tg is null)
        {
            return;
        }
        _ = tg.ReleaseControllingTTY(ctx, this);
    }
}
