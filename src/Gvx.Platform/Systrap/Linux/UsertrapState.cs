// The usertrap.State seam of the Linux engine. Go's usertrap.State
// (pkg/sentry/platform/systrap/usertrap/usertrap_amd64.go) patches syscall
// sites through kernel.Task, which the port does not have yet, so the engine
// reaches it through IUsertrapState. TasklessUsertrapState follows Go's
// State for a context without a task: every call that needs one fails with
// "no task found" and changes nothing. RewindPC needs only the memory
// manager and is ported in full.

using System.Buffers.Binary;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Usermem;
using TaskContext = Gvx.IContext;
using UsertrapPkg = Gvx.Sentry.Platform.Systrap.Usertrap.Usertrap;

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>The state of the trap table of an address space (Go: usertrap.State).</summary>
public interface IUsertrapState
{
    /// <summary>Whether syscall patching is off.</summary>
    bool Disabled();

    /// <summary>Turns syscall patching off.</summary>
    void Disable();

    /// <summary>Replaces the syscall instruction before the IP with a function call. Null on success.</summary>
    Exception? PatchSyscall(TaskContext ctx, IArchContext ac, IMemoryManager mm);

    /// <summary>
    /// Handles a SIGILL on a patched site: returns UsertrapPkg.ErrFaultSyscall,
    /// UsertrapPkg.ErrFaultRestart (as exception messages), another error, or null.
    /// </summary>
    Exception? HandleFault(TaskContext ctx, IArchContext ac, IMemoryManager mm);

    /// <summary>Returns the call site when ip is a trampoline entry, else ip.</summary>
    Addr RewindPC(TaskContext ctx, Addr ip, IMemoryManager mm, out Exception? err);

    /// <summary>Reverts all patches and turns patching off.</summary>
    Exception? UnpatchSyscalls(TaskContext ctx, IMemoryManager mm);

    /// <summary>Locks the trap table for reading until PostFork.</summary>
    void PreFork();

    /// <summary>Unlocks the trap table.</summary>
    void PostFork();
}

/// <summary>The errors of usertrap.HandleFault.</summary>
public static class UsertrapErrors
{
    /// <summary>The stub thread must restart (Go: usertrap.ErrFaultRestart).</summary>
    public static readonly Exception ErrFaultRestart = new(UsertrapPkg.ErrFaultRestart);

    /// <summary>The fault is a system call (Go: usertrap.ErrFaultSyscall).</summary>
    public static readonly Exception ErrFaultSyscall = new(UsertrapPkg.ErrFaultSyscall);

    /// <summary>The context has no task (Go: fmt.Errorf("no task found")).</summary>
    public static readonly Exception ErrNoTask = new("no task found");
}

/// <summary>
/// Go's usertrap.State as it behaves without a kernel task. The kernel layer
/// replaces it through <see cref="SystrapPlatform.UsertrapFactory"/>.
/// </summary>
public sealed class TasklessUsertrapState(bool disabled) : IUsertrapState
{
    private Sync.RWMutex _mu;
    private bool _disabled = disabled;
    private uint _nextTrap;
    private ulong _tableAddr;

    public bool Disabled()
    {
        _mu.RLock();
        try
        {
            return _disabled;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    public void Disable()
    {
        _mu.Lock();
        _disabled = true;
        _mu.Unlock();
    }

    public Exception? PatchSyscall(TaskContext ctx, IArchContext ac, IMemoryManager mm) => UsertrapErrors.ErrNoTask;

    public Exception? HandleFault(TaskContext ctx, IArchContext ac, IMemoryManager mm) => UsertrapErrors.ErrNoTask;

    public Exception? UnpatchSyscalls(TaskContext ctx, IMemoryManager mm)
    {
        if (Disabled())
        {
            return null;
        }
        // Without a task no patch was ever applied through this state.
        Disable();
        return null;
    }

    public void PreFork() => _mu.RLock();

    public void PostFork() => _mu.RUnlock();

    public Addr RewindPC(TaskContext ctx, Addr ip, IMemoryManager mm, out Exception? err)
    {
        err = null;
        if (!UsertrapPkg.TrapTableAddrRange.Contains(ip))
        {
            return ip;
        }
        _mu.Lock();
        try
        {
            bool ok = LoadTableLocked(ctx, mm, out err);
            if (err is not null || !ok)
            {
                return ip;
            }
            if (ip.Value < _tableAddr)
            {
                return ip;
            }
            ulong offset = ip.Value - _tableAddr;
            if (offset % UsertrapPkg.TrapSize != 8)
            {
                return ip;
            }
            uint trap = (uint)(offset / UsertrapPkg.TrapSize);
            if (trap == 0 || trap >= _nextTrap || trap >= UsertrapPkg.TrapNR)
            {
                return ip;
            }
            ulong trapAddr = UsertrapPkg.TrapAddr(_tableAddr, trap);
            Span<byte> buf = stackalloc byte[UsertrapPkg.TrapSize];
            Errno e = mm.CopyIn(ctx, new Addr(trapAddr), buf, new IOOpts { IgnorePermissions = true }, out _);
            if (e != Errno.NOERRNO)
            {
                err = new LinuxErrorException(e);
                return ip;
            }
            if (BinaryPrimitives.ReadUInt64LittleEndian(buf) != trapAddr + 8)
            {
                return ip;
            }
            ulong retAddr = BinaryPrimitives.ReadUInt64LittleEndian(buf[UsertrapPkg.TrapRetAddrOffset..]);
            if (retAddr < UsertrapPkg.JmpInstLen)
            {
                return ip;
            }
            return new Addr(retAddr - UsertrapPkg.JmpInstLen);
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Reads the table header from mm (Go: loadTableLocked).</summary>
    private bool LoadTableLocked(TaskContext ctx, IMemoryManager mm, out Exception? err)
    {
        err = null;
        if (_nextTrap != 0)
        {
            return true;
        }
        if (mm.FindVMAByName(UsertrapPkg.TrapTableAddrRange, UsertrapPkg.TableVMAName, out Addr addr, out ulong off) != Errno.NOERRNO)
        {
            return false;
        }
        if (off != 0)
        {
            err = new InvalidOperationException("the usertrap vma has been overmounted");
            return false;
        }
        Span<byte> hdr = stackalloc byte[4];
        Errno e = mm.CopyIn(ctx, addr, hdr, default, out _);
        if (e != Errno.NOERRNO)
        {
            err = new LinuxErrorException(e);
            return false;
        }
        uint next = BinaryPrimitives.ReadUInt32LittleEndian(hdr);
        if (next == 0)
        {
            return false;
        }
        _tableAddr = addr.Value;
        _nextTrap = next;
        return true;
    }
}
