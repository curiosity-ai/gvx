// Port of the State of pkg/sentry/platform/systrap/usertrap
// (usertrap_amd64.go, the addTrapLocked half of usertrap_amd64_unsafe.go, and
// rewriteSite of rewrite_xplat_amd64.go). The engine reaches it through
// IUsertrapState, and SystrapPlatform.UsertrapFactory creates it. The pure
// encodings live in Usertrap.cs.

using System.Buffers.Binary;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Memmap;
using Gvx.Usermem;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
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

/// <summary>The state of the trap table of an address space on amd64 (Go: usertrap.State).</summary>
public sealed class UsertrapState(bool disabled) : IUsertrapState
{
    // The original syscall and trap at a patched address (Go: syscallPatch).
    private readonly record struct SyscallPatch(uint Sysno, ulong TrapAddr);

    private Sync.RWMutex _mu;
    private uint _nextTrap;
    private ulong _tableAddr;
    private bool _disabled = disabled;

    // The original syscall and trap at each patched address, to revert patches
    // and to restart threads that fault on a site being unpatched.
    private readonly Dictionary<ulong, SyscallPatch> _patches = [];

    /// <inheritdoc/>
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

    /// <inheritdoc/>
    public void Disable()
    {
        _mu.Lock();
        _disabled = true;
        _mu.Unlock();
    }

    private ulong TrapAddr(uint trap) => UsertrapPkg.TrapAddr(_tableAddr, trap);

    // Allocates a trap entry (Go: newTrapLocked). _mu is held.
    private Exception? NewTrapLocked(TaskContext ctx, IMemoryManager mm, out ulong trapAddr)
    {
        trapAddr = 0;
        var task = KernelT.TaskFromContext(ctx);
        if (task is null)
        {
            return UsertrapErrors.ErrNoTask;
        }
        Span<byte> hdr = stackalloc byte[4];
        // _nextTrap is zero before the table is mapped, and after a fork or a
        // restore. The table header keeps it for the last two cases.
        if (_nextTrap == 0)
        {
            var ferr = mm.FindVMAByName(UsertrapPkg.TrapTableAddrRange, UsertrapPkg.TableVMAName, out Addr addr, out ulong off);
            if (off != 0)
            {
                return new InvalidOperationException("the usertrap vma has been overmounted");
            }
            if (ferr != Errno.NOERRNO)
            {
                // The table is not mapped yet.
                var range = UsertrapPkg.TrapTableAddrRange;
                addr = new Addr(new Addr((ulong)Rand.Int63n((long)(range.Length() - UsertrapPkg.TrapTableSize))).RoundDown().Value + range.Start.Value);
                Log.Debugf($"Map a usertrap vma at {addr.Value:x}");
                var lerr = LoadUsertrap(ctx, mm, addr);
                if (lerr is not null)
                {
                    return lerr;
                }
                // The first cell of the table holds the index of the next unused trap.
                _nextTrap = 1;
                _tableAddr = addr.Value;
            }
            else
            {
                var e = task.OwnCopyContext(default).CopyInBytes(addr, hdr, out _);
                if (e != Errno.NOERRNO)
                {
                    return new LinuxErrorException(e);
                }
                _nextTrap = BinaryPrimitives.ReadUInt32LittleEndian(hdr);
                _tableAddr = addr.Value;
            }
        }
        Log.Debugf($"Allocate a new trap: {_nextTrap}");
        if (_nextTrap >= UsertrapPkg.TrapNR)
        {
            Log.Warningf($"No space in the trap table");
            return new InvalidOperationException("no space in the trap table");
        }
        uint trap = _nextTrap++;
        // A trap must not cross a page boundary.
        ulong a = TrapAddr(trap);
        if (a / HostArch.PageSize != (a + UsertrapPkg.TrapSize) / HostArch.PageSize)
        {
            trap = _nextTrap++;
        }
        BinaryPrimitives.WriteUInt32LittleEndian(hdr, _nextTrap);
        var werr = task.OwnCopyContext(new IOOpts { IgnorePermissions = true }).CopyOutBytes(new Addr(_tableAddr), hdr, out _);
        if (werr != Errno.NOERRNO)
        {
            return new LinuxErrorException(werr);
        }
        trapAddr = TrapAddr(trap);
        return null;
    }

    // Maps the trap table at addr (Go: loadUsertrap).
    private static Exception? LoadUsertrap(TaskContext ctx, IMemoryManager mm, Addr addr)
    {
        var size = new Addr(UsertrapPkg.TrapTableSize).RoundUp(out _);
        var err = mm.MMap(ctx, new MMapOpts
        {
            // Force is set because addr is below MinUserAddress.
            Force = true,
            Unmap = true,
            Fixed = true,
            Addr = addr,
            Length = size.Value,
            Private = true,
            Name = UsertrapPkg.TableVMAName,
            MLockMode = MLockMode.MLockEager,
            // Threads may run trampoline code while another thread patches a
            // syscall and writes the table; a copy-on-write table would unmap
            // under them after a fork.
            EagerForkCopy = true,
            // Users must not tamper with the table.
            Sealed = true,
            Perms = new AccessType(true, false, true),
            MaxPerms = new AccessType(true, true, true),
        }, out _);
        return err == Errno.NOERRNO ? null : new LinuxErrorException(err);
    }

    // Writes a trampoline for sysno into a new trap (Go: addTrapLocked).
    private Exception? AddTrapLocked(TaskContext ctx, IArchContext ac, IMemoryManager mm, uint sysno, out ulong trapAddr)
    {
        var err = NewTrapLocked(ctx, mm, out trapAddr);
        if (err is not null)
        {
            return err;
        }
        byte[] trap = UsertrapPkg.BuildTrap(trapAddr, ac.IP(), sysno);
        var e = mm.CopyOut(ctx, new Addr(trapAddr), trap, new IOOpts { IgnorePermissions = true }, out _);
        return e == Errno.NOERRNO ? null : new LinuxErrorException(e);
    }

    /// <inheritdoc/>
    public Exception? PatchSyscall(TaskContext ctx, IArchContext ac, IMemoryManager mm)
    {
        var task = KernelT.TaskFromContext(ctx);
        if (task is null)
        {
            return UsertrapErrors.ErrNoTask;
        }
        // Patching is off when the application uses GS for itself.
        _mu.Lock();
        try
        {
            if (_disabled)
            {
                return null;
            }
            // Traced tasks are not patched: single-stepping and other debugger
            // features do not work with the syshandler routine. Recheck here
            // in case a tracer attached during switchToApp.
            if (task.Tracer() is not null)
            {
                return null;
            }
            ulong sysno = ac.SyscallNo();
            ulong patchAddr = ac.IP() - UsertrapPkg.JmpInstLen;
            Span<byte> prevCode = stackalloc byte[UsertrapPkg.JmpInstLen];
            var e = task.CopyInBytes(new Addr(patchAddr), prevCode, out _);
            if (e != Errno.NOERRNO)
            {
                return new LinuxErrorException(e);
            }
            // Another thread may have patched this syscall already.
            if (!prevCode.SequenceEqual(UsertrapPkg.OrigSyscallCode((uint)sysno)))
            {
                return null;
            }
            Log.Debugf($"Found the pattern at ip {patchAddr:x}:sysno {sysno}");
            var err = AddTrapLocked(ctx, ac, mm, (uint)sysno, out ulong trapAddr);
            if (trapAddr == 0 || err is not null)
            {
                Log.Warningf($"PERF: Failed to add a new trap: {err?.Message ?? "<nil>"}");
                return null;
            }
            // Replace "mov sysno, %eax; syscall" with "jmp trapAddr".
            byte[] newCode = UsertrapPkg.JumpCode((uint)trapAddr);
            Log.Debugf($"Apply the binary patch addr {patchAddr:x} trap addr {trapAddr:x}");
            // The patch is not atomic: the fault byte at the syscall makes a
            // racing thread fault, and HandleFault restarts it in the patch.
            byte[] prev = UsertrapPkg.OrigSyscallCode((uint)sysno);
            var rerr = RewriteSite(ctx, mm, patchAddr, cur => cur.SequenceEqual(prev), out bool applied,
                (UsertrapPkg.FaultInstOffset, [UsertrapPkg.FaultInst]),
                (1, newCode[1..]),
                (0, newCode[..1]));
            if (rerr is null && !applied)
            {
                Log.Debugf($"The code at {patchAddr:x} changed before the patch, skip it");
            }
            if (rerr is not null || !applied)
            {
                return rerr;
            }
            _patches[patchAddr] = new SyscallPatch((uint)sysno, trapAddr);
            return null;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    // Writes each step in order to the frames that back addr while unmap and
    // remap calls wait. When allow refuses the current bytes, nothing is
    // written and matched is false (Go: rewriteSite).
    private static Exception? RewriteSite(TaskContext ctx, IMemoryManager mm, ulong addr, Func<byte[], bool> allow, out bool matched,
        params (int Off, byte[] Data)[] writes)
    {
        bool ok = true;
        var e = mm.WithPinnedMappings(ctx, new Addr(addr), UsertrapPkg.JmpInstLen, ims =>
        {
            var current = new byte[UsertrapPkg.JmpInstLen];
            var err = BlockSeq.CopySeq(BlockSeq.Of(Block.FromSafeSlice(current)), ims, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (!allow(current))
            {
                ok = false;
                return Errno.NOERRNO;
            }
            foreach (var (off, data) in writes)
            {
                err = BlockSeq.CopySeq(ims.DropFirst(off), BlockSeq.Of(Block.FromSafeSlice(data)), out _);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            return Errno.NOERRNO;
        });
        matched = ok;
        return e == Errno.NOERRNO ? null : new LinuxErrorException(e);
    }

    // Reads the table address and next trap from mm. False means no syscall
    // was ever patched in this address space (Go: loadTableLocked).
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

    // Adds the patches that the trap table records but _patches lacks. A
    // forked or restored address space inherits the patched code and the
    // table with an empty map (Go: recoverPatchesLocked).
    private Exception? RecoverPatchesLocked(TaskContext ctx, IMemoryManager mm)
    {
        bool ok = LoadTableLocked(ctx, mm, out var err);
        if (err is not null || !ok)
        {
            return err;
        }
        var opts = new IOOpts { IgnorePermissions = true };
        uint nextTrap = Math.Min(_nextTrap, (uint)UsertrapPkg.TrapNR);
        var tableBuf = new byte[nextTrap * UsertrapPkg.TrapSize];
        var e = mm.CopyIn(ctx, new Addr(_tableAddr), tableBuf, opts, out _);
        if (e != Errno.NOERRNO)
        {
            return new LinuxErrorException(e);
        }
        Span<byte> code = stackalloc byte[UsertrapPkg.JmpInstLen];
        // The first entry is the table header.
        for (uint trap = 1; trap < nextTrap; trap++)
        {
            ulong trapAddr = TrapAddr(trap);
            var trapBuf = tableBuf.AsSpan((int)(trap * UsertrapPkg.TrapSize), UsertrapPkg.TrapSize);
            // The first eight bytes of each trap point to its ninth byte;
            // traps skipped at a page boundary do not.
            if (BinaryPrimitives.ReadUInt64LittleEndian(trapBuf) != trapAddr + 8)
            {
                continue;
            }
            ulong retAddr = BinaryPrimitives.ReadUInt64LittleEndian(trapBuf[UsertrapPkg.TrapRetAddrOffset..]);
            if (retAddr < UsertrapPkg.JmpInstLen)
            {
                continue;
            }
            ulong patchAddr = retAddr - UsertrapPkg.JmpInstLen;
            if (_patches.ContainsKey(patchAddr))
            {
                continue;
            }
            e = mm.CopyIn(ctx, new Addr(patchAddr), code, opts, out _);
            if (e != Errno.NOERRNO)
            {
                Log.Debugf($"Skipping unreadable syscall patch at {patchAddr:x}: {e.Message()}");
                continue;
            }
            if (!UsertrapPkg.IsPatchedWith(code, trapAddr))
            {
                continue;
            }
            uint sysno = BinaryPrimitives.ReadUInt32LittleEndian(trapBuf[UsertrapPkg.TrapSysnoOffset..]);
            Log.Debugf($"Recovered binary patch addr {patchAddr:x} trap addr {trapAddr:x} (sysno {sysno})");
            _patches[patchAddr] = new SyscallPatch(sysno, trapAddr);
        }
        return null;
    }

    /// <inheritdoc/>
    public Exception? UnpatchSyscalls(TaskContext ctx, IMemoryManager mm)
    {
        if (Disabled())
        {
            return null;
        }
        _mu.Lock();
        try
        {
            if (_disabled)
            {
                return null;
            }
            // Patches applied before a fork or restore are only in the table.
            var err = RecoverPatchesLocked(ctx, mm);
            if (err is not null)
            {
                return err;
            }
            if (_patches.Count == 0)
            {
                _disabled = true;
                return null;
            }
            var opts = new IOOpts { IgnorePermissions = true };
            var code = new byte[UsertrapPkg.JmpInstLen];
            foreach (var (patchAddr, patch) in _patches)
            {
                var e = mm.CopyIn(ctx, new Addr(patchAddr), code, opts, out _);
                if (e != Errno.NOERRNO)
                {
                    Log.Debugf($"Skipping unreadable syscall patch at {patchAddr:x}: {e.Message()}");
                    continue;
                }
                // The application may have reused a former patch site.
                if (!UsertrapPkg.IsPatchedWith(code, patch.TrapAddr))
                {
                    continue;
                }
                byte[] origCode = UsertrapPkg.OrigSyscallCode(patch.Sysno);
                Log.Debugf($"Reverting binary patch addr {patchAddr:x} (sysno {patch.Sysno})");
                // The fault byte at offset 0 makes a racing thread fault, and
                // HandleFault restarts it in the original code.
                ulong trapAddr = patch.TrapAddr;
                var uerr = RewriteSite(ctx, mm, patchAddr, cur => UsertrapPkg.IsPatchedWith(cur, trapAddr), out _,
                    (0, [UsertrapPkg.FaultInst]),
                    (1, origCode[1..]),
                    (0, origCode[..1]));
                if (uerr is not null)
                {
                    // The application may have changed the site after the check.
                    var re = mm.CopyIn(ctx, new Addr(patchAddr), code, opts, out _);
                    if (re != Errno.NOERRNO)
                    {
                        Log.Debugf($"Skipping unreadable syscall patch at {patchAddr:x}: {re.Message()}");
                        continue;
                    }
                    if (!UsertrapPkg.IsPatchedWith(code, patch.TrapAddr))
                    {
                        continue;
                    }
                    Log.Warningf($"Failed to unpatch syscall at {patchAddr:x} (sysno {patch.Sysno}): {uerr.Message}");
                    return uerr;
                }
            }
            // Disable only once every patch is reverted.
            _disabled = true;
            return null;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <inheritdoc/>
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
            ulong trapAddr = TrapAddr(trap);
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
            // A tracer may have placed a breakpoint at the restored call site.
            return new Addr(retAddr - UsertrapPkg.JmpInstLen);
        }
        finally
        {
            _mu.Unlock();
        }
    }

    // Whether a former patch site holds the restored instructions, allowing
    // debugger breakpoints at either instruction (Go: isRestoredLocked).
    private bool IsRestoredLocked(KTask task, ulong patchAddr)
    {
        if (!_patches.TryGetValue(patchAddr, out var patch))
        {
            return false;
        }
        Span<byte> code = stackalloc byte[UsertrapPkg.JmpInstLen];
        if (task.CopyInBytes(new Addr(patchAddr), code, out _) != Errno.NOERRNO)
        {
            return false;
        }
        byte[] origCode = UsertrapPkg.OrigSyscallCode(patch.Sysno);
        foreach (int offset in (ReadOnlySpan<int>)[0, UsertrapPkg.FaultInstOffset])
        {
            if (code[offset] == Amd64Context.TrapInstruction[0])
            {
                code[offset] = origCode[offset];
            }
        }
        return code.SequenceEqual(origCode);
    }

    /// <inheritdoc/>
    /// <remarks>
    /// A syscall becomes one jmp instruction, so a thread can run the first
    /// original instruction, lose a race with the patch, and run into the
    /// fault byte that the patch put at the syscall. Unpatching puts the fault
    /// byte at offset 0. HandleFault restarts such threads. It never clears
    /// the patch map, but restarts only while the original instructions are
    /// still in place, since the application can reuse the memory.
    /// </remarks>
    public Exception? HandleFault(TaskContext ctx, IArchContext ac, IMemoryManager mm)
    {
        var task = KernelT.TaskFromContext(ctx);
        if (task is null)
        {
            return UsertrapErrors.ErrNoTask;
        }
        var ac64 = (Amd64Context)ac;
        _mu.RLock();
        try
        {
            ref var regs = ref ac64.StateData().Regs;
            if (_disabled)
            {
                // A fault at offset 0 during unpatching restarts the syscall.
                if (IsRestoredLocked(task, ac.IP()))
                {
                    return UsertrapErrors.ErrFaultRestart;
                }
                // So does a fault at offset 5 from an incomplete patch that
                // an unpatch replaced.
                if (ac.IP() >= UsertrapPkg.FaultInstOffset)
                {
                    ulong patchAddr = ac.IP() - UsertrapPkg.FaultInstOffset;
                    if (IsRestoredLocked(task, patchAddr))
                    {
                        if (regs.Rax == Amd64Context.RestartSyscallNr)
                        {
                            regs.Orig_rax = regs.Rax;
                            regs.Rip += Amd64Context.SyscallWidth;
                            return UsertrapErrors.ErrFaultSyscall;
                        }
                        ac.SetIP(patchAddr);
                        return UsertrapErrors.ErrFaultRestart;
                    }
                }
                return null;
            }
            if (ac.IP() < UsertrapPkg.FaultInstOffset)
            {
                return null;
            }
            Span<byte> code = stackalloc byte[UsertrapPkg.JmpInstLen];
            ulong ip = ac.IP() - UsertrapPkg.FaultInstOffset;
            var e = task.CopyInBytes(new Addr(ip), code, out _);
            if (e != Errno.NOERRNO)
            {
                return new LinuxErrorException(e);
            }
            if (!code[..UsertrapPkg.JmpInstOpcodeLen].SequenceEqual(UsertrapPkg.JmpInst[..UsertrapPkg.JmpInstOpcodeLen]))
            {
                return null;
            }
            if (code[UsertrapPkg.FaultInstOffset] != UsertrapPkg.FaultInst)
            {
                return null;
            }
            if (regs.Rax == Amd64Context.RestartSyscallNr)
            {
                // The Sentry restarts an interrupted syscall through
                // restart_syscall: it sets RAX and moves RIP back over the
                // syscall instruction. The patch race cannot produce this RAX,
                // since neither of the first two bytes matches jmpInst.
                regs.Orig_rax = regs.Rax;
                regs.Rip += Amd64Context.SyscallWidth;
                return UsertrapErrors.ErrFaultSyscall;
            }
            ac.SetIP(ip);
            return UsertrapErrors.ErrFaultRestart;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <inheritdoc/>
    public void PreFork() => _mu.RLock();

    /// <inheritdoc/>
    public void PostFork() => _mu.RUnlock();
}
