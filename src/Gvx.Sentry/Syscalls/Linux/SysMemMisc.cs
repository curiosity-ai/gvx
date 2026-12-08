// Port of pkg/sentry/syscalls/linux/sys_membarrier.go, sys_mempolicy.go,
// sys_syslog.go, and sys_syslog_xplat.go.

using System.Buffers.Binary;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Waiter;
using static Gvx.Abi.Linux;
using KTask = Gvx.Sentry.Kernel.Task;
using KernelLogT = Gvx.Sentry.Kernel.KernelLog;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    // sys_membarrier.go.

    // Go: Task.RSeqAvailable (kernel/rseq.go). The kernel port has no
    // UseHostCores, so only platform CPU numbers count.
    private static bool RSeqAvailable(KTask t)
    {
        var p = t.Kernel().Platform;
        return p.HasCPUNumbers() && p.DetectsCPUPreemption();
    }

    private static Errno PlatformErrno(Exception? e) => e switch
    {
        null => Errno.NOERRNO,
        LinuxErrorException le => le.Errno,
        _ => throw e,
    };

    /// <summary>membarrier(2).</summary>
    public static Errno Membarrier(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int cmd = args[0].Int();
        uint flags = args[1].Uint();
        int cpu = args[2].Int();
        var platform = t.Kernel().Platform;
        switch (cmd)
        {
            case MEMBARRIER_CMD_QUERY:
                {
                    if (flags != 0)
                    {
                        return Errno.EINVAL;
                    }
                    ulong supported = 0;
                    if (platform.HaveGlobalMemoryBarrier())
                    {
                        supported |= MEMBARRIER_CMD_GLOBAL | MEMBARRIER_CMD_GLOBAL_EXPEDITED | MEMBARRIER_CMD_REGISTER_GLOBAL_EXPEDITED |
                            MEMBARRIER_CMD_PRIVATE_EXPEDITED | MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED;
                    }
                    if (RSeqAvailable(t))
                    {
                        supported |= MEMBARRIER_CMD_PRIVATE_EXPEDITED_RSEQ | MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_RSEQ;
                    }
                    rval = supported;
                    return Errno.NOERRNO;
                }
            case MEMBARRIER_CMD_GLOBAL:
            case MEMBARRIER_CMD_GLOBAL_EXPEDITED:
            case MEMBARRIER_CMD_PRIVATE_EXPEDITED:
                if (flags != 0)
                {
                    return Errno.EINVAL;
                }
                if (!platform.HaveGlobalMemoryBarrier())
                {
                    return Errno.EINVAL;
                }
                if (cmd == MEMBARRIER_CMD_PRIVATE_EXPEDITED && !t.MemoryManager()!.IsMembarrierPrivateEnabled())
                {
                    return Errno.EPERM;
                }
                return PlatformErrno(platform.GlobalMemoryBarrier());
            case MEMBARRIER_CMD_REGISTER_GLOBAL_EXPEDITED:
                if (flags != 0)
                {
                    return Errno.EINVAL;
                }
                return platform.HaveGlobalMemoryBarrier() ? Errno.NOERRNO : Errno.EINVAL;
            case MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED:
                if (flags != 0)
                {
                    return Errno.EINVAL;
                }
                if (!platform.HaveGlobalMemoryBarrier())
                {
                    return Errno.EINVAL;
                }
                t.MemoryManager()!.EnableMembarrierPrivate();
                return Errno.NOERRNO;
            case MEMBARRIER_CMD_PRIVATE_EXPEDITED_RSEQ:
                if ((flags & ~(uint)MEMBARRIER_CMD_FLAG_CPU) != 0)
                {
                    return Errno.EINVAL;
                }
                if (!RSeqAvailable(t))
                {
                    return Errno.EINVAL;
                }
                if (!t.MemoryManager()!.IsMembarrierRSeqEnabled())
                {
                    return Errno.EPERM;
                }
                if ((flags & MEMBARRIER_CMD_FLAG_CPU) != 0 && cpu >= 0 && platform.HasCPUNumbers())
                {
                    // An out of range cpu number that is >= 0 is a no-op.
                    if (cpu >= platform.NumCPUs())
                    {
                        return Errno.NOERRNO;
                    }
                    return PlatformErrno(platform.PreemptCPU(cpu));
                }
                return PlatformErrno(platform.PreemptAllCPUs());
            case MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_RSEQ:
                if (flags != 0)
                {
                    return Errno.EINVAL;
                }
                if (!RSeqAvailable(t))
                {
                    return Errno.EINVAL;
                }
                t.MemoryManager()!.EnableMembarrierRSeq();
                return Errno.NOERRNO;
            default:
                UnimplementedCounter.EmitEvent(t, sysno);
                return Errno.EINVAL;
        }
    }

    // sys_mempolicy.go. A single NUMA node is reported, so nodemask_t is one
    // unsigned long.

    private const uint MaxNodes = 1;
    private const ulong AllowedNodemask = (1UL << (int)MaxNodes) - 1;

    // Go: copyInNodemask. mm/mempolicy.c:get_nodes() uses maxnode-1 bits.
    private static Errno CopyInNodemask(KTask t, Addr addr, uint maxnode, out ulong val)
    {
        val = 0;
        uint bits = maxnode - 1;
        if (bits > 4096 * 8)
        {
            // Also handles overflow from maxnode == 0.
            return Errno.EINVAL;
        }
        if (bits == 0)
        {
            return Errno.NOERRNO;
        }
        uint numUint64 = (bits + 63) / 64;
        Span<byte> buf = t.CopyScratchBuffer((int)numUint64 * 8);
        var err = t.CopyInBytes(addr, buf, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ulong v = BinaryPrimitives.ReadUInt64LittleEndian(buf);
        if ((v & ~AllowedNodemask) != 0)
        {
            return Errno.EINVAL;
        }
        for (int i = 8; i < buf.Length; i++)
        {
            if (buf[i] != 0)
            {
                return Errno.EINVAL;
            }
        }
        val = v;
        return Errno.NOERRNO;
    }

    // Go: copyOutNodemask.
    private static Errno CopyOutNodemask(KTask t, Addr addr, uint maxnode, ulong val)
    {
        uint bits = maxnode - 1;
        if (bits > 4096 * 8)
        {
            return Errno.EINVAL;
        }
        if (bits == 0)
        {
            return Errno.NOERRNO;
        }
        Span<byte> buf = t.CopyScratchBuffer(8);
        BinaryPrimitives.WriteUInt64LittleEndian(buf, val);
        var err = t.CopyOutBytes(addr, buf, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (bits > 64)
        {
            var remAddr = addr.AddLength(8, out bool ok);
            if (!ok)
            {
                return Errno.EFAULT;
            }
            uint remUint64 = (bits - 1) / 64;
            return t.MemoryManager()!.ZeroOut(t, remAddr, (long)remUint64 * 8, default, out _);
        }
        return Errno.NOERRNO;
    }

    private static Errno CopyOutPolicy(KTask t, Addr addr, NumaPolicy policy)
    {
        Span<byte> b = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(b, policy.Value);
        return t.CopyOutBytes(addr, b, out _);
    }

    /// <summary>get_mempolicy(2).</summary>
    public static Errno GetMempolicy(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var mode = args[0].Pointer();
        var nodemask = args[1].Pointer();
        uint maxnode = args[2].Uint();
        var addr = HostArch.UntaggedUserAddr(args[3].Pointer());
        uint flags = args[4].Uint();

        if ((flags & ~(uint)(MPOL_F_NODE | MPOL_F_ADDR | MPOL_F_MEMS_ALLOWED)) != 0)
        {
            return Errno.EINVAL;
        }
        bool nodeFlag = (flags & MPOL_F_NODE) != 0;
        bool addrFlag = (flags & MPOL_F_ADDR) != 0;
        bool memsAllowed = (flags & MPOL_F_MEMS_ALLOWED) != 0;

        if (nodemask.Value != 0 && maxnode < MaxNodes)
        {
            return Errno.EINVAL;
        }
        Errno err;
        if (memsAllowed)
        {
            // MPOL_F_MEMS_ALLOWED cannot be combined with MPOL_F_ADDR or MPOL_F_NODE.
            if (nodeFlag || addrFlag)
            {
                return Errno.EINVAL;
            }
            return CopyOutNodemask(t, nodemask, maxnode, AllowedNodemask);
        }
        NumaPolicy policy;
        ulong nodemaskVal;
        if (addrFlag)
        {
            err = t.MemoryManager()!.NumaPolicy(addr, out policy, out nodemaskVal);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (nodeFlag)
            {
                // Fault the page in as a read would, then report node 0.
                Span<byte> one = t.CopyScratchBuffer(1);
                err = t.CopyInBytes(addr, one, out _);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                policy = MPOL_DEFAULT;
            }
        }
        else
        {
            // Without MPOL_F_ADDR, addr must be NULL.
            if (addr.Value != 0)
            {
                return Errno.EINVAL;
            }
            (policy, nodemaskVal) = t.GetNumaPolicy();
            if (nodeFlag)
            {
                if ((policy.Value & ~MPOL_MODE_FLAGS) != MPOL_INTERLEAVE)
                {
                    return Errno.EINVAL;
                }
                policy = MPOL_DEFAULT;
            }
        }
        if (mode.Value != 0)
        {
            err = CopyOutPolicy(t, mode, policy);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        if (nodemask.Value != 0)
        {
            return CopyOutNodemask(t, nodemask, maxnode, nodemaskVal);
        }
        return Errno.NOERRNO;
    }

    /// <summary>set_mempolicy(2).</summary>
    public static Errno SetMempolicy(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var err = CopyInMempolicyNodemask(t, args[0].Int(), args[1].Pointer(), args[2].Uint(), out var modeWithFlags, out ulong nodemaskVal);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        t.SetNumaPolicy(modeWithFlags, nodemaskVal);
        return Errno.NOERRNO;
    }

    /// <summary>mbind(2).</summary>
    public static Errno Mbind(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var addr = args[0].Pointer();
        ulong length = args[1].Uint64();
        int mode = args[2].Int();
        var nodemask = args[3].Pointer();
        uint maxnode = args[4].Uint();
        uint flags = args[5].Uint();

        if ((flags & ~(uint)MPOL_MF_VALID) != 0)
        {
            return Errno.EINVAL;
        }
        // MPOL_MF_MOVE_ALL needs CAP_SYS_NICE.
        if ((flags & MPOL_MF_MOVE_ALL) != 0 && !t.HasRootCapability(new Capability(CAP_SYS_NICE)))
        {
            return Errno.EPERM;
        }
        var err = CopyInMempolicyNodemask(t, mode, nodemask, maxnode, out var policy, out ulong nodemaskVal);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // With a single node, all flags can be ignored.
        return t.MemoryManager()!.SetNumaPolicy(addr, length, policy, nodemaskVal);
    }

    // Go: copyInMempolicyNodemask.
    private static Errno CopyInMempolicyNodemask(KTask t, int modeWithFlags, Addr nodemask, uint maxnode, out NumaPolicy result, out ulong nodemaskVal)
    {
        result = default;
        nodemaskVal = 0;
        int flags = modeWithFlags & MPOL_MODE_FLAGS;
        int mode = modeWithFlags & ~MPOL_MODE_FLAGS;
        if (flags == MPOL_MODE_FLAGS)
        {
            // Both mode flags at once.
            return Errno.EINVAL;
        }
        if (mode < 0 || mode >= MPOL_MAX)
        {
            return Errno.EINVAL;
        }
        if (nodemask.Value != 0)
        {
            var err = CopyInNodemask(t, nodemask, maxnode, out nodemaskVal);
            if (err != Errno.NOERRNO)
            {
                nodemaskVal = 0;
                return err;
            }
        }
        switch (mode)
        {
            case MPOL_DEFAULT:
                // Linux allows a nodemask, as long as it is empty.
                if (nodemaskVal != 0)
                {
                    return Errno.EINVAL;
                }
                break;
            case MPOL_BIND:
            case MPOL_INTERLEAVE:
                if (nodemaskVal == 0)
                {
                    return Errno.EINVAL;
                }
                break;
            case MPOL_PREFERRED:
                // An empty nodemask is allowed without flags, as MPOL_LOCAL.
                if (nodemaskVal == 0)
                {
                    if (flags != 0)
                    {
                        return Errno.EINVAL;
                    }
                    mode = MPOL_LOCAL;
                }
                break;
            case MPOL_LOCAL:
                if (nodemaskVal != 0 || flags != 0)
                {
                    return Errno.EINVAL;
                }
                break;
            default:
                throw new InvalidOperationException($"unknown mode: {mode}");
        }
        result = mode | flags;
        return Errno.NOERRNO;
    }

    // sys_syslog.go.

    private const int SYSLOG_ACTION_CLOSE = 0;
    private const int SYSLOG_ACTION_OPEN = 1;
    private const int SYSLOG_ACTION_READ = 2;
    private const int SYSLOG_ACTION_READ_ALL = 3;
    private const int SYSLOG_ACTION_READ_CLEAR = 4;
    private const int SYSLOG_ACTION_CLEAR = 5;
    private const int SYSLOG_ACTION_CONSOLE_OFF = 6;
    private const int SYSLOG_ACTION_CONSOLE_ON = 7;
    private const int SYSLOG_ACTION_CONSOLE_LEVEL = 8;
    private const int SYSLOG_ACTION_SIZE_UNREAD = 9;
    private const int SYSLOG_ACTION_SIZE_BUFFER = 10;

    // Go: logBufLen, the default syslog buffer size on Linux.
    private const int LogBufLen = 1 << 17;

    /// <summary>
    /// syslog(2) over the dmesg easter egg: only the unprivileged commands.
    /// Bind replaces it with SyslogXplat.
    /// </summary>
    public static Errno Syslog(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int command = args[0].Int();
        var buf = args[1].Pointer();
        int size = args[2].Int();
        switch (command)
        {
            case SYSLOG_ACTION_READ_ALL:
                {
                    if (size < 0)
                    {
                        return Errno.EINVAL;
                    }
                    if (size > LogBufLen)
                    {
                        size = LogBufLen;
                    }
                    byte[] log = t.Kernel().Syslog().Log();
                    var err = t.CopyOutBytes(buf, log.AsSpan(0, Math.Min(log.Length, size)), out int n);
                    rval = (ulong)n;
                    return err;
                }
            case SYSLOG_ACTION_SIZE_BUFFER:
                rval = LogBufLen;
                return Errno.NOERRNO;
            default:
                return Errno.ENOSYS;
        }
    }

    /// <summary>syslog(2) on the per-kernel log ring, as do_syslog in kernel/printk/printk.c (Go: syslogXplat).</summary>
    public static Errno SyslogXplat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int command = args[0].Int();
        var buf = args[1].Pointer();
        int size = args[2].Int();
        var klog = t.Kernel().KernelLog();

        // With kernel.dmesg_restrict at 0, READ_ALL and SIZE_BUFFER need no
        // capability; everything else needs CAP_SYSLOG.
        bool restricted = klog.DmesgRestrict() || (command != SYSLOG_ACTION_READ_ALL && command != SYSLOG_ACTION_SIZE_BUFFER);
        if (restricted && !KernelLogT.CanReadKernelLog(t.Credentials(), t.Kernel()))
        {
            return Errno.EPERM;
        }
        Errno err;
        int n;
        switch (command)
        {
            case SYSLOG_ACTION_CLOSE:
            case SYSLOG_ACTION_OPEN:
                return Errno.NOERRNO;
            case SYSLOG_ACTION_READ:
                if (buf.Value == 0 || size < 0)
                {
                    return Errno.EINVAL;
                }
                if (size == 0)
                {
                    return Errno.NOERRNO;
                }
                return SyslogRead(t, klog, buf, size, out rval);
            case SYSLOG_ACTION_READ_ALL:
            case SYSLOG_ACTION_READ_CLEAR:
                if (buf.Value == 0 || size < 0)
                {
                    return Errno.EINVAL;
                }
                if (size == 0)
                {
                    return Errno.NOERRNO;
                }
                err = t.CopyOutBytes(buf, klog.ReadAll(size, command == SYSLOG_ACTION_READ_CLEAR), out n);
                rval = (ulong)n;
                return err;
            case SYSLOG_ACTION_CLEAR:
                klog.Clear();
                return Errno.NOERRNO;
            case SYSLOG_ACTION_CONSOLE_OFF:
                klog.ConsoleOff();
                return Errno.NOERRNO;
            case SYSLOG_ACTION_CONSOLE_ON:
                klog.ConsoleOn();
                return Errno.NOERRNO;
            case SYSLOG_ACTION_CONSOLE_LEVEL:
                return klog.SetConsoleLevel(size) ? Errno.NOERRNO : Errno.EINVAL;
            case SYSLOG_ACTION_SIZE_UNREAD:
                rval = (ulong)klog.UnreadSize();
                return Errno.NOERRNO;
            case SYSLOG_ACTION_SIZE_BUFFER:
                rval = (ulong)klog.BufLen();
                return Errno.NOERRNO;
            default:
                return Errno.EINVAL;
        }
    }

    // Go: syslogRead. Blocks until the log has an unread record or an
    // interrupt cancels the wait.
    private static Errno SyslogRead(KTask t, KernelLogT klog, Addr buf, int size, out ulong rval)
    {
        rval = 0;
        var w = Entry.NewChannelEntry(EventMask.ReadableEvents, out var ch);
        var err = klog.EventRegister(w);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            while (true)
            {
                byte[] data = klog.Read(size);
                if (data.Length > 0)
                {
                    err = t.CopyOutBytes(buf, data, out int n);
                    rval = (ulong)n;
                    return err;
                }
                err = t.Block(ch);
                if (err != Errno.NOERRNO)
                {
                    return err == Errno.EINTR ? Errno.ERESTARTSYS : err;
                }
            }
        }
        finally
        {
            klog.EventUnregister(w);
        }
    }
}
