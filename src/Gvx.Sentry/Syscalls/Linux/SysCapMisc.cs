// Port of pkg/sentry/syscalls/linux/sys_capability.go, sys_personality.go,
// sys_tls_amd64.go, sys_tls_arm64.go, and sys_sysinfo_xplat.go. syslog
// needs the kernel log of kmsg_xplat.go, which is not ported.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using static Gvx.Abi.Linux;
using ArchKind = Gvx.Sentry.Arch.Arch;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using KTask = Gvx.Sentry.Kernel.Task;
using UsagePkg = Gvx.Sentry.Usage.Usage;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    private static Errno LookupCaps(KTask? t, int tid, out CapabilitySet permitted, out CapabilitySet inheritable, out CapabilitySet effective)
    {
        permitted = inheritable = effective = default;
        if (tid < 0)
        {
            return Errno.EINVAL;
        }
        if (tid > 0)
        {
            t = t!.PIDNamespace().TaskWithID(tid);
        }
        if (t is null)
        {
            return Errno.ESRCH;
        }
        var creds = t.Credentials();
        (permitted, inheritable, effective) = (creds.PermittedCaps, creds.InheritableCaps, creds.EffectiveCaps);
        return Errno.NOERRNO;
    }

    /// <summary>capget(2).</summary>
    public static Errno Capget(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var hdrAddr = args[0].Pointer();
        var dataAddr = args[1].Pointer();
        var err = t.CopyIn(hdrAddr, out CapUserHeader hdr);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        switch (hdr.Version)
        {
            case LINUX_CAPABILITY_VERSION_1:
                {
                    if (dataAddr.Value == 0)
                    {
                        return Errno.NOERRNO;
                    }
                    err = LookupCaps(t, hdr.Pid, out var p, out var i, out var e);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    return t.CopyOut(dataAddr, new CapUserData { Effective = (uint)e.Value, Permitted = (uint)p.Value, Inheritable = (uint)i.Value });
                }
            case LINUX_CAPABILITY_VERSION_2:
            case LINUX_CAPABILITY_VERSION_3:
                {
                    if (dataAddr.Value == 0)
                    {
                        return Errno.NOERRNO;
                    }
                    err = LookupCaps(t, hdr.Pid, out var p, out var i, out var e);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    Span<CapUserData> data =
                    [
                        new CapUserData { Effective = (uint)e.Value, Permitted = (uint)p.Value, Inheritable = (uint)i.Value },
                        new CapUserData { Effective = (uint)(e.Value >> 32), Permitted = (uint)(p.Value >> 32), Inheritable = (uint)(i.Value >> 32) },
                    ];
                    return t.CopyOutSpan<CapUserData>(dataAddr, data, out _);
                }
            default:
                hdr.Version = HighestCapabilityVersion;
                err = t.CopyOut(hdrAddr, hdr);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                return dataAddr.Value != 0 ? Errno.EINVAL : Errno.NOERRNO;
        }
    }

    /// <summary>capset(2).</summary>
    public static Errno Capset(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var hdrAddr = args[0].Pointer();
        var dataAddr = args[1].Pointer();
        var err = t.CopyIn(hdrAddr, out CapUserHeader hdr);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var all = AuthPkg.AllCapabilities;
        switch (hdr.Version)
        {
            case LINUX_CAPABILITY_VERSION_1:
                {
                    if (hdr.Pid != 0 && hdr.Pid != t.ThreadID().Value)
                    {
                        return Errno.EPERM;
                    }
                    err = t.CopyIn(dataAddr, out CapUserData data);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    return t.SetCapabilitySets(new CapabilitySet(data.Permitted) & all, new CapabilitySet(data.Inheritable) & all, new CapabilitySet(data.Effective) & all);
                }
            case LINUX_CAPABILITY_VERSION_2:
            case LINUX_CAPABILITY_VERSION_3:
                {
                    if (hdr.Pid != 0 && hdr.Pid != t.ThreadID().Value)
                    {
                        return Errno.EPERM;
                    }
                    Span<CapUserData> data = stackalloc CapUserData[2];
                    err = t.CopyInSpan(dataAddr, data, out _);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    var p = new CapabilitySet(data[0].Permitted | ((ulong)data[1].Permitted << 32)) & all;
                    var i = new CapabilitySet(data[0].Inheritable | ((ulong)data[1].Inheritable << 32)) & all;
                    var e = new CapabilitySet(data[0].Effective | ((ulong)data[1].Effective << 32)) & all;
                    return t.SetCapabilitySets(p, i, e);
                }
            default:
                hdr.Version = HighestCapabilityVersion;
                err = t.CopyOut(hdrAddr, hdr);
                return err != Errno.NOERRNO ? err : Errno.EINVAL;
        }
    }

    private const uint GetPersonality = 0xffffffff;

    /// <summary>personality(2).</summary>
    public static Errno Personality(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        const uint allowedPersonalityBits = PER_LINUX | PER_BSD | PER_HPUX | SHORT_INODE | WHOLE_SECONDS;
        uint personality = args[0].Uint();
        if (personality == GetPersonality)
        {
            return Ok(out rval, out ctrl, t.Personality());
        }
        if ((personality & allowedPersonalityBits) != personality)
        {
            return Fail(out rval, out ctrl, Errno.EINVAL);
        }
        return Ok(out rval, out ctrl, t.SetPersonality(personality));
    }

    /// <summary>arch_prctl(2); arm64 tasks get ENOSYS, as sys_tls_arm64.go does.</summary>
    public static Errno ArchPrctl(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        if (t.Arch().Arch() == ArchKind.ARM64)
        {
            return Errno.ENOSYS;
        }
        switch (args[0].Int())
        {
            case ARCH_GET_FS:
                if (t.Arch().Width() != 8)
                {
                    return Errno.ENOSYS;
                }
                return t.CopyOut(args[1].Pointer(), t.Arch().TLS());
            case ARCH_SET_FS:
                return t.Arch().SetTLS(args[1].Uint64()) ? Errno.NOERRNO : Errno.EPERM;
            case ARCH_GET_GS:
                if (t.Arch().Width() != 8)
                {
                    return Errno.ENOSYS;
                }
                return t.CopyOut(args[1].Pointer(), t.Arch().GS());
            case ARCH_SET_GS:
                {
                    if (t.MemoryManager()!.UserModifiedGS(t) is not null)
                    {
                        return Errno.EFAULT;
                    }
                    return t.Arch().SetGS(args[1].Uint64()) ? Errno.NOERRNO : Errno.EPERM;
                }
            default:
                return Errno.EINVAL;
        }
    }

    /// <summary>
    /// sysinfo(2) of the upstream table (Go: Sysinfo, sys_sysinfo.go). It reads
    /// the process-wide memory accounting; the gvx table replaces it with
    /// SysinfoXplat.
    /// </summary>
    internal static Errno Sysinfo(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        SysinfoImpl(t, args, false, out rval, out ctrl);

    /// <summary>
    /// sysinfo(2) as the gvx table binds it: the memory accounting of the
    /// Kernel's memory file and the reported-memory override (Go: sysinfoXplat).
    /// </summary>
    internal static Errno SysinfoXplat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        SysinfoImpl(t, args, true, out rval, out ctrl);

    private static Errno SysinfoImpl(KTask t, in SyscallArguments args, bool xplat, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var mf = t.Kernel().MemoryFile()!;
        var err = mf.TotalUsage(out ulong mfUsage);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var memStats = xplat ? mf.Accounting().Copy().Item1 : UsagePkg.MemoryAccounting?.Copy().Item1 ?? default;
        ulong totalUsage = mfUsage + memStats.Mapped;
        ulong totalSize = UsagePkg.TotalMemory(mf.TotalSize(), totalUsage);
        if (xplat && t.Kernel().ReportedMemory(out ulong reported))
        {
            totalSize = reported;
        }
        ulong memFree = totalSize - totalUsage;
        if (memFree > totalSize)
        {
            memFree = 0;
        }
        var boottime = t.Kernel().BoottimeClock().Now();
        long uptime = boottime.Seconds();
        if (boottime.Nanoseconds() % 1_000_000_000 != 0)
        {
            uptime++;
        }
        var si = new Sysinfo
        {
            Procs = (ushort)t.Kernel().TaskSet()!.Root.NumTasks(),
            Uptime = uptime,
            TotalRAM = totalSize,
            FreeRAM = memFree,
            Unit = 1,
        };
        return t.CopyOut(args[0].Pointer(), si);
    }
}
