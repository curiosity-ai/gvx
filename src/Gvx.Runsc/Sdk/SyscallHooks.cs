// Port of pkg/gvx/keyctl.go and reboot.go: the keyctl(2) link of the user
// keyring and reboot(2), which replace upstream entries of the syscall tables.
//
// Go replaces the entries in package init functions. The port replaces them
// when the first Sandbox starts (GvxSdk.InitRuntimeGlobals), so test kernels
// that never create a Sandbox keep the upstream table.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using ArchKind = Gvx.Sentry.Arch.Arch;
using KTask = Gvx.Sentry.Kernel.Task;
using Linux = Gvx.Abi.Linux;
using SyscallArguments = Gvx.Sentry.Arch.SyscallArguments;
using SysLinux = Gvx.Sentry.Syscalls.Linux.Linux;

namespace Gvx.Sdk;

public static partial class GvxSdk
{
    // The keyctl(2) operation and special key ID that the upstream table does
    // not know, from include/uapi/linux/keyctl.h.
    private const int KeyctlLink = 8;
    private const int KeySpecUserKeyring = -4;

    // The magic numbers and commands of reboot(2), from include/uapi/linux/reboot.h.
    private const uint RebootMagic1 = 0xfee1dead;
    private const uint RebootMagic2 = 672274793;
    private const uint RebootMagic2A = 85072278;
    private const uint RebootMagic2B = 369367448;
    private const uint RebootMagic2C = 537993216;
    internal const uint RebootCmdRestart = 0x01234567;
    internal const uint RebootCmdHalt = 0xcdef0123;
    internal const uint RebootCmdCADOn = 0x89abcdef;
    internal const uint RebootCmdCADOff = 0x00000000;
    internal const uint RebootCmdPowerOff = 0x4321fedc;
    internal const uint RebootCmdRestart2 = 0xa1b2c3d4;

    // Go: keyctlSysno and rebootSysno.
    private static ulong? KeyctlSysno(ArchKind a) => a == ArchKind.AMD64 ? 250 : a == ArchKind.ARM64 ? 219 : null;

    private static ulong? RebootSysno(ArchKind a) => a == ArchKind.AMD64 ? 169 : a == ArchKind.ARM64 ? 142 : null;

    // The init functions of keyctl.go and reboot.go.
    private static void RegisterSyscallHooks()
    {
        foreach (SyscallTable table in SyscallTable.SyscallTables())
        {
            if (KeyctlSysno(table.Arch) is ulong k)
            {
                Syscall upstream = table.Table.TryGetValue(k, out Syscall? u) ? u : new Syscall();
                table.Table[k] = new Syscall
                {
                    Name = upstream.Name,
                    Fn = Keyctl,
                    SupportLevel = upstream.SupportLevel,
                    Note = upstream.Note,
                    URLs = upstream.URLs,
                    PointCallback = upstream.PointCallback,
                };
            }
            if (RebootSysno(table.Arch) is ulong r)
            {
                table.Table[r] = new Syscall
                {
                    Name = "reboot",
                    Fn = Reboot,
                    SupportLevel = SyscallSupportLevel.SupportPartial,
                    Note = "Power off and halt stop the sandbox with status 0; restart stops it as if SIGHUP killed init.",
                };
            }
            table.Init();
        }
    }

    /// <summary>
    /// keyctl(2): the link of the user keyring into the session keyring
    /// succeeds as a no-op; every other call goes upstream (Go: keyctl).
    /// </summary>
    internal static Errno Keyctl(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        if (args[0].Int() == KeyctlLink && args[1].Int() == KeySpecUserKeyring && args[2].Int() == Linux.KEY_SPEC_SESSION_KEYRING)
        {
            rval = 0;
            ctrl = null;
            return Errno.NOERRNO;
        }
        return SysLinux.Keyctl(t, sysno, args, out rval, out ctrl);
    }

    /// <summary>
    /// The exit status of the sandbox for a reboot(2) command, and false for
    /// a command that does not stop the system (Go: rebootExitStatus).
    /// </summary>
    internal static (WaitStatus Status, bool Ok) RebootExitStatus(uint cmd) => cmd switch
    {
        RebootCmdPowerOff or RebootCmdHalt => (Linux.WaitStatusExit(0), true),
        RebootCmdRestart or RebootCmdRestart2 => (Linux.WaitStatusTerminationSignal(new Signal(Linux.SIGHUP)), true),
        _ => (default, false),
    };

    /// <summary>
    /// reboot(2) for a sandbox: a call in the root PID namespace stops every
    /// task; one in a nested namespace kills that namespace's init (Go: reboot).
    /// </summary>
    internal static Errno Reboot(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        uint magic1 = args[0].Uint(), magic2 = args[1].Uint(), cmd = args[2].Uint();
        PIDNamespace pidns = t.PIDNamespace();
        if (!t.HasCapabilityIn(new Capability(Linux.CAP_SYS_BOOT), pidns.UserNamespace()))
        {
            return Errno.EPERM;
        }
        if (magic1 != RebootMagic1)
        {
            return Errno.EINVAL;
        }
        if (magic2 is not (RebootMagic2 or RebootMagic2A or RebootMagic2B or RebootMagic2C))
        {
            return Errno.EINVAL;
        }
        if (cmd is RebootCmdCADOn or RebootCmdCADOff)
        {
            return Errno.NOERRNO;
        }
        (WaitStatus ws, bool ok) = RebootExitStatus(cmd);
        if (!ok)
        {
            return Errno.EINVAL;
        }
        if (pidns != t.Kernel().RootPIDNamespace())
        {
            if (pidns.TaskWithID(new ThreadID(1)) is { } init)
            {
                _ = init.SendGroupSignal(new SignalInfo { Signo = (int)Linux.SIGKILL, Code = Linux.SI_KERNEL });
            }
            return Errno.NOERRNO;
        }
        t.Kernel().TaskSet()!.Kill(ws);
        return Errno.NOERRNO;
    }
}
