// Routes the process-wide amd64 Linux syscall table to a table chosen per
// kernel. Go registers one table per test binary (kernelgolden registers its
// own, syscallsgolden imports the real one); the C# tests share a process,
// so each fixture picks its table here.

using System.Runtime.CompilerServices;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using OS = Gvx.Abi.OS;

namespace Gvx.Tests;

internal static class TestSyscallRouter
{
    private const ulong MaxSyscallNum = 2000;
    private static readonly ConditionalWeakTable<KernelT, SyscallTable> s_tables = new();
    private static readonly Lock s_mu = new();
    private static bool s_registered;

    /// <summary>Makes tasks of k run syscalls through table.</summary>
    public static void Use(KernelT k, SyscallTable table)
    {
        table.Init();
        s_tables.AddOrUpdate(k, table);
        lock (s_mu)
        {
            if (s_registered)
            {
                return;
            }
            // Seccomp filters read the audit architecture from the task's table.
            var router = new SyscallTable { OS = OS.Linux, Arch = Arch.AMD64, AuditNumber = Gvx.Abi.Linux.AUDIT_ARCH_X86_64, Missing = Missing };
            for (ulong n = 0; n <= MaxSyscallNum; n++)
            {
                router.Table[n] = new Syscall { Name = "router", Fn = Route, PointCallback = RoutePoint };
            }
            // The vsyscall addresses of the real table (Go: linux.AMD64.Emulate).
            // kernelgolden's table has none, but its scripts never execute them.
            foreach (var (addr, sysno) in Gvx.Sentry.Syscalls.Linux.Linux.AMD64.Emulate)
            {
                router.Emulate[addr] = sysno;
            }
            SyscallTable.Register(router);
            s_registered = true;
        }
    }

    private static Errno Route(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        var table = s_tables.TryGetValue(t.Kernel(), out var st) ? st : throw new InvalidOperationException("no syscall table for this kernel");
        var fn = table.Lookup(sysno);
        if (fn is not null)
        {
            return fn(t, sysno, args, out rval, out ctrl);
        }
        ctrl = null;
        return table.Missing!(t, sysno, args, out rval);
    }

    // Seccheck point callbacks of the kernel's table.
    private static Google.Protobuf.IMessage RoutePoint(KTask t, Gvx.Sentry.Seccheck.FieldSet fields, Gvx.Sentry.Seccheck.Points.Proto.ContextData? ctxData, in Gvx.Sentry.Kernel.SyscallInfo info, out Gvx.Sentry.Seccheck.Points.Proto.MessageType msgType)
    {
        var table = s_tables.TryGetValue(t.Kernel(), out var st) ? st : throw new InvalidOperationException("no syscall table for this kernel");
        return table.LookupSyscallToProto(info.Sysno)!(t, fields, ctxData, info, out msgType);
    }

    private static Errno Missing(KTask t, ulong sysno, in SyscallArguments args, out ulong rval)
    {
        rval = 0;
        return Errno.ENOSYS;
    }
}
