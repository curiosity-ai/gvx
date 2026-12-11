// Tests of the LinuxSys guard (src/Gvx.Interop/LinuxSys.cs): syscall(3)
// with Linux numbers fails with ENOSYS off Linux instead of running another
// host's call. The guard runs on Linux through the NotLinuxHost seam, and an
// IL scan lists every Interop entry point that reaches syscall(3), so a new
// raw wrapper must be classified here.

using System.Reflection;
using System.Reflection.Emit;
using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;

namespace Gvx.Tests;

public sealed class LinuxSysGuardTests
{
    private static long GetpidNr => RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 39 : 172;

    private static long DupNr => RuntimeInformation.ProcessArchitecture == Architecture.X64 ? 32 : 23;

    [Fact]
    public void NotLinuxHostFailsWithEnosys()
    {
        // getpid cannot fail, so -1 proves the call was skipped.
        Marshal.SetLastPInvokeError(0);
        long r = LinuxSys.Syscall<NotLinuxHost>(GetpidNr, 0, 0, 0, 0, 0, 0);
        Assert.Equal(-1, r);
        Assert.Equal(LinuxSys.Enosys, Marshal.GetLastPInvokeError());
        Assert.Equal(Errno.ENOSYS, HostErrno.FromHost(Marshal.GetLastPInvokeError()));

        Marshal.SetLastSystemError(0);
        r = LinuxSys.RawSyscall<NotLinuxHost>(GetpidNr, 0, 0, 0, 0, 0, 0);
        Assert.Equal(-1, r);
        Assert.Equal(LinuxSys.Enosys, Marshal.GetLastSystemError());

        // dup(0) would return a new descriptor if it ran.
        r = LinuxSys.Syscall<NotLinuxHost>(DupNr, 0, 0, 0, 0, 0, 0);
        Assert.Equal(-1, r);
    }

    [Fact]
    public void ThisHostRunsTheCallOnLinux()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "Linux system call numbers");
        Assert.Equal(Environment.ProcessId, LinuxSys.Syscall<ThisHost>(GetpidNr, 0, 0, 0, 0, 0, 0));
        Assert.Equal(Environment.ProcessId, LinuxSys.RawSyscall<ThisHost>(GetpidNr, 0, 0, 0, 0, 0, 0));
        Assert.Equal(Environment.ProcessId, Posix.Syscall6(GetpidNr, 0, 0, 0, 0, 0, 0));
        Assert.Equal(Environment.ProcessId, Posix.RawSyscall6(GetpidNr, 0, 0, 0, 0, 0, 0));
        // An unknown number still reports the kernel's ENOSYS through Ret.
        Assert.Equal(-38, Posix.Syscall6(100_000, 0, 0, 0, 0, 0, 0));
    }

    [Fact]
    public void EnosysIsTheHostNumber()
    {
        int want = OperatingSystem.IsMacOS() || OperatingSystem.IsFreeBSD() ? 78 : 38;
        Assert.Equal(want, LinuxSys.Enosys);
        Assert.Equal(Errno.ENOSYS, HostErrno.FromResult(-LinuxSys.Enosys));
    }

    /// <summary>
    /// How each entry point that reaches syscall(3) handles a host without
    /// Linux numbers. "linux": through LinuxSys, so it fails with ENOSYS off
    /// Linux. "linux-libc": LinuxSys on Linux, libc elsewhere (no error
    /// channel). "entry-guarded": its own import, behind an
    /// OperatingSystem.IsLinux() check at entry. A wrapper that passes Darwin
    /// numbers needs its own import behind OperatingSystem.IsMacOS(); add it
    /// here as "darwin".
    /// </summary>
    private static readonly Dictionary<string, string> s_inventory = new()
    {
        ["ForkExec.Execve"] = "entry-guarded",
        ["ForkExec.Start"] = "entry-guarded",
        ["FutexHost.Wait"] = "linux",
        ["FutexHost.WaitPrivate"] = "linux",
        ["FutexHost.Wake"] = "linux",
        ["FutexHost.WakePrivate"] = "linux",
        ["FutexHost.Yield"] = "linux",
        ["LandlockHost.RestrictAll"] = "linux",
        ["Posix.Accept4"] = "linux",
        ["Posix.Access"] = "linux",
        ["Posix.Bpf"] = "linux",
        ["Posix.BpfObjGetInfo"] = "linux",
        ["Posix.BpfProgLoad"] = "linux",
        ["Posix.Capget"] = "linux",
        ["Posix.Capset"] = "linux",
        ["Posix.Chdir"] = "linux",
        ["Posix.Chroot"] = "linux",
        ["Posix.Fchmod"] = "linux",
        ["Posix.Fchmodat"] = "linux",
        ["Posix.Fchmodat2"] = "linux",
        ["Posix.Fchown"] = "linux",
        ["Posix.Fchownat"] = "linux",
        ["Posix.Fgetxattr"] = "linux",
        ["Posix.Flistxattr"] = "linux",
        ["Posix.Flock"] = "linux",
        ["Posix.Fremovexattr"] = "linux",
        ["Posix.Fsetxattr"] = "linux",
        ["Posix.Fstatat"] = "linux",
        ["Posix.Fstatfs"] = "linux",
        ["Posix.Fsync"] = "linux",
        ["Posix.Getegid"] = "linux-libc",
        ["Posix.Getgid"] = "linux-libc",
        ["Posix.Getgroups"] = "linux",
        ["Posix.Getuid"] = "linux-libc",
        ["Posix.Kill"] = "linux",
        ["Posix.Lgetxattr"] = "linux",
        ["Posix.Linkat"] = "linux",
        ["Posix.ListenRaw"] = "linux",
        ["Posix.Llistxattr"] = "linux",
        ["Posix.Lremovexattr"] = "linux",
        ["Posix.Lsetxattr"] = "linux",
        ["Posix.Membarrier"] = "linux",
        ["Posix.Mkdirat"] = "linux",
        ["Posix.Mknodat"] = "linux",
        ["Posix.Mount"] = "linux",
        ["Posix.MountSetattr"] = "linux",
        ["Posix.MoveMount"] = "linux",
        ["Posix.Openat2"] = "linux",
        ["Posix.PivotRoot"] = "linux",
        ["Posix.Prctl"] = "linux",
        ["Posix.Preadv2"] = "linux",
        ["Posix.Pwritev2"] = "linux",
        ["Posix.RawClone3"] = "linux",
        ["Posix.RawRead"] = "linux-libc",
        ["Posix.RawReadv"] = "linux-libc",
        ["Posix.RawSyscall6"] = "linux",
        ["Posix.RawWrite"] = "linux-libc",
        ["Posix.RawWritev"] = "linux-libc",
        ["Posix.Readlinkat"] = "linux",
        ["Posix.Rename"] = "linux",
        ["Posix.Renameat2"] = "linux",
        ["Posix.SetgidThread"] = "linux",
        ["Posix.SetgroupsThread"] = "linux",
        ["Posix.SetregidThread"] = "linux",
        ["Posix.SetreuidThread"] = "linux",
        ["Posix.SetuidThread"] = "linux",
        ["Posix.Statfs"] = "linux",
        ["Posix.Statx"] = "linux",
        ["Posix.Symlinkat"] = "linux",
        ["Posix.Syscall6"] = "linux",
        ["Posix.SyscallPtr1"] = "linux",
        ["Posix.SyscallPtr2"] = "linux",
        ["Posix.SyscallPtr3"] = "linux",
        ["Posix.Umask"] = "linux-libc",
        ["Posix.Umount2"] = "linux",
        ["Posix.Unlinkat"] = "linux",
        ["Posix.Utimensat"] = "linux-libc",
        ["Posix.Wait4"] = "linux",
        ["SeccompHost.SetFilter"] = "linux",
    };

    [Fact]
    public void EverySyscallEntryPointIsClassified()
    {
        Assembly asm = typeof(Posix).Assembly;
        var methods = new List<MethodBase>();
        foreach (Type t in asm.GetTypes())
        {
            const BindingFlags all = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static |
                BindingFlags.Instance | BindingFlags.DeclaredOnly;
            methods.AddRange(t.GetMethods(all));
            methods.AddRange(t.GetConstructors(all));
        }

        // Only LinuxSys and ForkExec may import syscall(3).
        var imports = new List<string>();
        foreach (MethodBase m in methods)
        {
            if ((m.Attributes & MethodAttributes.PinvokeImpl) != 0 &&
                m.GetCustomAttribute<DllImportAttribute>() is { } dll &&
                (dll.EntryPoint ?? m.Name) == "syscall")
            {
                imports.Add(OuterType(m.DeclaringType!).Name);
            }
        }
        Assert.Equal(["ForkExec", "LinuxSys", "LinuxSys"], imports.Order().ToArray());

        // Sinks: LinuxSys and the syscall imports. Private and compiler
        // generated methods that call a sink become sinks; other methods
        // that call one are entry points.
        var callees = methods.ToDictionary(m => m.MetadataToken, m => Callees(m).Where(c => c.Module == m.Module).Select(c => c.MetadataToken).ToList());
        var sinks = new HashSet<int>(methods.Where(m =>
            OuterType(m.DeclaringType!) == typeof(LinuxSys) ||
            ((m.Attributes & MethodAttributes.PinvokeImpl) != 0 && m.GetCustomAttribute<DllImportAttribute>()?.EntryPoint == "syscall"))
            .Select(m => m.MetadataToken));
        bool grew = true;
        while (grew)
        {
            grew = false;
            foreach (MethodBase m in methods)
            {
                if (!sinks.Contains(m.MetadataToken) && IsHelper(m) && callees[m.MetadataToken].Any(sinks.Contains))
                {
                    sinks.Add(m.MetadataToken);
                    grew = true;
                }
            }
        }
        var found = new SortedSet<string>(StringComparer.Ordinal);
        foreach (MethodBase m in methods)
        {
            if (!sinks.Contains(m.MetadataToken) && !IsHelper(m) && callees[m.MetadataToken].Any(sinks.Contains))
            {
                found.Add($"{OuterType(m.DeclaringType!).Name}.{m.Name}");
            }
        }

        var missing = found.Where(n => !s_inventory.ContainsKey(n)).ToList();
        var stale = s_inventory.Keys.Where(n => !found.Contains(n)).ToList();
        Assert.True(missing.Count == 0 && stale.Count == 0,
            $"unclassified syscall(3) entry points: [{string.Join(", ", missing)}]; " +
            $"listed but not found: [{string.Join(", ", stale)}]");
    }

    private static Type OuterType(Type t)
    {
        while (t.DeclaringType != null)
        {
            t = t.DeclaringType;
        }
        return t;
    }

    // A helper is private or compiler generated (lambdas, local functions,
    // LibraryImport stubs) and so cannot be called from outside its type.
    private static bool IsHelper(MethodBase m) =>
        m.IsPrivate || m.Name.Contains('<') || m.DeclaringType!.Name.Contains('<');

    private static readonly Dictionary<short, OpCode> s_opcodes = typeof(OpCodes)
        .GetFields(BindingFlags.Public | BindingFlags.Static)
        .Select(f => (OpCode)f.GetValue(null)!)
        .ToDictionary(o => o.Value);

    // The methods m calls, from its IL.
    private static List<MethodBase> Callees(MethodBase m)
    {
        var list = new List<MethodBase>();
        byte[]? il;
        try
        {
            il = m.GetMethodBody()?.GetILAsByteArray();
        }
        catch (InvalidOperationException)
        {
            return list;
        }
        if (il == null)
        {
            return list;
        }
        Type[]? typeArgs = m.DeclaringType!.IsGenericType ? m.DeclaringType.GetGenericArguments() : null;
        Type[]? methodArgs = m.IsGenericMethod ? m.GetGenericArguments() : null;
        int i = 0;
        while (i < il.Length)
        {
            short code = il[i] == 0xFE ? (short)(0xFE00 | il[i + 1]) : il[i];
            i += il[i] == 0xFE ? 2 : 1;
            OpCode op = s_opcodes[code];
            switch (op.OperandType)
            {
                case OperandType.InlineNone:
                    break;
                case OperandType.ShortInlineBrTarget:
                case OperandType.ShortInlineI:
                case OperandType.ShortInlineVar:
                    i += 1;
                    break;
                case OperandType.InlineVar:
                    i += 2;
                    break;
                case OperandType.InlineI8:
                case OperandType.InlineR:
                    i += 8;
                    break;
                case OperandType.InlineSwitch:
                    i += 4 + (4 * BitConverter.ToInt32(il, i));
                    break;
                case OperandType.InlineMethod:
                    int token = BitConverter.ToInt32(il, i);
                    i += 4;
                    try
                    {
                        MethodBase? callee = m.Module.ResolveMethod(token, typeArgs, methodArgs);
                        if (callee != null)
                        {
                            if (callee is MethodInfo { IsGenericMethod: true } gm && !gm.IsGenericMethodDefinition)
                            {
                                callee = gm.GetGenericMethodDefinition();
                            }
                            list.Add(callee);
                        }
                    }
                    catch (ArgumentException)
                    {
                    }
                    break;
                default:
                    i += 4;
                    break;
            }
        }
        return list;
    }
}
