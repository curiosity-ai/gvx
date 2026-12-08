// Port of runsc/specutils/namespace.go.
//
// StartInNS, SetUIDGIDMappings, and MaybeRunAsRoot start processes with
// clone flags and ID mappings (Go's exec.Cmd SysProcAttr), which .NET's
// Process cannot express; they are not ported yet.

using System.Buffers.Binary;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Specs;
using LinuxAbi = Gvx.Abi.Linux;

namespace Gvx.Runsc.Specutils;

public static partial class Specutils
{
    /// <summary>The file name of the null network namespace bind mount.</summary>
    public const string NullNetNSFilename = "null-netns";

    /// <summary>Returns the clone flag of a namespace type. Throws for unknown types, as Go panics.</summary>
    public static ulong NsCloneFlag(string nst) => nst switch
    {
        SpecsGo.IPCNamespace => LinuxAbi.CLONE_NEWIPC,
        SpecsGo.MountNamespace => LinuxAbi.CLONE_NEWNS,
        SpecsGo.NetworkNamespace => LinuxAbi.CLONE_NEWNET,
        SpecsGo.PIDNamespace => LinuxAbi.CLONE_NEWPID,
        SpecsGo.UTSNamespace => LinuxAbi.CLONE_NEWUTS,
        SpecsGo.UserNamespace => LinuxAbi.CLONE_NEWUSER,
        SpecsGo.CgroupNamespace => LinuxAbi.CLONE_NEWCGROUP,
        _ => throw new InvalidOperationException($"unknown namespace {nst}"),
    };

    /// <summary>Returns the path of the current thread's namespace of type nst. Throws for unknown types.</summary>
    public static string NsPath(string nst)
    {
        const string Base = "/proc/thread-self/ns";
        return nst switch
        {
            SpecsGo.CgroupNamespace => GoPath.Join(Base, "cgroup"),
            SpecsGo.IPCNamespace => GoPath.Join(Base, "ipc"),
            SpecsGo.MountNamespace => GoPath.Join(Base, "mnt"),
            SpecsGo.NetworkNamespace => GoPath.Join(Base, "net"),
            SpecsGo.PIDNamespace => GoPath.Join(Base, "pid"),
            SpecsGo.UserNamespace => GoPath.Join(Base, "user"),
            SpecsGo.UTSNamespace => GoPath.Join(Base, "uts"),
            _ => throw new InvalidOperationException($"unknown namespace {nst}"),
        };
    }

    /// <summary>Returns the namespace of type nst in the spec, if any.</summary>
    public static bool GetNS(string nst, Spec s, out LinuxNamespace ns)
    {
        foreach (LinuxNamespace n in s.Linux?.Namespaces ?? [])
        {
            if (n.Type == nst)
            {
                ns = n;
                return true;
            }
        }
        ns = new LinuxNamespace();
        return false;
    }

    private static Errno SetNS(int fd, ulong nsType) =>
        HostErrno.FromResult(Posix.RawSyscall6(Sysno.Setns, (ulong)fd, nsType, 0, 0, 0, 0));

    /// <summary>
    /// Moves the current thread into the namespace ns.Path. Returns a function
    /// that restores the previous namespace. The caller must keep the thread
    /// (Go: runtime.LockOSThread).
    /// </summary>
    public static Func<Exception?> ApplyNS(LinuxNamespace ns)
    {
        Log.Infof($"Applying namespace {ns.Type} at path {GoText.Quote(ns.Path)}");
        int newNS;
        try
        {
            newNS = GoOs.Open(ns.Path, 0, 0);
        }
        catch (GoPathError e)
        {
            throw new RunscException($"error opening {GoText.Quote(ns.Path)}: {e.Message}", e);
        }
        try
        {
            string curPath = NsPath(ns.Type);
            int oldNS;
            try
            {
                oldNS = GoOs.Open(curPath, 0, 0);
            }
            catch (GoPathError e)
            {
                throw new RunscException($"error opening {GoText.Quote(curPath)}: {e.Message}", e);
            }
            ulong flag = NsCloneFlag(ns.Type);
            Errno err = SetNS(newNS, flag);
            if (err != Errno.NOERRNO)
            {
                Posix.Close(oldNS);
                throw new RunscException($"error setting namespace of type {ns.Type} and path {GoText.Quote(ns.Path)}: {err.SyscallMessage()}");
            }
            return () =>
            {
                Log.Infof($"Restoring namespace {ns.Type}");
                try
                {
                    Errno e = SetNS(oldNS, flag);
                    return e == Errno.NOERRNO ? null : new RunscException($"error restoring namespace: of type {ns.Type}: {e.SyscallMessage()}");
                }
                finally
                {
                    Posix.Close(oldNS);
                }
            };
        }
        finally
        {
            Posix.Close(newNS);
        }
    }

    /// <summary>
    /// Reports whether the current process has all the capabilities in its
    /// effective set (Go: HasCapabilities via capget(2)).
    /// </summary>
    public static bool HasCapabilities(params ReadOnlySpan<int> caps)
    {
        // _LINUX_CAPABILITY_VERSION_3: two 32-bit words per set.
        Span<byte> hdr = stackalloc byte[8];
        BinaryPrimitives.WriteUInt32LittleEndian(hdr, 0x20080522);
        Span<byte> data = stackalloc byte[24];
        if (Posix.Capget(hdr, data) < 0)
        {
            return false;
        }
        // Each data element is {effective, permitted, inheritable}.
        ulong effective = BinaryPrimitives.ReadUInt32LittleEndian(data) |
            (ulong)BinaryPrimitives.ReadUInt32LittleEndian(data[12..]) << 32;
        foreach (int c in caps)
        {
            if (c is < 0 or >= 64 || (effective & (1UL << c)) == 0)
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>Reports whether the user namespace allows setgroups.</summary>
    public static bool SetgroupsAllowed()
    {
        byte[] policy;
        try
        {
            policy = GoOs.ReadFile("/proc/self/setgroups");
        }
        catch (GoPathError e)
        {
            Log.Warningf($"Failed to read the user namespace setgroups policy; err: {e.Message}");
            return false;
        }
        return GoText.TrimSpace(System.Text.Encoding.UTF8.GetString(policy)) == "allow";
    }

    /// <summary>Unmounts the null network namespace bind mount until no mount is left.</summary>
    public static void UnmountNullNetNS(string sharedRootDir)
    {
        byte[] path = GoOs.CString(GoPath.Join(sharedRootDir, NullNetNSFilename));
        while (Posix.Umount2(path, LinuxAbi.MNT_DETACH) == 0)
        {
        }
    }

    /// <summary>Returns the namespace types runsc knows.</summary>
    public static List<string> KnownNamespaces() =>
    [
        SpecsGo.CgroupNamespace,
        SpecsGo.IPCNamespace,
        SpecsGo.MountNamespace,
        SpecsGo.NetworkNamespace,
        SpecsGo.PIDNamespace,
        SpecsGo.UserNamespace,
        SpecsGo.UTSNamespace,
    ];
}
