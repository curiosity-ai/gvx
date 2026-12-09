// Tests the seccomp programs that the gofer and the netgofer install
// (src/Gvx.Runsc/DotnetFilters.cs, runsc/gofer/filter) against the calls the
// .NET runtime makes after the filters are in place.

using Gvx.Abi;
using Gvx.Bpf;
using Gvx.Runsc;
using Gvx.Seccomp;
using BpfPkg = Gvx.Bpf.Bpf;
using FsOptions = Gvx.Runsc.Gofer.Fs.Filter.Config.Options;
using GoferFilter = Gvx.Runsc.Gofer.Filter.Filter;
using HostFSAccess = Gvx.Runsc.Gofer.Fs.Filter.Config.HostFSAccess;
using NetOptions = Gvx.Runsc.Gofer.Net.Filter.Config.Options;
using NetMode = Gvx.Runsc.Gofer.Net.Filter.Config.Mode;
using SeccompPkg = Gvx.Seccomp.Seccomp;
using Sysno = Gvx.Host.Sysno;

namespace Gvx.Tests;

public sealed class DotnetFiltersTests
{
    // AT_FDCWD as the 32-bit int the kernel compares.
    private const ulong AtFdcwd = 0xFFFFFF9C;

    private static uint Verdict(Gvx.Seccomp.Program prog, long nr, params ulong[] args)
    {
        Instruction[] insns = prog.Build(out _);
        Gvx.Bpf.Program p = BpfPkg.Compile(insns, false);
        var d = new SeccompData { Nr = (int)nr, Arch = SeccompPkg.LinuxAuditArch };
        for (int i = 0; i < args.Length; i++)
        {
            d.Args[i] = args[i];
        }
        byte[] input = new byte[64];
        SeccompPkg.DataAsBPFInput(in d, input);
        Assert.True(BpfPkg.TryExec<NativeEndian>(p, input, out uint v, out Error e), $"exec error {e.Code} at {e.PC}");
        return v;
    }

    private static Gvx.Seccomp.Program[] Programs() =>
    [
        // The lisafs gofer of a read-only host rootfs (sandboxe2e lisafs-host-build).
        GoferFilter.BuildProgram(new FsOptions { HostFS = HostFSAccess.ReadOnly }, new ProgramOptions()),
        GoferFilter.BuildProgram(new FsOptions { HostFS = HostFSAccess.ReadWrite }, new ProgramOptions()),
        GoferFilter.BuildProgram(new NetOptions { Mode = NetMode.Proxy }, new ProgramOptions()),
        GoferFilter.BuildProgram(new NetOptions { Mode = NetMode.Passt }, new ProgramOptions()),
    ];

    /// <summary>
    /// The GC measures memory load on whichever thread starts a collection,
    /// a lisafs channel thread included: it opens /proc/meminfo, which the
    /// gofer's openat rule allows, and reads it with getline. glibc 2.39 sizes
    /// the stream buffer with fstat(2) (syscall 5 on amd64), which Go's gofer
    /// rules lack. The gofer died with SIGSYS, and the Sentry's gofer monitor
    /// killed the container (sandboxe2e lisafs-host-build, exit 137).
    /// </summary>
    [Fact]
    public void GoferAllowsTheGCMemInfoRead()
    {
        foreach (Gvx.Seccomp.Program prog in Programs())
        {
            Assert.Equal(Linux.SECCOMP_RET_ALLOW, Verdict(prog, Sysno.Fstat, 294));
            Assert.Equal(Linux.SECCOMP_RET_ALLOW, Verdict(prog, Sysno.Newfstatat, 294, 0, 0, (ulong)Linux.AT_EMPTY_PATH));
        }
        Gvx.Seccomp.Program fs = Programs()[0];
        Assert.Equal(Linux.SECCOMP_RET_ALLOW, Verdict(fs, Sysno.Openat, AtFdcwd, 0x1000, (ulong)Linux.O_RDONLY));
        Assert.Equal(Linux.SECCOMP_RET_ALLOW, Verdict(fs, Sysno.Read, 294, 0x1000, 1024));
    }

    [Fact]
    public void FstatNeedsADescriptor()
    {
        foreach (Gvx.Seccomp.Program prog in Programs())
        {
            Assert.Equal(Linux.SECCOMP_RET_KILL_PROCESS, Verdict(prog, Sysno.Fstat, AtFdcwd));
        }
    }
}
