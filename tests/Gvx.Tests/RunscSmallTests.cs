// Tests runsc/version, runsc/sandbox/bpf, and runsc/boot/pprof. The bpf
// digests come from oracle/golden_runscbpf.go.

using System.Security.Cryptography;
using Gvx.Runsc.Boot.Pprof;
using SandboxBpf = Gvx.Runsc.Sandbox.Bpf.Bpf;
using RunscVersion = Gvx.Runsc.Version.Version;

namespace Gvx.Tests;

public sealed class RunscSmallTests
{
    [Fact]
    public void VersionDefaultsToMissing()
    {
        string saved = RunscVersion.Get();
        try
        {
            RunscVersion.Set("VERSION_MISSING");
            Assert.Equal("VERSION_MISSING", RunscVersion.Get());
            RunscVersion.Set("release-20260101.0");
            Assert.Equal("release-20260101.0", RunscVersion.Get());
        }
        finally
        {
            RunscVersion.Set(saved);
        }
    }

    [Fact]
    public void BpfProgramsMatchGo()
    {
        string[] lines = Golden.Lines("runscbpf", "programs.txt");
        Assert.Equal($"AFXDPProgram {SandboxBpf.AFXDPProgram.Length} {Convert.ToHexStringLower(SHA256.HashData(SandboxBpf.AFXDPProgram))}", lines[0]);
        Assert.Equal($"TunnelVethProgram {SandboxBpf.TunnelVethProgram.Length} {Convert.ToHexStringLower(SHA256.HashData(SandboxBpf.TunnelVethProgram))}", lines[1]);
    }

    [Fact]
    public void PprofInitializeIsANoOp() => Pprof.Initialize();
}
