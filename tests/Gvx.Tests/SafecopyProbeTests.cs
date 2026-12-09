// Pins how Gvx.Interop.SafecopyHost coexists with the .NET runtime's own
// SIGSEGV and SIGBUS handling, in the test process (JIT) and in the safecopy
// probe (tools/Gvx.SafecopyProbe.Cli) run under the JIT and as a Native AOT
// binary: managed null dereferences still raise NullReferenceException after
// recovered faults, and faults outside the safecopy routines end the process
// exactly as they do without the handler (GVX_SAFECOPY_DISABLE=1).

using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Interop;

namespace Gvx.Tests;

public sealed class SafecopyProbeTests
{
    private static string JitBinary()
    {
        string dir = AppContext.BaseDirectory.TrimEnd('/');
        string tfm = Path.GetFileName(dir);
        string cfg = Path.GetFileName(Path.GetDirectoryName(dir))!;
        string root = Path.GetFullPath(Golden.PathOf("..", ".."));
        return Path.Combine(root, "tools", "Gvx.SafecopyProbe.Cli", "bin", cfg, tfm, "safecopy-probe");
    }

    private static (int Code, string Out) Run(string binary, string mode, bool disable)
    {
        var psi = new ProcessStartInfo(binary, [mode])
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        psi.Environment["GVX_SAFECOPY_DISABLE"] = disable ? "1" : "0";
        // Keep crash dumps out of the test run.
        psi.Environment["DOTNET_DbgEnableMiniDump"] = "0";
        using Process p = Process.Start(psi)!;
        p.ErrorDataReceived += (_, _) => { };
        p.BeginErrorReadLine();
        string o = p.StandardOutput.ReadToEnd();
        Assert.True(p.WaitForExit(120_000), $"{mode} hung");
        return (p.ExitCode, o);
    }

    private static void Supported() =>
        Assert.SkipUnless(OperatingSystem.IsLinux() && RuntimeInformation.ProcessArchitecture == Architecture.X64, "the handler is installed on linux/amd64");

    [Fact]
    public void HandlerIsInstalledAndManagedNullStillThrows()
    {
        Supported();
        Assert.True(SafecopyHost.Enabled);
        Span<byte> sa = stackalloc byte[32];
        foreach (ulong sig in (ulong[])[7, 11])
        {
            sa.Clear();
            Assert.Equal(0, Posix.RawSyscall6(13, sig, default, sa, 8));
            Assert.Equal((ulong)SafecopyHost.Handler, BitConverter.ToUInt64(sa));
        }
        long m = Posix.Mmap(0, 8192, 3, 0x22, -1, 0);
        Assert.Equal(0, Posix.Mprotect((nint)m + 4096, 4096, 0));
        try
        {
            byte[] buf = new byte[8192];
            for (int i = 0; i < 3; i++)
            {
                ulong n = SafecopyHost.CopyIn(buf, (nint)m + 1, out SafecopyResult f);
                Assert.Equal(4095UL, n);
                Assert.Equal(11UL, f.Signal);
                object? o = i < 100 ? null : new object();
                Assert.Throws<NullReferenceException>(() => o!.GetHashCode());
                Assert.Throws<NullReferenceException>(() => ReadNullRef());
            }
        }
        finally
        {
            Posix.Munmap((nint)m, 8192);
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static long ReadNullRef() => Unsafe.NullRef<long>();

    [Fact]
    public void JitProbe()
    {
        Supported();
        string bin = JitBinary();
        Assert.True(File.Exists(bin), $"build tools/Gvx.SafecopyProbe.Cli first: {bin}");
        CheckProbe(bin);
    }

    [Fact]
    public void NativeAotProbe()
    {
        Supported();
        string root = Path.GetFullPath(Golden.PathOf("..", ".."));
        string dotnet = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") is { Length: > 0 } h ? h : "/root/.dotnet/dotnet";
        Assert.SkipUnless(File.Exists(dotnet), "the .NET SDK publishes the Native AOT probe");
        string outDir = Path.Combine(Path.GetTempPath(), $"sc-probe-aot-{Environment.ProcessId}");
        try
        {
            var psi = new ProcessStartInfo(dotnet, ["publish", Path.Combine(root, "tools", "Gvx.SafecopyProbe.Cli"), "-c", "Release", "-r", "linux-x64", "-o", outDir, "-v", "quiet", "-nologo"])
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            psi.RedirectStandardError = false;
            using (Process p = Process.Start(psi)!)
            {
                string o = p.StandardOutput.ReadToEnd();
                Assert.True(p.WaitForExit(600_000), "publish hung");
                Assert.True(p.ExitCode == 0, $"publish failed: {o}");
            }
            CheckProbe(Path.Combine(outDir, "safecopy-probe"));
        }
        finally
        {
            try
            {
                Directory.Delete(outDir, true);
            }
            catch (IOException)
            {
            }
        }
    }

    private static void CheckProbe(string bin)
    {
        (int code, string o) = Run(bin, "check", disable: false);
        Assert.Equal(0, code);
        const string round = "nre-object caught\nnre-ref caught\nsegv n=4086 sig=11 off=4096\nbus n=4096 sig=7 off=4096\nzero n=4046 sig=7 off=4096\n";
        Assert.Equal("enabled True\n" + round + round + round + "done\n", o);
        (code, o) = Run(bin, "check", disable: true);
        Assert.Equal(0, code);
        Assert.Equal("enabled False\n" + string.Concat(Enumerable.Repeat("nre-object caught\nnre-ref caught\n", 3)) + "done\n", o);
        // Faults outside the routines end the process as the runtime alone does.
        foreach (string mode in (string[])["bus", "segv", "overflow"])
        {
            (int with, string wo) = Run(bin, mode, disable: false);
            (int without, string so) = Run(bin, mode, disable: true);
            Assert.True(with != 0, $"{mode} exited 0: {wo}");
            Assert.Equal(without, with);
            Assert.Equal(so.Replace("enabled False", "enabled True", StringComparison.Ordinal), wo);
        }
    }
}
