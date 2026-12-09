// Replays hostinet.txt of oracle/hostgolden (written by
// oracle/syscallsgolden/hostinet_golden_test.go): syscalls on sockets of
// pkg/sentry/socket/hostinet against host sockets, in a fresh network
// namespace with only loopback up. The scripts run in a child of the test
// binary that the same command (unshare -n, or the fallback the golden
// names) puts in its own network namespace.

using System.Buffers.Binary;
using System.Diagnostics;
using Gvx.Interop;
using Gvx.Sentry.Socket.Hostinet;
using HostinetStack = Gvx.Sentry.Socket.Hostinet.Stack;

namespace Gvx.Tests;

[Trait("Category", HostGolden.Category)]
public sealed class HostinetHostGoldenTests
{
    private const string ChildEnv = "GVX_HOSTINET_CHILD";

    private static bool InChild => Environment.GetEnvironmentVariable(ChildEnv) == "1";

    private static string[] GoldenOrSkip()
    {
        string[] lines = HostGolden.Lines("hostinet");
        Assert.SkipWhen(lines.Length > 0 && lines[0].StartsWith("skip ", StringComparison.Ordinal), lines.Length > 0 ? lines[0] : "");
        Assert.StartsWith("netns ", lines[0], StringComparison.Ordinal);
        return lines;
    }

    [Fact]
    public async Task ScriptsMatchGoInNetworkNamespace()
    {
        Assert.SkipWhen(InChild, "this is the child process");
        string[] lines = GoldenOrSkip();
        string[] method = lines[0]["netns ".Length..].Split(' ');
        string dll = typeof(HostinetHostGoldenTests).Assembly.Location;
        string host = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") is { Length: > 0 } h ? h :
            Path.GetFileNameWithoutExtension(Environment.ProcessPath) == "dotnet" ? Environment.ProcessPath! : "dotnet";
        var psi = new ProcessStartInfo(method[0]) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        foreach (string a in method[1..])
        {
            psi.ArgumentList.Add(a);
        }
        // env passes the variables through sudo, which resets the environment.
        psi.ArgumentList.Add("env");
        psi.ArgumentList.Add($"{ChildEnv}=1");
        psi.ArgumentList.Add($"{HostGolden.Variable}={Environment.GetEnvironmentVariable(HostGolden.Variable)}");
        if (Environment.GetEnvironmentVariable("DOTNET_ROOT") is { Length: > 0 } root)
        {
            psi.ArgumentList.Add($"DOTNET_ROOT={root}");
        }
        foreach (string a in (ReadOnlySpan<string>)[host, dll, "-class", typeof(HostinetHostGoldenTests).FullName!])
        {
            psi.ArgumentList.Add(a);
        }
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(TimeSpan.FromMinutes(5));
        using Process child = Process.Start(psi)!;
        Task<string> err = child.StandardError.ReadToEndAsync(timeout.Token);
        Task<string> output = child.StandardOutput.ReadToEndAsync(timeout.Token);
        try
        {
            await child.WaitForExitAsync(timeout.Token);
        }
        catch (OperationCanceledException)
        {
            child.Kill(entireProcessTree: true);
            throw;
        }
        string text = await output + await err;
        Assert.True(child.ExitCode == 0 && text.Contains("Errors: 0, Failed: 0, Skipped: 1,", StringComparison.Ordinal),
            $"hostinet scripts in the child exited {child.ExitCode}:\n{text}");
    }

    // Sets IFF_UP on lo, as `ip link set lo up` does (Go: hostinetLoUp).
    private static void LoUp()
    {
        int fd = Posix.Socket(2 /* AF_INET */, 2 /* SOCK_DGRAM */ | 0x80000, 0);
        Assert.True(fd >= 0, $"socket: {fd}");
        try
        {
            Span<byte> ifr = stackalloc byte[40];
            ifr.Clear();
            "lo"u8.CopyTo(ifr);
            Assert.Equal(0, Posix.Ioctl(fd, 0x8913 /* SIOCGIFFLAGS */, ifr));
            BinaryPrimitives.WriteUInt16LittleEndian(ifr[16..], (ushort)(BinaryPrimitives.ReadUInt16LittleEndian(ifr[16..]) | 1 /* IFF_UP */));
            Assert.Equal(0, Posix.Ioctl(fd, 0x8914 /* SIOCSIFFLAGS */, ifr));
        }
        finally
        {
            Posix.Close(fd);
        }
    }

    [Fact]
    public void ChildReplay()
    {
        Assert.SkipUnless(InChild, $"runs in a network namespace through {nameof(ScriptsMatchGoInNetworkNamespace)}");
        string[] all = GoldenOrSkip();
        LoUp();
        Hostinet.Register();
        int i = 1;
        while (i < all.Length)
        {
            Assert.StartsWith("# ", all[i], StringComparison.Ordinal);
            string name = all[i][2..];
            int start = i + 1;
            int end = start;
            while (end < all.Length && !all[end].StartsWith("# ", StringComparison.Ordinal))
            {
                end++;
            }
            HostinetStack stack = HostinetStack.NewStack();
            Assert.Equal(Gvx.Errors.Errno.NOERRNO, stack.Configure(false));
            var f = new SyscallsTestFixture { NetStack = stack };
            f.Init();
            try
            {
                SyscallsGoldenTests.Replay(f, name, all[start..end], start);
            }
            finally
            {
                f.Close();
                stack.Destroy();
            }
            i = end;
        }
    }
}
