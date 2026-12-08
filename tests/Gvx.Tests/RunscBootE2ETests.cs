// Boots a sandbox through the runsc/boot Loader: a tiny static init in an
// EROFS root with a tmpfs overlay, on the systrap platform (ptrace when
// systrap is unavailable), driven through the urpc control server as runsc
// drives it: StartRoot, then Wait. Go runs one platform per process, so the
// boot runs in a child process of the test binary.

using System.Buffers.Binary;
using System.Diagnostics;
using System.Formats.Tar;
using System.Runtime.InteropServices;
using Gvx.Runsc;
using Gvx.Runsc.Boot;
using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Runsc.Specutils;
using Gvx.Sentry.Control.Controlapi;
using Process = System.Diagnostics.Process;
using Gvx.Specs;
using Gvx.Urpc;

namespace Gvx.Tests;

public sealed class RunscBootE2ETests
{
    private const string ChildEnv = "GVX_BOOT_E2E_CHILD";

    private static bool InChild => Environment.GetEnvironmentVariable(ChildEnv) == "1";

    private static bool Host => OperatingSystem.IsLinux() && RuntimeInformation.ProcessArchitecture == Architecture.X64 && Environment.SystemPageSize == 4096;

    /// <summary>
    /// Closes descriptors this child inherited from the test host in the
    /// slots where the loader remaps stdio. runsc starts boot with only the
    /// descriptors it passes; a busy test host leaks others through exec.
    /// Inherited descriptors lack FD_CLOEXEC, which the runtime always sets.
    /// </summary>
    private static void CloseInheritedStdioSlots(int count)
    {
        const int startingStdioFD = 253; // boot.startingStdioFD
        for (int fd = startingStdioFD; fd < startingStdioFD + count; fd++)
        {
            int flags = Gvx.Interop.Posix.Fcntl(fd, Gvx.Abi.Linux.F_GETFD, 0);
            if (flags >= 0 && (flags & Gvx.Abi.Linux.FD_CLOEXEC) == 0)
            {
                Gvx.Interop.Posix.Close(fd);
            }
        }
    }

    /// <summary>A static amd64 ELF that calls exit_group(code).</summary>
    internal static byte[] ExitElf(byte code)
    {
        byte[] text = [0xbf, code, 0, 0, 0, 0xb8, 0xe7, 0, 0, 0, 0x0f, 0x05];
        var b = new byte[120 + text.Length];
        b[0] = 0x7f;
        b[1] = (byte)'E';
        b[2] = (byte)'L';
        b[3] = (byte)'F';
        b[4] = 2;
        b[5] = 1;
        b[6] = 1;
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(16), 2);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(18), 62);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(20), 1);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(24), 0x400000 + 120);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(32), 64);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(52), 64);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(54), 56);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(56), 1);
        Span<byte> ph = b.AsSpan(64);
        BinaryPrimitives.WriteUInt32LittleEndian(ph, 1);
        BinaryPrimitives.WriteUInt32LittleEndian(ph[4..], 5);
        BinaryPrimitives.WriteUInt64LittleEndian(ph[16..], 0x400000);
        BinaryPrimitives.WriteUInt64LittleEndian(ph[24..], 0x400000);
        BinaryPrimitives.WriteUInt64LittleEndian(ph[32..], (ulong)b.Length);
        BinaryPrimitives.WriteUInt64LittleEndian(ph[40..], (ulong)b.Length);
        BinaryPrimitives.WriteUInt64LittleEndian(ph[48..], 0x1000);
        text.CopyTo(b.AsSpan(120));
        return b;
    }

    // Writes an EROFS image with /init to a new file and returns its descriptor.
    private static int RootImage(string dir, byte code)
    {
        var tar = new MemoryStream();
        using (var w = new TarWriter(tar, TarEntryFormat.Pax, leaveOpen: true))
        {
            var init = new PaxTarEntry(TarEntryType.RegularFile, "init")
            {
                Mode = (UnixFileMode)0x1ED, // 0755
                DataStream = new MemoryStream(ExitElf(code)),
            };
            w.WriteEntry(init);
            foreach (string d in (string[])["etc", "tmp"])
            {
                w.WriteEntry(new PaxTarEntry(TarEntryType.Directory, d) { Mode = (UnixFileMode)0x1ED });
            }
        }
        tar.Position = 0;
        string path = Path.Combine(dir, "root.erofs");
        var handle = File.OpenHandle(path, FileMode.Create, FileAccess.ReadWrite);
        Gvx.Oci.Oci.CompileTarToEROFS(tar, new Gvx.Oci.FileImageFile(handle));
        handle.Dispose();
        int fd = Gvx.Interop.Posix.Open(System.Text.Encoding.UTF8.GetBytes(path), Gvx.Abi.Linux.O_RDONLY, 0);
        Assert.True(fd >= 0, $"open {path}: {fd}");
        return fd;
    }

    [Fact]
    public async Task BootInChildProcess()
    {
        Assert.SkipUnless(Host, "the boot test runs on linux/amd64 with 4 KiB pages");
        Assert.SkipWhen(InChild, "this is the child process");
        string dll = typeof(RunscBootE2ETests).Assembly.Location;
        string host = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") is { Length: > 0 } h ? h :
            Path.GetFileNameWithoutExtension(Environment.ProcessPath) == "dotnet" ? Environment.ProcessPath! : "dotnet";
        var psi = new ProcessStartInfo(host) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        foreach (string a in (ReadOnlySpan<string>)[dll, "-class", typeof(RunscBootE2ETests).FullName!])
        {
            psi.ArgumentList.Add(a);
        }
        psi.Environment[ChildEnv] = "1";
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
        Assert.SkipWhen(text.Contains("RunscBootE2ETests.Boot [SKIP]", StringComparison.Ordinal), $"the child skipped the boot:\n{text}");
        Assert.True(child.ExitCode == 0 && text.Contains("Errors: 0, Failed: 0,", StringComparison.Ordinal), $"boot test in the child exited {child.ExitCode}:\n{text}");
    }

    private static string PickPlatform()
    {
        // systrap needs seccomp user notifications and a few host features; fall back to ptrace.
        foreach (string name in (string[])["systrap", "ptrace"])
        {
            if (Gvx.Sentry.Platform.Platform.Lookup(name, out var ctor) is null)
            {
                try
                {
                    if (ctor!.New(new Gvx.Sentry.Platform.Options { ApplicationCores = 1 }, out var p) is null && p is not null)
                    {
                        return name;
                    }
                }
                catch (InvalidOperationException)
                {
                }
            }
        }
        return "";
    }

    [Fact]
    public void Boot()
    {
        Assert.SkipUnless(Host && InChild, $"runs in its own process through {nameof(BootInChildProcess)}");
        Gvx.Cpuid.Amd64.Cpuid.Initialize();
        BootRegistry.Register();
        string dir = Directory.CreateTempSubdirectory("boot_e2e_").FullName;
        try
        {
            Run(dir);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    private static void Run(string dir)
    {
        CloseInheritedStdioSlots(3);
        // The platform probe creates and drops one engine; the loader creates its own.
        string platform = PickPlatform();
        Assert.SkipWhen(platform.Length == 0, "neither systrap nor ptrace works on this host");

        var fs = new FlagSet("boot", ErrorHandling.ContinueOnError);
        Config.RegisterFlags(fs);
        Assert.Null(fs.Parse(["-platform=" + platform, "-network=none", "-directfs=false"]));
        Config conf = Config.NewFromFlags(fs);
        conf.DisableSeccomp = true;

        var spec = new Spec
        {
            Process = new Gvx.Specs.Process { Args = ["/init"], Cwd = "/", Env = ["PATH=/"] },
            Root = new Root { Path = "/" },
            Hostname = "sandbox",
        };
        var rootConf = new GoferMountConf();
        Assert.Null(rootConf.Set("erofs:memory"));

        int controllerFD = Gvx.Control.Server.CreateSocket(Path.Combine(dir, "ctl.sock"));
        int rootFD = RootImage(dir, 3);
        int[] stdio = new int[3];
        for (int i = 0; i < 3; i++)
        {
            stdio[i] = Gvx.Interop.Posix.Open("/dev/null"u8, Gvx.Abi.Linux.O_RDWR, 0);
        }
        var args = new LoaderArgs
        {
            ID = "e2e",
            Spec = spec,
            Conf = conf,
            ControllerFD = controllerFD,
            GoferFDs = [rootFD],
            StdioFDs = stdio,
            GoferMountConfs = [rootConf],
            NumCPU = 2,
        };
        Loader l = Loader.New(args);
        l.StartControlServer();
        Assert.Equal(Gvx.Errors.Errno.NOERRNO, Gvx.Control.Client.Client.ConnectTo(Path.Combine(dir, "ctl.sock"), out var client));
        var start = Task.Run(() =>
        {
            Empty e = new();
            client!.Call(Sentryapi.ContMgrRootContainerStart, "e2e", ref e, SentryapiJson.Default.String, SentryapiJson.Default.Empty);
        });
        l.WaitForStartSignal();
        l.Run();
        start.Wait(TimeSpan.FromMinutes(1));
        Assert.True(start.IsCompletedSuccessfully, start.Exception?.ToString());

        uint ws = 0;
        client!.Call(Sentryapi.ContMgrWait, "e2e", ref ws, SentryapiJson.Default.String, SentryapiJson.Default.UInt32);
        Assert.Equal(3u << 8, ws);
        long state = -1;
        client.Call(Sentryapi.ContMgrContainerRuntimeState, "e2e", ref state, SentryapiJson.Default.String, SentryapiJson.Default.Int64);
        Assert.Equal((long)ContainerRuntimeState.RuntimeStateStopped, state);
        Gvx.Sentry.Control.Controlapi.Process[] procs = [];
        client.Call(Sentryapi.ContMgrProcesses, "e2e", ref procs, SentryapiJson.Default.String, ControlapiJson.Default.ProcessArray);
        Assert.Empty(procs ?? []);
        var status = l.WaitExit();
        Assert.Equal(3u << 8, status.Value);
        client.Close();
        l.Destroy();
    }
}
