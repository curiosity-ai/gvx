// The NAT blob and compatibility log cases of tests/golden/runscboot/boot.txt
// (oracle/bootshadow/emit_leftovers.go), replayed by
// RunscBootGoldenTests.BootMatchesGo.

using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Gvx.Abi;
using Gvx.Marshalling;
using Gvx.Runsc.Boot;
using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Sentry.Arch.Proto;
using Gvx.Sentry.Unimpl.Proto;
using Microsoft.Win32.SafeHandles;
using NetfilterPkg = Gvx.Sentry.Socket.Netfilter.Netfilter;
using StracePkg = Gvx.Sentry.Strace.Strace;

namespace Gvx.Tests;

public sealed partial class RunscBootGoldenTests
{
    // A file at offset 0 holding blob; its path is gone.
    private static SafeFileHandle BlobFile(byte[] blob)
    {
        string path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, blob);
            return File.OpenHandle(path, System.IO.FileMode.Open, FileAccess.Read);
        }
        finally
        {
            File.Delete(path);
        }
    }

    // case nat N: netargs, natblob <files> <hex>, then the result, the stack,
    // and the nat table read back.
    private static void NatCase(string[] lines, int i, List<string> got)
    {
        got.Add(lines[i]);
        got.Add(lines[i + 1]);
        got.Add(lines[i + 2]);
        var args = JsonSerializer.Deserialize(lines[i + 1]["netargs ".Length..], SentryapiJson.Default.CreateLinksAndRoutesArgs)!;
        string[] blobLine = lines[i + 2].Split(' ');
        int files = int.Parse(blobLine[1], CultureInfo.InvariantCulture);
        byte[] blob = Convert.FromHexString(blobLine.Length > 2 ? blobLine[2] : "");
        var handles = new SafeFileHandle[files];
        for (int k = 0; k < files; k++)
        {
            handles[k] = BlobFile(blob);
        }
        args.Files = handles;
        try
        {
            var s = NewCreator().NewEmptySandboxNetworkStack().TcpipStack;
            string err = "";
            try
            {
                new Network { Stack = s }.CreateLinksAndRoutes(args);
            }
            catch (InvalidOperationException e)
            {
                err = e.Message;
            }
            got.Add($"result {Q(err)}");
            DumpStack(s, got);
            Array32<byte> name = default;
            name[0] = (byte)'n';
            name[1] = (byte)'a';
            name[2] = (byte)'t';
            if (!NetfilterPkg.ConvertNetstackToBinary4(s, name, out KernelIPTGetEntries? entries, out IPTGetinfo info))
            {
                got.Add("natread (no nat table)");
                return;
            }
            got.Add($"natinfo {Hex(Marshaller.Marshal(info))}");
            byte[] eb = new byte[entries!.SizeBytes()];
            entries.MarshalBytes(eb);
            got.Add($"natentries {Hex(eb)}");
        }
        finally
        {
            foreach (SafeFileHandle h in handles)
            {
                h.Dispose();
            }
        }
    }

    // Records the messages of a compat emitter's sink as "<level> <message>".
    private sealed class CompatCapture : ILogger
    {
        public readonly List<string> Lines = [];

        public bool IsLogging(LogLevel level) => level <= LogLevel.Info;

        public bool ShouldEmit(LogLevel level) => IsLogging(level);

        public void Emit(LogLevel level, string message, string? file, int line) =>
            Lines.Add($"{(uint)level} {message}");
    }

    private static string QList(List<string> l) => "[" + string.Join(' ', l.Select(Q)) + "]";

    private static Registers CompatRegs(ulong sysno, ReadOnlySpan<ulong> a) => new()
    {
        Amd64 = new AMD64Registers
        {
            OrigRax = sysno,
            Rdi = a[0],
            Rsi = a[1],
            Rdx = a[2],
            R10 = a[3],
            R8 = a[4],
            R9 = a[5],
        },
    };

    // case compat: one line per event, until the next case.
    private static int CompatCase(string[] lines, int i, List<string> got)
    {
        got.Add(lines[i]);
        Assert.True(StracePkg.Lookup(Gvx.Abi.OS.Linux, Gvx.Sentry.Arch.Arch.AMD64, out var nameMap));
        var sink = new CompatCapture();
        var ce = new CompatEmitter(sink, nameMap!, CompatArch.Amd64);
        Assert.Null(ce.Emit(new Registers(), out bool hang));
        got.Add($"compatother {B(hang)} \"\"");
        i += 2;
        for (; i < lines.Length && lines[i].StartsWith("compat ", StringComparison.Ordinal); i++)
        {
            string[] f = lines[i].Split(' ', 4);
            ulong sysno = ulong.Parse(f[1], CultureInfo.InvariantCulture);
            ulong[] a = f[2].Split(',').Select(x => ulong.Parse(x, CultureInfo.InvariantCulture)).ToArray();
            sink.Lines.Clear();
            Assert.Null(ce.Emit(new UnimplementedSyscall { Tid = 7, Registers = CompatRegs(sysno, a) }, out hang));
            got.Add($"compat {f[1]} {f[2]} {B(hang)} \"\" {QList(sink.Lines)}");
        }
        Assert.Null(ce.Close());
        return i;
    }

    [GeneratedRegex("\"time\":\"[^\"]*\"")]
    private static partial Regex CompatTime();

    [GeneratedRegex("\"log\":\"[A-Za-z0-9_.]+:[0-9]+\\] ")]
    private static partial Regex CompatCaller();

    // case compatlog: messages also go to the user log in Kubernetes JSON.
    private static string CompatLogCase()
    {
        string path = Path.GetTempFileName();
        try
        {
            using SafeFileHandle f = File.OpenHandle(path, System.IO.FileMode.Open, FileAccess.ReadWrite);
            int fd = Gvx.Interop.Posix.Dup((int)f.DangerousGetHandle());
            Assert.True(fd >= 0);
            // The emitter owns fd from here on.
            var ce = CompatEmitter.New(fd, CompatArch.Amd64);
            ce.Emit(new UnimplementedSyscall { Tid = 1, Registers = CompatRegs(16, [0, 0x5401, 0, 0, 0, 0]) }, out _);
            ce.Emit(new UnimplementedSyscall { Tid = 1, Registers = CompatRegs(999, [0x10, 0, 0, 0, 0, 0]) }, out _);
            string s = CompatTime().Replace(File.ReadAllText(path), "\"time\":\"$$TIME\"");
            return $"compatlog {Q(CompatCaller().Replace(s, "\"log\":\"$$FILE:$$LINE] "))}";
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void PluginNetworkWithoutStackHasNoStack()
    {
        // Go's default build registers no plugin stack, and boots the root
        // network namespace without one (newRootNetworkNamespace).
        Assert.Null(Gvx.Sentry.Socket.Plugin.Plugin.GetPluginStack());
        var ns = Loader.NewRootNetworkNamespace(NewConf("[\"--network=plugin\"]"), Gvx.Sentry.Kernel.Auth.UserNamespace.NewRootUserNamespace(), null!);
        Assert.Null(ns.Stack());
    }
}
