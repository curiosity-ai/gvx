using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Gvx.Runsc;
using Gvx.Runsc.Autoplatform;
using Gvx.Runsc.Cmd.Util;
using Gvx.Runsc.Donation;
using Gvx.Runsc.Specutils;
using Gvx.Sentry.Platform.Platformdesc;
using Gvx.Specs;

namespace Gvx.Tests;

/// <summary>
/// Differential tests for runsc/autoplatform, runsc/cmd/util,
/// runsc/donation, and pkg/sentry/platform/platformdesc
/// (oracle/golden_runscmisc.go).
/// </summary>
public partial class RunscMiscGoldenTests
{
    private static IEnumerable<JsonElement> Cases(string dir, string file, string op)
    {
        foreach (string line in Golden.Lines(dir, file))
        {
            JsonElement e = JsonDocument.Parse(line).RootElement;
            if (e.GetProperty("op").GetString() == op)
            {
                yield return e;
            }
        }
    }

    private static string Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.String ? v.GetString()! : "";

    private static string[] Args(JsonElement e) =>
        e.TryGetProperty("args", out JsonElement v) ? [.. v.EnumerateArray().Select(x => x.GetString()!)] : [];

    private static string B(bool b) => b ? "true" : "false";

    private static string JsonStrings(IEnumerable<string>? l) =>
        l is null ? "null" : "[" + string.Join(',', l.Select(s => { var sb = new StringBuilder(); GoText.AppendJsonString(sb, s); return sb.ToString(); })) + "]";

    [Fact]
    public void AutoplatformMatchesGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "runsc/autoplatform is Linux only in Go");
        foreach (JsonElement c in Cases("autoplatform", "autoplatform.txt", "hypervisorFlagSet"))
        {
            Assert.Equal(Str(c, "out"), B(Autoplatform.HypervisorFlagSet(Args(c)[0])));
        }
        foreach (JsonElement c in Cases("autoplatform", "autoplatform.txt", "smbiosVMBitSet"))
        {
            Assert.Equal(Str(c, "out"), B(Autoplatform.SmbiosVMBitSet(Convert.FromHexString(Args(c)[0]))));
        }
        HostEnv[] envs = [new(false, false), new(true, false), new(false, true), new(true, true)];
        Assert.Equal(Cases("autoplatform", "autoplatform.txt", "hostEnv").Select(c => Str(c, "out")), envs.Select(e => e.ToString()));
        foreach (JsonElement c in Cases("autoplatform", "autoplatform.txt", "choosePlatform"))
        {
            string[] a = Args(c);
            var devices = a[2] == "null" ? [] : JsonSerializer.Deserialize<Dictionary<string, string>>(a[2])!;
            string[] fail = a[3].Length == 0 ? [] : a[3].Split(',');
            var probed = new List<string>();
            (string name, string device, List<string> skipped) = Autoplatform.ChoosePlatform(
                new HostEnv(a[0] == "true", a[1] == "true"),
                n => devices.TryGetValue(n, out string? d) ? d : "",
                p =>
                {
                    probed.Add(p.Name + "@" + p.Device);
                    return fail.Contains(p.Name) ? new InvalidOperationException("probe failed for " + p.Name) : null;
                });
            Assert.Equal(Str(c, "out"), $"{GoText.Quote(name)} {GoText.Quote(device)} {JsonStrings(skipped.Count == 0 ? null : skipped)} {JsonStrings(probed)}");
        }
        string tmp = Path.GetTempFileName();
        try
        {
            foreach (JsonElement c in Cases("autoplatform", "autoplatform.txt", "probePlatform"))
            {
                string[] a = Args(c);
                Exception? e = Autoplatform.ProbePlatform(new AutoPlatform(a[0], a[1].Replace("$TMP", tmp, StringComparison.Ordinal)));
                Assert.Equal(Str(c, "err"), e?.Message.Replace(tmp, "$TMP", StringComparison.Ordinal) ?? "");
            }
        }
        finally
        {
            File.Delete(tmp);
        }
        foreach (JsonElement c in Cases("autoplatform", "autoplatform.txt", "usesNvidiaGPU"))
        {
            string[] a = Args(c);
            Spec? spec = null;
            if (a[0] != "null")
            {
                spec = new Spec();
                Assert.Null(SpecJson.Unmarshal(Encoding.UTF8.GetBytes(a[0]), spec));
            }
            Assert.Equal(Str(c, "out"), B(Autoplatform.UsesNvidiaGPU(spec, SpecutilsGoldenTests.NewConf([.. a.Skip(1)]))));
        }
        Config conf = SpecutilsGoldenTests.NewConf(["--platform=systrap", "--platform_device_path=/d"]);
        Autoplatform.Resolve(conf, null);
        Assert.Equal(Str(Cases("autoplatform", "autoplatform.txt", "Resolve").Single(), "out"), conf.Platform + " " + conf.PlatformDevicePath);
    }

    [Fact]
    public void PlatformdescMatchesGo()
    {
        // platformdesc_amd64.go adds slimvm; platformdesc_arm64.txt comes
        // from the package without it.
        string file = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? "platformdesc_arm64.txt" : "autoplatform.txt";
        Assert.Equal(Str(Cases("autoplatform", file, "platformdesc.List").Single(), "out"), string.Join(' ', Platformdesc.List()));
        int n = 0;
        foreach (JsonElement c in Cases("autoplatform", file, "platformdesc.Lookup"))
        {
            Desc d = default;
            string err = "";
            try
            {
                d = Platformdesc.Lookup(Args(c)[0]);
            }
            catch (KeyNotFoundException e)
            {
                err = e.Message;
            }
            Assert.Equal(Str(c, "out"), $"{GoText.Quote(d.Device ?? "")} {B(d.Requirements.RequiresCapSysPtrace)} {B(d.Requirements.FrequentHostThreadWakeups)}");
            Assert.Equal(Str(c, "err"), err);
            n++;
        }
        Assert.Equal(5, n);
    }

    [GeneratedRegex("\"time\":\"[^\"]*\"")]
    private static partial Regex JsonTime();

    [Fact]
    public void UtilMatchesGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "runsc/cmd/util is Linux only in Go and reads PCI sysfs names");
        var allowed = new HashSet<ulong> { 0x5e, 0x63 };
        foreach (JsonElement c in Cases("runscutil", "util.txt", "IsPCIDeviceDirTPU"))
        {
            string root = Directory.CreateTempSubdirectory("gvx-util-").FullName;
            try
            {
                if (c.TryGetProperty("setup", out JsonElement setup))
                {
                    foreach (JsonElement ent in setup.EnumerateArray())
                    {
                        string p = Path.Combine(root, ent[1].GetString()!);
                        Directory.CreateDirectory(Path.GetDirectoryName(p)!);
                        File.WriteAllText(p, ent[2].GetString());
                    }
                }
                Assert.Equal(Str(c, "out"), B(Util.IsPCIDeviceDirTPU(Path.Combine(root, Args(c)[0]), allowed)));
            }
            finally
            {
                Directory.Delete(root, recursive: true);
            }
        }
        foreach (JsonElement c in Cases("runscutil", "util.txt", "IsTPUDeviceValid"))
        {
            bool ok = false;
            string err = "";
            try
            {
                ok = Util.IsTPUDeviceValid(Args(c)[0]);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                err = e.Message;
            }
            Assert.Equal(Str(c, "out"), B(ok));
            Assert.Equal(Str(c, "err"), err);
        }
        var buf = new MemoryStream();
        Util.ErrorLogger = buf;
        int status;
        try
        {
            status = (int)Util.Errorf("bad thing <&> 7");
        }
        finally
        {
            Util.ErrorLogger = null;
        }
        string json = JsonTime().Replace(Encoding.UTF8.GetString(buf.ToArray()), "\"time\":\"T\"");
        Assert.Equal(Str(Cases("runscutil", "util.txt", "Errorf").Single(), "out"), $"{status} {json}");
        (string id, Spec? spec) = new TestInternalCommand().FetchSpec(SpecutilsGoldenTests.NewConf(null), new FlagSet("x", ErrorHandling.ContinueOnError));
        Assert.Equal(Str(Cases("runscutil", "util.txt", "InternalSubCommand").Single(), "out"), $"{GoText.Quote(id)} {B(spec is null)} <nil>");
    }

    [Fact]
    public void DonationMatchesGo()
    {
        string tmp = Directory.CreateTempSubdirectory("gvx-donation-").FullName;
        try
        {
            FileStream Open(string name) => new(Path.Combine(tmp, name), FileMode.Create, FileAccess.ReadWrite);
            string State(ExecCmd cmd) => JsonStrings(cmd.Args) + " " + JsonStrings(cmd.ExtraFiles.Count == 0 ? null : cmd.ExtraFiles.Select(f => Path.GetFileName(f.Name)));
            var a = new Agency();
            FileStream f1 = Open("f1"), f2 = Open("f2"), f3 = Open("f3");
            a.Donate("one", f1, null, f2);
            a.DonateAndClose("three", f3);
            a.DonateAndClose("none");
            a.DonateLogFile("empty", "", FileMode.Append, FileAccess.Write, new DefaultLogFileOpts());
            var opts = new LogFileOpts { Command = "boot", Timestamp = new DateTime(2025, 1, 2, 3, 4, 5, DateTimeKind.Utc).AddTicks(60) };
            a.DonateDebugLogFile("debug-log", tmp + "/logs/", opts);
            a.DonateDebugLogFile("empty-debug", "", opts);
            var cmd = new ExecCmd();
            cmd.Args.AddRange(["runsc", "boot"]);
            int next = a.Transfer(cmd, 3);
            Assert.Equal(Str(Cases("donation", "donation.txt", "Transfer").Single(), "out"), $"{next} {State(cmd)}");
            next = a.Transfer(cmd, next);
            Assert.Equal(Str(Cases("donation", "donation.txt", "Transfer.again").Single(), "out"), $"{next} {State(cmd)}");
            next = Agency.DonateAndTransferCustomFiles(cmd, next, new Dictionary<int, FileStream> { [9] = Open("custom") });
            Assert.Equal(Str(Cases("donation", "donation.txt", "DonateAndTransferCustomFiles").Single(), "out"), $"{next} {State(cmd)}");
            Agency.LogDonations(cmd);
            a.Close();
            Assert.Equal(Str(Cases("donation", "donation.txt", "Close").Single(), "out"), $"{B(!f1.SafeFileHandle.IsClosed)} {B(!f3.SafeFileHandle.IsClosed)}");
            string logs = string.Join(' ', Directory.EnumerateFiles(Path.Combine(tmp, "logs")).Select(Path.GetFileName).Order(StringComparer.Ordinal));
            Assert.Equal(Str(Cases("donation", "donation.txt", "DebugLogFile").Single(), "out"), logs);
            foreach (FileStream f in cmd.ExtraFiles)
            {
                f.Dispose();
            }
        }
        finally
        {
            Directory.Delete(tmp, recursive: true);
        }
    }

    // An internal command with no behavior, to call the inherited FetchSpec.
    private sealed class TestInternalCommand : InternalSubCommand
    {
        public override string Name() => "test";

        public override string Synopsis() => "";

        public override string Usage() => "";

        public override void SetFlags(FlagSet f)
        {
        }

        public override Gvx.Runsc.Subcommands.ExitStatus Execute(FlagSet f, params object?[] args) => Gvx.Runsc.Subcommands.ExitStatus.ExitSuccess;
    }
}
