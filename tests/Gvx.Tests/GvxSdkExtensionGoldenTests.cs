// Replays tests/golden/gvxsdk/ext.txt (oracle/gvxsdkgolden/
// extension_golden_test.go): the extension runner helpers of pkg/gvx, and
// tests/golden/gvxhost/helperwin.txt (oracle/gvxhelperwinshadow): the pure
// parts of helper_proc_windows.go.

using System.Text;
using Gvx.Errors;
using Gvx.Sdk;
using Xunit;

namespace Gvx.Tests;

[Collection(GvxSdkExtensionGoldenTests.Name)]
public sealed class GvxSdkExtensionGoldenTests
{
    /// <summary>The tests share the process-wide lockdown grants.</summary>
    public const string Name = "GvxSdkExtensionGrants";

    private static string B(bool b) => b ? "true" : "false";

    private sealed class GoldenExt(string name, string fail, List<string> seen) : IExtension
    {
        public string Name() => name;

        public void Validate(ValidationEnv env)
        {
            seen.Add($"{name}:{env.GOOS}/{env.GOARCH}/{env.Platform}/{env.NetworkMode}/{B(env.HasCheckpoint)}/{B(env.IsRestore)}");
            if (fail.Length != 0)
            {
                throw new GvxException(fail);
            }
        }

        public IBoundExtension? OpenPreLockdown(CancellationToken ct, PreLockdownEnv env) => throw new GvxException("not opened");
    }

    [Fact]
    public void RunnerHelpersMatchGo()
    {
        var got = new List<string>();
        (string Name, (string Name, string Fail)?[]? Exts, string Platform, string Network, string Ckpt, bool Restore)[] cases =
        [
            ("none", null, "", "", "", false),
            ("one", [("gpu", "")], "systrap", "none", "", false),
            ("trimmed", [("  gpu  ", ""), ("tpu", "")], "auto", "nat", "/ckpt", true),
            ("nil", [("a", ""), null], "", "", "", false),
            ("empty", [("a", ""), (" \t", "")], "", "", "", false),
            ("dup", [("a", ""), ("b", ""), (" a", "")], "", "", "", false),
            ("fails", [("a", ""), ("b", "boom"), ("c", "")], "", "", "", false),
        ];
        foreach (var c in cases)
        {
            var seen = new List<string>();
            var cfg = new Config { Platform = c.Platform, NetworkMode = c.Network, CheckpointDir = c.Ckpt };
            if (c.Exts is not null)
            {
                cfg.Extensions = [.. c.Exts.Select(e => e is { } x ? new GoldenExt(x.Name, x.Fail, seen) : null!)];
            }
            string err = "";
            bool invalid = false;
            try
            {
                GvxSdk.ValidateConfigExtensions(cfg, c.Restore, "linux", "amd64");
            }
            catch (GvxException e)
            {
                err = e.Message;
                invalid = GvxErrors.Is(e, GvxErrors.ErrInvalidConfig);
            }
            got.Add($"validate {c.Name} err={GoText.Quote(err)} invalid={B(invalid)} env={string.Join(',', seen)}");
        }
        foreach (string p in new[] { "hvf", "whpx", "systrap", "kvm", "" })
        {
            got.Add($"align {GoText.Quote(p)} {GvxSdk.HostMappingAlignForPlatform(p, Environment.SystemPageSize)}");
        }
        GvxSdk.ResetProcessExtensionLockdownForTest();
        try
        {
            void Grant(string step, params long[] fds) =>
                got.Add($"grant {step} {B(GvxSdk.ExtensionLockdownGrantSatisfied(new ExtensionLockdown { RecvMsgFDs = [.. fds] }))}");
            Grant("empty-before");
            Grant("fd3-before", 3);
            GvxSdk.RecordProcessExtensionLockdown([3, -1, 5, 3]);
            Grant("empty");
            Grant("fd3", 3);
            Grant("fd3-5", 3, 5);
            Grant("fd4", 4);
            Grant("fd-1", -1);
            GvxSdk.RecordProcessExtensionLockdown([4]);
            Grant("fd4-after-second-record", 4);
        }
        finally
        {
            GvxSdk.ResetProcessExtensionLockdownForTest();
        }
        Assert.Equal(Golden.Lines("gvxsdk", "ext.txt"), got);
    }

    [Fact]
    public void WindowsHelperLogicMatchesGo()
    {
        string astral = char.ConvertFromUtf32(0x1f600);
        List<string>?[] envs = [null, [], [""], ["A=1"], ["A=1", "", "B=two words", "C=\u00e9" + astral], ["", ""]];
        string[][] args =
        [
            [],
            [@"C:\bin\helper.exe"],
            [@"C:\Program Files\gvx\helper.exe", "--flag", "two words", ""],
            ["\"quoted\".exe", "a\"b", @"back\slash", @"trail\", @"sp ace\", "x\\\"y", "tab\there"],
            ["", "a"],
            ["pro\"g", "c:\\x\\\\\""],
            ["ctl\u0001", "plain"],
        ];
        var got = new List<string>();
        foreach (List<string>? env in envs)
        {
            var hex = new StringBuilder();
            foreach (char u in HelperProcess.BuildUTF16EnvBlock(env ?? []))
            {
                hex.Append(((int)u).ToString("x4", System.Globalization.CultureInfo.InvariantCulture));
            }
            got.Add($"envblock {GoText.Quote(string.Join('|', env ?? []))} {hex}");
        }
        foreach (string[] a in args)
        {
            got.Add($"cmdline {GoText.Quote(string.Join('|', a))} {GoText.Quote(HelperProcess.ComposeCommandLine(a))}");
        }
        got.Add($"const helperDisableMaxPrivilege {HelperProcess.HelperDisableMaxPrivilege}");
        got.Add($"const helperLowIntegritySID {GoText.Quote(HelperProcess.HelperLowIntegritySID)}");
        got.Add($"const helperJobLimitFlags {HelperProcess.HelperJobLimitFlags}");
        got.Add($"const helperJobUILimits {HelperProcess.HelperJobUILimits}");
        Assert.Equal(Golden.Lines("gvxhost", "helperwin.txt"), got);
    }

    [Fact]
    public void WindowsHelperInteropConstantsMatchGo()
    {
        var c = new Dictionary<string, long>();
        foreach (string line in Golden.Lines("gvxhost", "hostabi.txt"))
        {
            string[] w = line.Split(' ');
            if (w[0] == "const" && w[1] == "windows")
            {
                c[w[3]] = long.Parse(w[4], System.Globalization.CultureInfo.InvariantCulture);
            }
        }
        Assert.Equal(HelperProcess.HelperJobLimitFlags, c["JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE"] | c["JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION"]);
        Assert.Equal(HelperProcess.HelperJobUILimits, c["JOB_OBJECT_UILIMIT_HANDLES"] | c["JOB_OBJECT_UILIMIT_READCLIPBOARD"] | c["JOB_OBJECT_UILIMIT_WRITECLIPBOARD"]);
        Assert.Equal(0x4, c["CREATE_SUSPENDED"]);
        Assert.Equal(0x08000000, c["CREATE_NO_WINDOW"]);
        Assert.Equal(0x400, c["CREATE_UNICODE_ENVIRONMENT"]);
        Assert.Equal(4, c["JobObjectBasicUIRestrictions"]);
        Assert.Equal(9, c["JobObjectExtendedLimitInformation"]);
        Assert.Equal(0x2 | 0x1 | 0x8 | 0x80, c["TOKEN_DUPLICATE"] | c["TOKEN_ASSIGN_PRIMARY"] | c["TOKEN_QUERY"] | c["TOKEN_ADJUST_DEFAULT"]);
        Assert.Equal(0x20, c["SE_GROUP_INTEGRITY"]);
        Assert.Equal(25, c["TokenIntegrityLevel"]);
    }

    [Fact]
    public void LinuxHelperExitText()
    {
        Assert.Null(HelperProcess.ExitErrorText(0));
        Assert.Equal("exit status 3", HelperProcess.ExitErrorText(3 << 8));
        Assert.Equal("signal: killed", HelperProcess.ExitErrorText(9));
        Assert.Equal("signal: segmentation fault (core dumped)", HelperProcess.ExitErrorText(11 | 0x80));
    }
}

[CollectionDefinition(GvxSdkExtensionGoldenTests.Name, DisableParallelization = true)]
public sealed class GvxSdkExtensionGrantsCollection;
