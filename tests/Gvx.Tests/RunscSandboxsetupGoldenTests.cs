using System.Globalization;
using System.Text.Json;
using Gvx.Runsc;
using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Runsc.Cmd.Sandboxsetup;
using Gvx.Runsc.Specutils;
using Gvx.Specs;
using SS = Gvx.Runsc.Cmd.Sandboxsetup.Sandboxsetup;

namespace Gvx.Tests;

/// <summary>Differential tests for runsc/cmd/sandboxsetup (oracle/sandboxsetupshadow).</summary>
public sealed class RunscSandboxsetupGoldenTests
{
    private static IEnumerable<JsonElement> Cases(string op)
    {
        foreach (string line in Golden.Lines("runschost", "sandboxsetup.txt"))
        {
            JsonElement e = JsonDocument.Parse(line).RootElement;
            if (e.GetProperty("op").GetString() == op)
            {
                yield return e;
            }
        }
    }

    private static string Str(JsonElement e, string n) => RunscHostGoldenTests.Str(e, n);

    private static string[] Args(JsonElement e) => RunscHostGoldenTests.Arr(e, "args");

    private static string Err(Action a)
    {
        try
        {
            a();
            return "";
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            return e.Message;
        }
    }

    private static string Caps(IEnumerable<int> caps) => "[" + string.Join(' ', caps.Select(Capabilities.CapName)) + "]";

    [Fact]
    public void MountFlagHelpersMatchGo()
    {
        foreach (JsonElement c in Cases("lockedMountFlags"))
        {
            string[] a = Args(c);
            Assert.Equal(Str(c, "out"), SS.LockedMountFlags(uint.Parse(a[0], CultureInfo.InvariantCulture), long.Parse(a[1], CultureInfo.InvariantCulture)).ToString(CultureInfo.InvariantCulture));
        }
        foreach (JsonElement c in Cases("msFlagsToMountAttr"))
        {
            (ulong set, ulong clr) = SS.MsFlagsToMountAttr(uint.Parse(Args(c)[0], CultureInfo.InvariantCulture));
            Assert.Equal(Str(c, "out"), $"{set} {clr}");
        }
    }

    [Fact]
    public void CapabilitiesMatchGo()
    {
        string names = string.Join(' ', SS.CapFromName.Select(kv => $"{kv.Key}={kv.Value}").Order(StringComparer.Ordinal));
        Assert.Equal(Str(Cases("CapFromName").Single(), "out"), names);
        foreach (JsonElement c in Cases("CapsFromNames"))
        {
            List<int> got = [];
            string err = Err(() => got = SS.CapsFromNames(Args(c)));
            Assert.Equal(Str(c, "out"), Caps(got));
            Assert.Equal(Str(c, "err"), err);
        }
        var setter = new Capabilities();
        setter.Set(CapType.Permitted, [0, 12, 39]);
        foreach (JsonElement c in Cases("TrimCaps"))
        {
            List<int> got = [];
            string err = Err(() => got = SS.TrimCaps(Args(c), setter));
            Assert.Equal(Str(c, "out"), Caps(got));
            Assert.Equal(Str(c, "err"), err);
        }
        var lc = new LinuxCapabilities { Bounding = ["b"], Effective = ["e"], Permitted = ["p"], Inheritable = ["i"], Ambient = ["a"] };
        Assert.Equal(Str(Cases("GetCaps").Single(), "out"), string.Join(' ', SS.AllCapTypes.Select(t => string.Join(',', SS.GetCaps(t, lc)!))));
    }

    [Fact]
    public void FlagValuesMatchGo()
    {
        foreach (JsonElement c in Cases("IntFlags"))
        {
            var v = new IntFlags();
            var errs = Args(c).Select(s => v.Set(s)).Where(e => e is not null).Select(e => e!.Message).ToList();
            Assert.Equal(Str(c, "out"), v.String() + " [" + string.Join(' ', v.GetArray()) + "]");
            Assert.Equal(Str(c, "err"), string.Join("; ", errs));
        }
        foreach (JsonElement c in Cases("FDMappings"))
        {
            var v = new FDMappings();
            var errs = Args(c).Select(s => v.Set(s)).Where(e => e is not null).Select(e => e!.Message).ToList();
            Assert.Equal(Str(c, "out"), v.String() + " [" + string.Join(' ', v.GetArray().Select(m => $"{{Guest:{m.Guest} Host:{m.Host}}}")) + "]");
            Assert.Equal(Str(c, "err"), string.Join("; ", errs));
        }
    }

    private static string MakeTree()
    {
        string tmp = GoOs.EvalSymlinks(Directory.CreateTempSubdirectory("gvx-sandboxsetup-").FullName);
        string[][] tree =
        [
            ["d", "root/a/b"], ["f", "root/a/file", "x"], ["l", "root/abs", "/a"], ["l", "root/rel", "a/b"],
            ["l", "root/up", "../../.."], ["l", "root/a/dot", "."], ["l", "root/loop1", "loop2"], ["l", "root/loop2", "loop1"],
            ["l", "root/tofile", "/a/file"], ["l", "root/a/b/back", "../file"], ["l", "root/dangling", "/missing/x"],
            ["d", "root/mnt/data/sub"], ["l", "root/mnt/link", "/mnt/data"],
        ];
        foreach (string[] e in tree)
        {
            string p = Path.Combine(tmp, e[1]);
            Directory.CreateDirectory(Path.GetDirectoryName(p)!);
            switch (e[0])
            {
                case "d":
                    Directory.CreateDirectory(p);
                    break;
                case "f":
                    File.WriteAllText(p, e[2]);
                    break;
                default:
                    File.CreateSymbolicLink(p, e[2]);
                    break;
            }
        }
        return tmp;
    }

    [Fact]
    public void PathsAndMountsMatchGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "Linux host paths");
        string tmp = MakeTree();
        string Rel(string s) => s.Replace(tmp, "$T", StringComparison.Ordinal);
        try
        {
            string root = Path.Combine(tmp, "root");
            foreach (JsonElement c in Cases("resolveSymlinks"))
            {
                string p = "";
                GoFileInfo? fi = null;
                string err = Err(() => p = SS.ResolveSymlinksImpl(root, root, Args(c).Length == 0 ? "" : Args(c)[0], 255, out fi));
                string desc = fi is { } f ? $"dir={(f.IsDir ? "true" : "false")}" : "nil";
                Assert.Equal(Str(c, "out"), Rel(p) + " " + desc);
                Assert.Equal(Str(c, "err"), Rel(err));
            }

            var confs = new GoferMountConfFlags();
            Assert.Null(confs.Set("lisafs:none,lisafs:self,erofs:none,none:memory,lisafs:anon"));
            List<Mount> mounts =
            [
                new() { Destination = "/proc", Type = "proc", Source = "proc" },
                new() { Destination = "/mnt/link/sub", Type = "bind", Source = "/src1", Options = ["rbind", "ro"] },
                new() { Destination = "/img", Type = "erofs", Source = "/img.erofs" },
                new() { Destination = "/tmpd", Type = "none", Source = "/src2", Options = ["bind"] },
                new() { Destination = "rel/back", Type = "bind", Source = "/src3", Options = ["overlayfs_stale_read"] },
            ];
            List<ResolvedMount> resolved = SS.ResolveMounts(new Config(), mounts, root, confs);
            Assert.Equal(Str(Cases("ResolveMounts").Single(), "out"), System.Text.Encoding.UTF8.GetString(SpecJson.MarshalList(resolved)));
            string mfile = Path.Combine(tmp, "mounts.json");
            int fd = GoOs.Open(mfile, Gvx.Abi.Linux.O_WRONLY | Gvx.Abi.Linux.O_CREAT | Gvx.Abi.Linux.O_TRUNC, 0x1a4);
            SS.WriteMounts(fd, resolved);
            Assert.Equal(Str(Cases("WriteMounts").Single(), "out"), File.ReadAllText(mfile));
            Assert.Equal(Str(Cases("ResolveMounts.loop").Single(), "err"), Rel(Err(() => SS.ResolveMounts(new Config(), [new Mount { Destination = "loop1/x", Type = "bind", Source = "/s" }], root, confs))));
            Assert.Equal(Str(Cases("AdjustMountOptions.missing").Single(), "err"), Err(() => SS.AdjustMountOptions(new Config(), Path.Combine(tmp, "missing"), ["a"])));
            Assert.Equal(Str(Cases("AdjustMountOptions.nil").Single(), "out"), RunscHostGoldenTests.JsonStrings(SS.AdjustMountOptions(new Config(), root, null)));

            string src = Path.Combine(tmp, "copy-src");
            File.WriteAllText(src, "payload\n");
            Assert.Equal("", Err(() => SS.CopyFile(Path.Combine(tmp, "copy-dst"), src)));
            Assert.Equal(Str(Cases("CopyFile").Single(), "out"), File.ReadAllText(Path.Combine(tmp, "copy-dst")));
            Assert.Equal(Str(Cases("CopyFile.missing").Single(), "err"), Rel(Err(() => SS.CopyFile(Path.Combine(tmp, "copy-dst2"), Path.Combine(tmp, "nope")))));
            Assert.Equal(Str(Cases("CopyFile.nodir").Single(), "err"), Rel(Err(() => SS.CopyFile(Path.Combine(tmp, "nodir/dst"), src))));
            foreach (JsonElement c in Cases("WaitForFD"))
            {
                string data = Args(c)[0];
                Assert.Equal(0, Gvx.Interop.Posix.Pipe2(Gvx.Abi.Linux.O_CLOEXEC, out int r, out int w));
                if (data.Length != 0)
                {
                    Gvx.Interop.Posix.Write(w, System.Text.Encoding.UTF8.GetBytes(data));
                }
                Gvx.Interop.Posix.Close(w);
                Assert.Equal(Str(c, "err"), Err(() => SS.WaitForFD(r, "sync FD")));
            }
        }
        finally
        {
            Directory.Delete(tmp, recursive: true);
        }
    }

    [Fact]
    public void DevicesAndArgsMatchGo()
    {
        foreach (JsonElement c in Cases("ShouldExposeDevice"))
        {
            string p = Args(c)[0];
            bool[][] combos = [[true, false, false], [false, true, false], [false, false, true], [true, true, true]];
            Assert.Equal(Str(c, "out"), string.Join(' ', combos.Select(b => SS.ShouldExposeDevice(p, b[0], b[1], b[2]) ? "true" : "false")));
        }
    }

    [Fact]
    public void PrepareArgsMatchesGo()
    {
        IReadOnlyList<string> saved = SS.OsArgs;
        try
        {
            SS.OsArgs = ["runsc", "--root=/r", "gofer", "--extra", "x"];
            foreach (JsonElement c in Cases("PrepareArgs"))
            {
                var fs = new FlagSet("gofer", ErrorHandling.ContinueOnError);
                fs.String("b", "", "");
                fs.String("a", "", "");
                fs.Bool("z", false, "");
                Assert.Null(fs.Parse(["--z", "--b=val", "--a", "q", "pos1", "pos2"]));
                var ov = Args(c).ToDictionary(kv => kv.Split('=')[0], kv => kv.Split('=')[1]);
                Assert.Equal(Str(c, "out"), RunscHostGoldenTests.JsonStrings(SS.PrepareArgs("gofer", fs, ov)));
            }
            SS.OsArgs = ["runsc", "--root=/r"];
            Assert.Equal(Str(Cases("PrepareArgs.nosub").Single(), "out"), RunscHostGoldenTests.JsonStrings(SS.PrepareArgs("gofer", new FlagSet("gofer", ErrorHandling.ContinueOnError), [])));
        }
        finally
        {
            SS.OsArgs = saved;
        }
    }

    [Fact]
    public void SlowDeepIdleModels()
    {
        Assert.True(SS.SlowDeepIdleModel(0x8f));
        Assert.False(SS.SlowDeepIdleModel(0x55));
    }
}
