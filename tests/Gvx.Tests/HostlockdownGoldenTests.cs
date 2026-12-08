// Replays tests/golden/hostlockdown/hostlockdown.jsonl, which
// oracle/golden_lockdown.go writes from the real pkg/hostlockdown code: the
// portable files plus the pure declarations of its Linux, macOS, and Windows
// files. File system cases rebuild the oracle's fixture in a temporary
// directory and run on Linux, where the oracle recorded them.

using System.Globalization;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Gvx.Hostlockdown;
using Gvx.Interop;
using HL = Gvx.Hostlockdown.Hostlockdown;

namespace Gvx.Tests;

[Collection("hostlockdown")]
public sealed class HostlockdownGoldenTests
{
    private static readonly List<JsonElement> s_records = Load();

    private static List<JsonElement> Load()
    {
        var list = new List<JsonElement>();
        foreach (string line in Golden.Lines("hostlockdown", "hostlockdown.jsonl"))
        {
            list.Add(JsonDocument.Parse(line).RootElement);
        }
        return list;
    }

    private static IEnumerable<JsonElement> Ops(string op) => s_records.Where(r => r.GetProperty("op").GetString() == op);

    private static string Str(JsonElement e, string name) => e.GetProperty(name).GetString()!;

    private static bool Bool(JsonElement e, string name) => e.GetProperty(name).GetBoolean();

    private static string[]? Strs(JsonElement e, string name)
    {
        JsonElement v = e.GetProperty(name);
        return v.ValueKind == JsonValueKind.Null ? null : v.EnumerateArray().Select(x => x.GetString()!).ToArray();
    }

    private static byte[] Hex(JsonElement e, string name) => Convert.FromHexString(Str(e, name));

    private static NetipAddr Addr(string s)
    {
        Assert.True(NetipAddr.TryParse(s, out NetipAddr a), s);
        return a;
    }

    private static string? ErrorOf(Action a)
    {
        try
        {
            a();
            return "";
        }
        catch (LockdownException e)
        {
            return e.Message;
        }
    }

    [Fact]
    public void ParseAllowedBindAddrs()
    {
        int n = 0;
        foreach (JsonElement r in Ops("parsebind"))
        {
            string[]? input = Strs(r, "in");
            string[]? want = Strs(r, "out");
            NetipAddr[]? got = null;
            string err = ErrorOf(() => got = HL.ParseAllowedBindAddrs(input))!;
            Assert.Equal(Str(r, "err"), err);
            Assert.Equal(want, got?.Select(a => a.ToString()).ToArray());
            n++;
        }
        Assert.True(n > 30);
    }

    [Fact]
    public void JobCPURate()
    {
        foreach (JsonElement r in Ops("cpurate"))
        {
            Assert.Equal(r.GetProperty("out").GetUInt32(), HL.JobCPURate(r.GetProperty("quota").GetInt64(), r.GetProperty("cpus").GetInt64()));
        }
    }

    [Fact]
    public void ParseAndNarrowBind()
    {
        foreach (JsonElement r in Ops("narrow"))
        {
            bool ok = HL.TryParseAndNarrowBind(Str(r, "base"), Str(r, "network"), Str(r, "address"), out string net, out string canon, out NetipAddr addr, out string? err);
            string label = Str(r, "base") + " " + Str(r, "network") + " " + Str(r, "address");
            Assert.True(Str(r, "err") == (err ?? ""), label + ": " + err);
            Assert.Equal(ok, err is null);
            Assert.Equal(Str(r, "net"), net);
            Assert.Equal(Str(r, "canon"), canon);
            Assert.Equal(Str(r, "addr"), addr.IsValid ? addr.ToString() : "");
        }
        foreach (JsonElement r in Ops("bindhost"))
        {
            NetipAddr got = default;
            Assert.Equal(Str(r, "err"), ErrorOf(() => got = HL.ParseBindHostAddr(Str(r, "address"))));
            Assert.Equal(Str(r, "addr"), got.IsValid ? got.ToString() : "");
        }
        foreach (JsonElement r in Ops("loopbackvalid"))
        {
            Assert.Equal(Str(r, "err"), ErrorOf(() => HL.ValidateLoopbackBind(Str(r, "address"))));
        }
    }

    [Fact]
    public void BindStateAndListen()
    {
        try
        {
            foreach (JsonElement r in Ops("bindallowed"))
            {
                SetState(r);
                Assert.Equal(Bool(r, "out"), HL.IsBindAddrAllowed(Addr(Str(r, "addr"))));
            }
            foreach (JsonElement r in Ops("listen"))
            {
                SetState(r);
                string fn = Str(r, "fn"), network = Str(r, "network"), address = Str(r, "address");
                string? lockdownErr = null;
                bool reachedOS = true;
                try
                {
                    using Socket s = fn switch
                    {
                        "ListenLoopback" => HL.ListenLoopback(network, address),
                        "ListenPacketLoopback" => HL.ListenPacketLoopback(network, address),
                        "ListenAllowed" => HL.ListenAllowed(network, address),
                        _ => HL.ListenPacketAllowed(network, address),
                    };
                }
                catch (LockdownException e)
                {
                    lockdownErr = e.Message;
                    reachedOS = false;
                }
                catch (SocketException)
                {
                }
                string label = $"{fn}({network}, {address}) locked={Bool(r, "locked")}";
                Assert.True(Bool(r, "os") == reachedOS, label + ": " + lockdownErr);
                Assert.Equal(Str(r, "err"), lockdownErr ?? "");
            }
        }
        finally
        {
            HL.SetStateForTest(false, false, null);
        }
    }

    private static void SetState(JsonElement r)
    {
        string[]? addrs = Strs(r, "addrs");
        HL.SetStateForTest(Bool(r, "locked"), Bool(r, "loopback"), addrs?.Select(Addr).ToArray());
    }

    [Fact]
    public void WithinAndOutsideAll()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "the oracle records Unix path rules");
        foreach (JsonElement r in Ops("within"))
        {
            Assert.True(Bool(r, "out") == HL.Within(Str(r, "root"), Str(r, "path")), Str(r, "root") + " " + Str(r, "path"));
        }
        foreach (JsonElement r in Ops("outside"))
        {
            Assert.Equal(Bool(r, "out"), HL.OutsideAll(Str(r, "path"), Strs(r, "roots")));
        }
    }

    /// <summary>The fixture of lockdownFiles in oracle/lockdownshadow/emit.go.</summary>
    private static string MakeFixture()
    {
        string raw = Directory.CreateTempSubdirectory("lockdown_golden_").FullName;
        Assert.True(HostFilepathTry(raw, out string tmp));
        Directory.CreateDirectory(Path.Combine(tmp, "dir", "sub"));
        File.WriteAllText(Path.Combine(tmp, "dir", "file"), "x");
        File.CreateSymbolicLink(Path.Combine(tmp, "dir", "filelink"), "file");
        File.CreateSymbolicLink(Path.Combine(tmp, "dir", "sublink"), "sub");
        File.CreateSymbolicLink(Path.Combine(tmp, "rootlink"), "/");
        File.CreateSymbolicLink(Path.Combine(tmp, "dangling"), "missing");
        File.CreateSymbolicLink(Path.Combine(tmp, "loop1"), "loop2");
        File.CreateSymbolicLink(Path.Combine(tmp, "loop2"), "loop1");
        File.CreateSymbolicLink(Path.Combine(tmp, "dir", "rel"), "../dir/./sub/");
        File.CreateSymbolicLink(Path.Combine(tmp, "abslink"), Path.Combine(tmp, "dir", "file"));
        // mknodat(AT_FDCWD, path, S_IFIFO | 0644, 0).
        long nr = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64 ? 259 : 33;
        byte[] fifo = Encoding.UTF8.GetBytes(Path.Combine(tmp, "dir", "fifo") + "\0");
        Assert.Equal(0, Posix.SyscallPtr2(nr, unchecked((ulong)-100), fifo, 0x1000 | 0x1a4));
        return tmp;
    }

    private static bool HostFilepathTry(string p, out string real) => Gvx.Hostlockdown.HostFilepath.TryEvalSymlinks(p, out real, out _);

    [Fact]
    public void ResolveAndValidateMounts()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "the oracle records the fixture on Linux");
        string tmp = MakeFixture();
        try
        {
            string Expand(string s) => s.Replace("$TMP", tmp, StringComparison.Ordinal);
            string Sub(string s) => s.Replace(tmp, "$TMP", StringComparison.Ordinal);
            foreach (JsonElement r in Ops("resolve"))
            {
                string abs = "", real = "";
                string err = ErrorOf(() => (abs, real) = HL.ResolveMountPath(Expand(Str(r, "path"))))!;
                Assert.Equal(Str(r, "err"), Sub(err));
                Assert.Equal(Str(r, "abs"), Sub(abs));
                Assert.Equal(Str(r, "real"), Sub(real));
            }
            foreach (JsonElement r in Ops("mounts"))
            {
                List<HostMount> mounts = Mounts(r, Expand);
                Assert.Equal(Str(r, "err"), Sub(ErrorOf(() => HL.ValidateMounts(mounts))!));
            }
            foreach (JsonElement r in Ops("applyerr"))
            {
                // Each case fails in validation, before Apply touches the host.
                List<HostMount> mounts = Mounts(r, Expand);
                JsonElement ports = r.GetProperty("ports");
                var opts = new Options
                {
                    Mounts = mounts,
                    OutboundUDPPorts = ports.ValueKind == JsonValueKind.Null ? null : ports.EnumerateArray().Select(p => p.GetUInt16()).ToArray(),
                    AllowedBindAddrs = Strs(r, "addrs"),
                };
                Assert.Equal(Str(r, "err"), Sub(ErrorOf(() => HL.Apply(opts))!));
                Assert.False(HL.IsLockedDown());
            }
        }
        finally
        {
            Directory.Delete(tmp, recursive: true);
        }
    }

    private static List<HostMount> Mounts(JsonElement r, Func<string, string> expand)
    {
        var mounts = new List<HostMount>();
        JsonElement m = r.GetProperty("mounts");
        if (m.ValueKind == JsonValueKind.Null)
        {
            return mounts;
        }
        foreach (JsonElement e in m.EnumerateArray())
        {
            mounts.Add(new HostMount { Path = expand(Str(e, "Path")), ReadOnly = Bool(e, "ReadOnly"), File = Bool(e, "File") });
        }
        return mounts;
    }

    [Fact]
    public void Landlock()
    {
        foreach (JsonElement r in Ops("landlockhandled"))
        {
            Assert.Equal(r.GetProperty("out").GetUInt64(), HL.LandlockHandledAccessFS(r.GetProperty("abi").GetInt64()));
        }
        foreach (JsonElement r in Ops("landlockmount"))
        {
            Assert.Equal(r.GetProperty("out").GetUInt64(), HL.LandlockMountAccessFS(r.GetProperty("handled").GetUInt64(), Bool(r, "ro"), Bool(r, "file")));
        }
    }

    [Fact]
    public void Constants()
    {
        var want = new Dictionary<string, string>();
        foreach (JsonElement r in Ops("const"))
        {
            JsonElement v = r.GetProperty("value");
            want[Str(r, "name")] = v.ValueKind == JsonValueKind.String ? v.GetString()! : v.GetRawText();
        }
        string U(ulong v) => v.ToString(CultureInfo.InvariantCulture);
        var got = new Dictionary<string, string>
        {
            ["landlockABIV1AccessFS"] = U(HL.LandlockABIV1AccessFS),
            ["landlockDirReadAccessFS"] = U(HL.LandlockDirReadAccessFS),
            ["landlockDirWriteAccessFS"] = U(HL.LandlockDirWriteAccessFS),
            ["landlockFileReadAccessFS"] = U(HL.LandlockFileReadAccessFS),
            ["landlockFileWriteAccessFS"] = U(HL.LandlockFileWriteAccessFS),
            ["brokerShareAll"] = U(HL.BrokerShareAll),
            ["finalPathVolumeNT"] = U(HL.FinalPathVolumeNT),
            ["fileDeleteChild"] = U(HL.FileDeleteChild),
            ["fileLinkInformationClass"] = U(HL.FileLinkInformationClass),
            ["fileRenameInformationExClass"] = U(HL.FileRenameInformationExClass),
            ["brokerDispositionInfoExSize"] = U(HL.BrokerDispositionInfoExSize),
            ["extendedFileIDType"] = U(HL.ExtendedFileIdType),
            ["forbiddenBrokerAccess"] = U(HL.ForbiddenBrokerAccess),
            ["writeBrokerAccess"] = U(HL.WriteBrokerAccess),
            ["allowedBrokerOpenOptions"] = U(HL.AllowedBrokerOpenOptions),
            ["allowedBrokerFileAttrs"] = U(HL.AllowedBrokerFileAttrs),
            ["allowedBrokerTargetAccess"] = U(HL.AllowedBrokerTargetAccess),
            ["allowedBrokerRenameFlags"] = U(HL.AllowedBrokerRenameFlags),
            ["defaultNetDialWorkers"] = U(HL.DefaultNetDialWorkers),
            ["minNetAcceptWorkers"] = U(HL.MinNetAcceptWorkers),
            ["jobLimitFlags"] = U(HL.JobLimitFlags),
            ["jobUILimits"] = U(HL.JobUILimits),
            ["processSystemCallDisablePolicy"] = U(HL.ProcessSystemCallDisablePolicy),
            ["jobObjectCPURateControlInformation"] = U(HL.JobObjectCPURateControlInformation),
            ["jobCPURateControlEnable"] = U(HL.JobCPURateControlEnable),
            ["jobCPURateControlHardCap"] = U(HL.JobCPURateControlHardCap),
            ["disallowWin32kSystemCalls"] = U(HL.DisallowWin32kSystemCalls),
            ["tlsOutOfIndexes"] = U(HL.TlsOutOfIndexes),
            ["minPrewarmedThreads"] = U(HL.MinPrewarmedThreads),
            ["prewarmThreadsPerCPU"] = U(HL.PrewarmThreadsPerCPU),
            ["untrustedIntegritySID"] = HL.UntrustedIntegritySID,
            ["untrustedIntegrityRID"] = U(HL.UntrustedIntegrityRID),
            ["lowIntegritySID"] = HL.LowIntegritySID,
            ["lowIntegrityRID"] = U(HL.LowIntegrityRID),
            ["nullSIDString"] = HL.NullSIDString,
            ["everyoneSIDString"] = HL.EveryoneSIDString,
            ["localSystemSIDString"] = HL.LocalSystemSIDString,
            ["disableMaxPrivilege"] = U(HL.DisableMaxPrivilege),
        };
        Assert.Equal(want.OrderBy(k => k.Key), got.OrderBy(k => k.Key));
    }

    [Fact]
    public void SeatbeltProfile()
    {
        int n = 0;
        foreach (JsonElement r in Ops("seatbelt"))
        {
            JsonElement ports = r.GetProperty("OutboundUDPPorts");
            var opts = new Options
            {
                Mounts = Mounts(r, s => s),
                AllowOutboundNet = Bool(r, "AllowOutboundNet"),
                PrewarmNetwork = Bool(r, "PrewarmNetwork"),
                PreboundListeners = r.GetProperty("PreboundListeners").GetInt64(),
                AllowLoopbackBind = Bool(r, "AllowLoopbackBind"),
                AllowedBindAddrs = Strs(r, "AllowedBindAddrs"),
                DynamicListeners = r.GetProperty("DynamicListeners").GetInt64(),
                AllowBindAttach = Bool(r, "AllowBindAttach"),
                OutboundUDPPorts = ports.ValueKind == JsonValueKind.Null ? null : ports.EnumerateArray().Select(p => p.GetUInt16()).ToArray(),
                CPUQuotaMillis = r.GetProperty("CPUQuotaMillis").GetInt64(),
                TTYPath = Str(r, "TTYPath"),
            };
            Assert.Equal(Str(r, "out"), HL.BuildSeatbeltProfile(opts));
            n++;
        }
        Assert.True(n > 10);
        foreach (JsonElement r in Ops("nonloopback"))
        {
            Assert.Equal(Bool(r, "out"), HL.HasNonLoopbackBindAddr(Strs(r, "in")));
        }
        foreach (JsonElement r in Ops("mountparam"))
        {
            (string given, string real) = HL.MountParam(r.GetProperty("i").GetInt32());
            Assert.Equal(Str(r, "given"), given);
            Assert.Equal(Str(r, "real"), real);
        }
    }

    [Fact]
    public void WindowsBrokerRules()
    {
        foreach (JsonElement r in Ops("brokername"))
        {
            byte[] name = Hex(r, "name");
            Assert.True(r.GetProperty("err").GetUInt32() == HL.ValidateBrokerName(name).Code, Str(r, "name"));
            Assert.True(Bool(r, "reserved") == HL.IsReservedWindowsDevice(name), Str(r, "name"));
        }
        foreach (JsonElement r in Ops("ntbelow"))
        {
            Assert.True(Bool(r, "out") == HL.NtPathAtOrBelow(Hex(r, "path"), Hex(r, "root")), Str(r, "path") + " " + Str(r, "root"));
        }
        foreach (JsonElement r in Ops("classify"))
        {
            (bool w, WinError err) = HL.ClassifyBrokerAccess(r.GetProperty("access").GetUInt32(), r.GetProperty("disp").GetUInt32());
            Assert.Equal(Bool(r, "write"), w);
            Assert.Equal(r.GetProperty("err").GetUInt32(), err.Code);
        }
        foreach (JsonElement r in Ops("openparams"))
        {
            (bool w, WinError err) = HL.ValidateBrokerOpenParams(r.GetProperty("access").GetUInt32(), r.GetProperty("attrs").GetUInt32(), r.GetProperty("disp").GetUInt32(), r.GetProperty("opts").GetUInt32());
            Assert.Equal(Bool(r, "write"), w);
            Assert.Equal(r.GetProperty("err").GetUInt32(), err.Code);
        }
        foreach (JsonElement r in Ops("targetparams"))
        {
            Assert.Equal(r.GetProperty("err").GetUInt32(), HL.ValidateBrokerTargetParams(r.GetProperty("access").GetUInt32(), r.GetProperty("flags").GetUInt32(), r.GetProperty("class").GetUInt32()).Code);
        }
        foreach (JsonElement r in Ops("netbrokernet"))
        {
            Assert.Equal(Bool(r, "out"), HL.IsAllowedNetBrokerNetwork(Str(r, "network")));
        }
        var k1 = new FileIdKey(1, 1);
        var k2 = new FileIdKey(2, 1);
        foreach (JsonElement r in Ops("samedir"))
        {
            Assert.Equal(Bool(r, "out"), HL.SameDirIdentity(k1, Bool(r, "okA"), Str(r, "ntA"), Bool(r, "sameKey") ? k1 : k2, Bool(r, "okB"), Str(r, "ntB")));
        }
    }

    [Fact]
    public void EqualFoldMatchesSimpleFoldOrbits()
    {
        var orbitOf = new Dictionary<int, int[]>();
        var bad = new List<string>();
        foreach (JsonElement r in Ops("fold"))
        {
            int[] orbit = r.GetProperty("orbit").EnumerateArray().Select(x => x.GetInt32()).ToArray();
            foreach (int a in orbit)
            {
                orbitOf[a] = orbit;
                foreach (int b in orbit)
                {
                    if (!GoText.EqualFoldRune(a, b))
                    {
                        bad.Add($"{a:X}~{b:X}");
                    }
                }
            }
        }
        Assert.True(orbitOf.Count > 2800);
        // Runes that share a .NET fold key must share a Go orbit, so the key
        // never joins runes that Go keeps apart. With the pairs above, the
        // relation is exactly Go's.
        var groups = new Dictionary<int, List<int>>();
        for (int r = 0x80; r <= 0x10FFFF; r++)
        {
            if (!Rune.IsValid(r) || r is 0x130 or 0x131)
            {
                continue;
            }
            int k = GoText.FoldKey(r);
            if (!groups.TryGetValue(k, out List<int>? g))
            {
                groups[k] = g = [];
            }
            g.Add(r);
        }
        foreach (List<int> g in groups.Values)
        {
            if (g.Count < 2)
            {
                continue;
            }
            int[]? orbit = orbitOf.GetValueOrDefault(g[0]);
            if (orbit is null || !g.All(orbit.Contains))
            {
                bad.Add("{" + string.Join(",", g.Select(x => x.ToString("X", CultureInfo.InvariantCulture))) + "}");
            }
        }
        int[] turkish = [0x130, 0x131, 'i', 'I'];
        foreach (int a in turkish)
        {
            foreach (int b in turkish)
            {
                bool want = a == b || (orbitOf.TryGetValue(a, out int[]? o) && o.Contains(b)) || ((a | 0x20) == 'i' && (b | 0x20) == 'i');
                if (want != GoText.EqualFoldRune(a, b))
                {
                    bad.Add($"{a:X}?{b:X}");
                }
            }
        }
        Assert.True(bad.Count == 0, string.Join(" ", bad));
    }

    [Fact]
    public void SidHelpers()
    {
        // TestFindLogonSID, TestDenyOnlySIDs, TestIsLowIntegritySID and
        // TestIsUntrustedIntegritySID of lockdown_windows_test.go.
        const uint mandatory = 0x1, owner = 0x8, integrityEnabled = 0x40;
        byte[] Sid(string s) => HL.StringToSid(s)!;
        byte[] logon = Sid("S-1-5-5-0-123456");
        byte[] users = Sid("S-1-5-32-545");
        Assert.Equal(logon, HL.FindLogonSID([(users, HL.SeGroupEnabled), (logon, HL.SeGroupLogonId | HL.SeGroupEnabled | mandatory)]));
        Assert.Equal("hostlockdown: process token has no logon SID",
            Assert.Throws<LockdownException>(() => HL.FindLogonSID([(users, HL.SeGroupEnabled)])).Message);

        byte[] user = Sid("S-1-5-21-1-2-3-1001");
        byte[] everyone = Sid("S-1-1-0");
        byte[] admins = Sid("S-1-5-32-544");
        (byte[], uint)[] groups =
        [
            (everyone, HL.SeGroupEnabled | mandatory),
            (logon, HL.SeGroupLogonId | HL.SeGroupEnabled | mandatory),
            (Sid("S-1-16-8192"), HL.SeGroupIntegrity | integrityEnabled),
            (Sid("S-1-5-32-559"), HL.SeGroupUseForDenyOnly),
            (users, 0),
            (admins, HL.SeGroupEnabled | owner),
        ];
        List<(byte[] Sid, uint Attributes)> deny = HL.DenyOnlySIDs(user, groups);
        Assert.Equal([user, everyone, admins], deny.Select(d => d.Sid));
        Assert.All(deny, d => Assert.Equal(HL.SeGroupUseForDenyOnly, d.Attributes));
        Assert.Equal([user, admins], HL.BuildDenyOnlySIDs(user, groups, keepEveryone: true).Select(d => d.Sid));

        foreach ((string sid, bool want) in (ReadOnlySpan<(string, bool)>)[("S-1-16-4096", true), ("S-1-16-8192", false), ("S-1-16-0", false), ("S-1-5-32-544", false), ("S-1-5-5-0-4096", false)])
        {
            Assert.Equal(want, HL.IsLowIntegritySID(Sid(sid)));
        }
        Assert.False(HL.IsLowIntegritySID([]));
        foreach ((string sid, bool want) in (ReadOnlySpan<(string, bool)>)[("S-1-16-0", true), ("S-1-16-4096", false), ("S-1-16-8192", false), ("S-1-5-32-544", false), ("S-1-5-5-0-0", false)])
        {
            Assert.Equal(want, HL.IsUntrustedIntegritySID(Sid(sid)));
        }
        Assert.False(HL.IsUntrustedIntegritySID([]));
        Assert.Equal("S-1-5-21-1-2-3-1001", HL.SidString(user));
        Assert.Null(HL.StringToSid("S-2-1-0"));
        Assert.Null(HL.StringToSid("bad"));
    }

    [Fact]
    public void ApplyRequiresAFilterOnLinux()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "Linux lockdown");
        // TestLinuxApplyRequiresAFilter: validation passes, then the Linux
        // step refuses before it touches the host.
        LockdownException e = Assert.Throws<LockdownException>(() => HL.Apply(new Options()));
        Assert.Equal("hostlockdown: the Linux lockdown needs Options.InstallSyscallFilter", e.Message);
        Assert.False(HL.IsLockedDown());
    }

    [Fact]
    public void WindowsPathTables()
    {
        // The Windows cases of Go's own path/filepath tests.
        var bad = new List<string>();
        foreach (string line in Golden.Lines("hostlockdown", "winpath.jsonl"))
        {
            JsonElement r = JsonDocument.Parse(line).RootElement;
            string op = Str(r, "op");
            string want = Str(r, "out");
            string? got = op switch
            {
                "clean" => GoPathWindows.Clean(Str(r, "in")),
                "dir" => GoPathWindows.Dir(Str(r, "in")),
                "volume" => GoPathWindows.VolumeName(Str(r, "in")),
                "join" => GoPathWindows.Join(Strs(r, "in")!),
                _ => GoPathWindows.Rel(Str(r, "base"), Str(r, "targ"), out string? err) ?? (err is null ? null : "err"),
            };
            if (got != want)
            {
                bad.Add($"{line} => {got}");
            }
            if (op == "clean" && GoPathWindows.Clean(want) != want)
            {
                bad.Add($"Clean({want}) is not stable");
            }
        }
        Assert.True(bad.Count == 0, string.Join("\n", bad));
    }

    [Fact]
    public void LockdownprobeReport()
    {
        string[] lines = Golden.Lines("hostlockdown", "lockdownprobe.txt");
        Assert.Equal(
            $"const {GoText.Quote(Gvx.Lockdownprobe.Lockdownprobe.WireGuardRemote)} {GoText.Quote(Gvx.Lockdownprobe.Lockdownprobe.WireGuardPayload)} {GoText.Quote(Gvx.Lockdownprobe.Lockdownprobe.WireGuardReply)}",
            lines[0]);
        string[] reports = lines.Skip(1).Select(l => l["report ".Length..]).ToArray();
        foreach (string json in reports)
        {
            Assert.Equal(json, Gvx.Lockdownprobe.Report.Unmarshal(json).Marshal());
        }
        Assert.Equal(reports[0], new Gvx.Lockdownprobe.Report().Marshal());
        var full = new Gvx.Lockdownprobe.Report
        {
            Platform = "systrap",
            Lockdown = new Status
            {
                Applied = true, SubprocessBlocked = true, UnboundFileOpenBlocked = true, CPUQuotaEnforced = true,
                IntegrityDowngraded = true, Win32kBlocked = true, NetworkOutboundBlocked = true,
                SeatbeltProfile = "(version 1)\n(deny default)\n",
            },
            LockedAPI = true,
            ReadOutsideErr = "open /etc/passwd: operation not permitted",
            WriteOutsideErr = "<&>\"quoted\"\t\u2028\u00e9\x01",
            SpawnErr = "fork/exec /bin/true: operation not permitted",
            // Go's "bytes\x00\xff": the invalid byte marshals as U+FFFD.
            OutsideReadBytes = "bytes\0\ufffd",
            DirfdProbed = true,
            RootDirfdReadErr = "a",
            WorkspaceEscapeErr = "b",
            WorkspaceRWProbeErr = "c",
            DialAttempted = true,
            DialErr = "dial tcp 127.0.0.1:1: connect: connection refused",
            WireGuardErr = "wg",
            GuestExitCode = -3,
            GuestStdout = "hello\n",
            GuestRunErr = "run",
            NewErr = "new",
        };
        Assert.Equal(reports[1], full.Marshal());
        Assert.Equal(reports[2], new Gvx.Lockdownprobe.Report { GuestExitCode = 1L << 40, NewErr = "\u00e9\U0001F600" }.Marshal());
    }

    [Fact]
    public void NoOpsOffTheirHost()
    {
        if (!OperatingSystem.IsMacOS())
        {
            Assert.Equal("", HL.IssueFileExtension("/x", true));
            Assert.Equal(-1, HL.ConsumeFileExtension("tok"));
            HL.ReleaseFileExtension(3);
        }
        if (!OperatingSystem.IsWindows())
        {
            HL.BindThread();
            Assert.Null(HL.ActiveWindowsFileBroker());
        }
    }
}
