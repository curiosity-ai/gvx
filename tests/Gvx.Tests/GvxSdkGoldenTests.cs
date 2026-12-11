// Replays tests/golden/gvxsdk/config.txt, which oracle/gvxsdkgolden writes
// from the real pkg/gvx: Config normalization, the mount, volume, tmpfs,
// unix forward, and port forward parsers, the resource parsers, user
// resolution, command composition, the ELF checks, and backend selection.

using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;
using Gvx.Interop;
using Gvx.Netbackend;
using Gvx.Oci;
using Gvx.Sdk;
using Gvx.Sentry.Platform.Hvcommon;
using Gvx.Sentry.Platform.Whpx;
using Xunit;
using GvxControlNetListener = Gvx.GvxControl.NetListener;
using TuningValues = Gvx.Tuning.Values;

namespace Gvx.Tests;

public sealed class GvxSdkGoldenTests
{
    /// <summary>Builds the host tree of mkFixture in oracle/gvxsdkgolden.</summary>
    internal static string MakeFixture()
    {
        string tmp = Directory.CreateTempSubdirectory("gvx2-golden-").FullName;
        foreach (string d in new[] { "dir", "dir/sub", "meta", "vols", "vols/legacy" })
        {
            Directory.CreateDirectory(Path.Combine(tmp, d));
        }
        foreach (string f in new[] { "file", "dir/inner", "vols/img.ext4" })
        {
            File.WriteAllBytes(Path.Combine(tmp, f), []);
        }
        byte[] fifo = System.Text.Encoding.UTF8.GetBytes(Path.Combine(tmp, "fifo") + "\0");
        Assert.True(Posix.Mknodat(-100, fifo, 0x1000 | 0x1A4, 0) >= 0);
        File.CreateSymbolicLink(Path.Combine(tmp, "link"), "dir");
        File.CreateSymbolicLink(Path.Combine(tmp, "dangling"), Path.Combine(tmp, "missing"));
        return tmp;
    }

    private static readonly (string Name, Func<Exception, bool> Is)[] s_sentinels =
    [
        ("invalid", e => GvxErrors.Is(e, GvxErrors.ErrInvalidConfig)),
        ("ephemeral", e => GvxErrors.Is(e, GvxErrors.ErrCheckpointEphemeralVolume)),
        ("platform", e => GvxErrors.Is(e, GvxErrors.ErrPlatformUnavailable)),
        ("notexist", IsNotExist),
    ];

    private static bool IsNotExist(Exception? e)
    {
        for (; e is not null; e = e.InnerException)
        {
            if (e is GoPathException { NotExist: true })
            {
                return true;
            }
            if (e is GvxException g)
            {
                return g.Wrapped.Any(IsNotExist);
            }
        }
        return false;
    }

    private static JsonNode ErrNode(Exception e)
    {
        var o = new JsonObject { ["err"] = e.Message };
        var isList = new JsonArray();
        foreach ((string name, Func<Exception, bool> f) in s_sentinels)
        {
            if (f(e))
            {
                isList.Add(name);
            }
        }
        if (isList.Count > 0)
        {
            o["is"] = isList;
        }
        return o;
    }

    private static JsonNode? Ok(object? v) => new JsonObject { ["ok"] = JsonSerializer.SerializeToNode(v) };

    private static JsonNode? Res(Func<object?> f)
    {
        try
        {
            return Ok(f());
        }
        catch (Exception e) when (e is GvxException or GoPathException or IOException)
        {
            return ErrNode(e);
        }
    }

    private static string Str(JsonNode? n) => n!.GetValue<string>();

    private static List<string>? Strs(JsonNode? n) => n is JsonArray a ? a.Select(x => x!.GetValue<string>()).ToList() : null;

    private static byte[] Hex(string s) => Convert.FromHexString(s);

    private static object? UserNode(ExecUser u) => new JsonObject
    {
        ["UID"] = u.UID,
        ["GID"] = u.GID,
        ["ExtraGIDs"] = u.ExtraGIDs is null ? null : new JsonArray(u.ExtraGIDs.Select(g => (JsonNode)g).ToArray()),
        ["Home"] = FromLatin1(u.Home),
    };

    // Guest file strings hold one char per byte; Go prints the UTF-8 text.
    private static string FromLatin1(string s) => System.Text.Encoding.UTF8.GetString(System.Text.Encoding.Latin1.GetBytes(s));

    private static Exception NamedError(string name) => name switch
    {
        "plain" => new GvxException("stub failed"),
        "ptrace" => new GvxException("systrap: PTRACE_SEIZE failed"),
        "died" => new GvxException("Subprocess Died early"),
        "eperm" => NewWrap("start: ", new GoPathException("open", "/proc/self/x", Errors.Errno.EPERM)),
        "opnotp" => new GvxException("operation not permitted"),
        "kvm" => new GvxException("gvx: kvm backend: permission denied"),
        "devkvm" => new GvxException("open /dev/kvm: permission denied"),
        "whpx" => new WrappedError($"{Whpx.ErrUnsupported.Message}: the host is not Windows", Whpx.ErrUnsupported),
        "hvdenied" => new GvxException("hvf: hv_vm_create: HV_DENIED"),
        "hverror" => new GvxException("hvf: HV_ERROR"),
        "hvunsup" => new GvxException("hvf: HV_UNSUPPORTED"),
        "hvnodev" => new GvxException("HV_NO_DEVICE"),
        _ => throw new InvalidOperationException(name),
    };

    private static Exception NewWrap(string prefix, Exception e) => new GvxException(prefix + e.Message, e);

    [Fact]
    public void ConfigGolden()
    {
        // The fixture needs a FIFO and the vectors use Linux paths.
        Assert.SkipUnless(OperatingSystem.IsLinux(), "linux/amd64 vectors");
        string tmp = MakeFixture();
        try
        {
            Replay(tmp);
        }
        finally
        {
            Directory.Delete(tmp, true);
        }
    }

    private static void Replay(string tmp)
    {
        string[] lines = Golden.Lines("gvxsdk", "config.txt");
        var host = new HostEnv { Goos = "linux", Goarch = "amd64" };
        var elfs = new Dictionary<string, byte[]>();
        int failures = 0;
        var report = new System.Text.StringBuilder();
        foreach (string raw in lines)
        {
            string[] f = raw.Split('\t');
            if (f[0] == "numcpu")
            {
                host.NumCPU = long.Parse(f[1], System.Globalization.CultureInfo.InvariantCulture);
                continue;
            }
            JsonNode? input = JsonNode.Parse(f[1].Replace("$T", tmp, StringComparison.Ordinal));
            JsonNode? want = JsonNode.Parse(f[2]);
            JsonNode? got = Run(f[0], input, want, tmp, host, elfs);
            string gotText = got?.ToJsonString().Replace(tmp, "$T", StringComparison.Ordinal) ?? "null";
            JsonNode? gotNode = JsonNode.Parse(gotText);
            if (f[0] == "posture" && want is JsonObject wo && wo["ok"] is JsonObject wok)
            {
                wok.Remove("Lockdown");
            }
            if (!JsonNode.DeepEquals(want, gotNode))
            {
                failures++;
                if (failures <= 20)
                {
                    report.Append(f[0]).Append(' ').Append(f[1]).Append("\n  want ").Append(f[2]).Append("\n  got  ").Append(gotText).Append('\n');
                }
            }
        }
        Assert.True(failures == 0, $"{failures} mismatches\n{report}");
    }

    private static JsonNode? Run(string op, JsonNode? input, JsonNode? want, string tmp, HostEnv host, Dictionary<string, byte[]> elfs)
    {
        switch (op)
        {
            case "unixforward":
                return Res(() =>
                {
                    UnixForward uf = GvxSdk.ParseUnixForward(Str(input));
                    return new JsonObject { ["guest"] = uf.GuestPath, ["host"] = uf.HostSocket, ["uid"] = uf.UID, ["gid"] = uf.GID, ["mode"] = uf.Mode };
                });
            case "portforwards":
                return Res(() => GvxSdk.ParsePortForwards(Str(input)));
            case "portforward":
                return Res(() => GvxSdk.ParsePortForward(Str(input)));
            case "memory":
                return Res(() => GvxSdk.ParseMemory(Str(input)));
            case "cpus":
                return Res(() => GvxSdk.ParseCPUs(Str(input), 8));
            case "guestcpus":
                return Ok(GvxSdk.GuestCPUs(input![0]!.GetValue<long>(), input[1]!.GetValue<long>()));
            case "umask":
                return Res(() => GvxSdk.ParseUmask(Str(input)));
            case "pullpolicy":
                return Res(() => GvxSdk.ParsePullPolicy(Str(input)));
            case "cpuprofile":
                return Res(() => GvxSdk.ParseCPUProfile(Str(input), "amd64"));
            case "volume":
                return Res(() => GvxSdk.ParseVolume(Str(input)));
            case "mount":
                return Res(() => GvxSdk.ParseMount(Str(input), "linux"));
            case "tmpfs":
                return Res(() => GvxSdk.ParseTmpfs(Str(input)));
            case "servemount":
                return Res(() => GvxSdk.ParseServeMount(Str(input)));
            case "guestpath":
                return Res(() =>
                {
                    GvxSdk.ValidateGuestPath(Str(input));
                    return true;
                });
            case "tmpfssize":
                return Res(() => GvxSdk.ParseTmpfsSize(Str(input)));
            case "volumesize":
                return Res(() => GvxSdk.ParseVolumeSize(Str(input)));
            case "hostdns":
                return Res(() => GvxSdk.ParseHostDNSServers(Strs(input)!));
            case "wgport":
                return Res(() => GvxSdk.WireGuardPeerPort(Str(input)));
            case "reportedmem":
                return Ok(GvxSdk.ReportedMemory(input![0]!.GetValue<long>(), (ulong)input[1]!.GetValue<long>()));
            case "effectivemem":
            {
                (ulong lim, long iv) = GvxSdk.EffectiveMemoryLimit(input![0]!.GetValue<long>(), (ulong)input[1]!.GetValue<long>(), default);
                return Ok(new object[] { lim, iv });
            }
            case "restorefilelimit":
                return Ok(GvxSdk.RestoreFileLimit(input![0]!.GetValue<ulong>(), input[1]!.GetValue<ulong>()));
            case "volumedirfor":
                return Res(() =>
                {
                    string local = Str(input!["Local"]), xdg = Str(input["XDG"]), home = Str(input["Home"]);
                    bool homeErr = input["HomeErr"]!.GetValue<bool>();
                    return GvxSdk.DefaultVolumeDirFor(
                        Str(input["Goos"]),
                        k => k == "LOCALAPPDATA" ? local : k == "XDG_DATA_HOME" ? xdg : "",
                        () => homeErr ? (null, "$HOME is not defined") : (home, null),
                        static e => GoPath.Join(e));
                });
            default:
                return RunMore(op, input, want, tmp, host, elfs);
        }
    }

    private static readonly byte[] s_passwd = System.Text.Encoding.UTF8.GetBytes(
        "root:x:0:0:root:/root:/bin/sh\n# comment\n\nbad\nalice:x:1000:1000::/home/alice:/bin/sh\r\nbob:x:1001:100:Bob:/home/bob:/bin/sh\n" +
        "  carol:x:4294967294:5:c:/c:/bin/sh  \nbig:x:4294967295:5:b:/b:/x\nshort:x:7:7:s\nneg:x:-1:0::/n:/x\n:x:9:9::/e:/x\nnohome:x:1002:1002:::\n");

    private static readonly byte[] s_group = System.Text.Encoding.UTF8.GetBytes(
        "root:x:0:\nwheel:x:10:alice, bob ,\nusers:x:100:alice\nstaff:x:20:bob\nalice:x:1000:\ndev:x:30: alice\nbadgid:x:abc:alice\n:x:40:alice\nshort:x\nother:x:50\n");

    private static JsonNode? RunMore(string op, JsonNode? input, JsonNode? want, string tmp, HostEnv host, Dictionary<string, byte[]> elfs)
    {
        switch (op)
        {
            case "execuser":
                return Res(() => UserNode(GvxSdk.ResolveExecUser(Str(input), s_passwd, s_group)));
            case "splituser":
                return Res(() =>
                {
                    GvxSdk.SplitUserSpec(Str(input), out string a, out string b, out bool c);
                    return new object[] { a, b, c };
                });
            case "execuser-otherroot":
                return Res(() => UserNode(GvxSdk.ResolveExecUser("", "toor:x:0:0::/toor:/bin/sh\n"u8.ToArray(), null)));
            case "execuser-empty":
                return Res(() => UserNode(GvxSdk.ResolveExecUser("", null, null)));
            case "execuser-longline":
                return Res(() => UserNode(GvxSdk.ResolveExecUser("late", System.Text.Encoding.UTF8.GetBytes("x:x:5:5::/" + new string('a', 70000) + ":/sh\nlate:x:6:6::/late:/sh\n"), null)));
            case "hostidentity":
            case "hostexecuser":
            {
                long uid = input!["UID"]!.GetValue<long>(), gid = input["GID"]!.GetValue<long>();
                List<long>? groups = input["Groups"] is JsonArray ga ? ga.Select(x => x!.GetValue<long>()).ToList() : null;
                Exception? gerr = input["Err"]!.GetValue<bool>() ? new GvxException("getgroups: operation not permitted") : null;
                HostIdentity id;
                try
                {
                    id = GvxSdk.BuildHostIdentity(uid, gid, groups, gerr);
                }
                catch (GvxException e)
                {
                    return ErrNode(e);
                }
                if (op == "hostexecuser")
                {
                    return Ok(UserNode(GvxSdk.HostExecUser(id, s_passwd)));
                }
                return Ok(new object?[] { id.UID, id.GID, id.Groups });
            }
            case "hosts":
            {
                byte[] hosts = System.Text.Encoding.UTF8.GetBytes(Str(input!["Hosts"]));
                byte[] outb = GvxSdk.HostsWithEntries(hosts, Str(input["Name"]));
                return Ok(System.Text.Encoding.UTF8.GetString(outb));
            }
            case "command":
            {
                var img = new RuntimeConfig { Entrypoint = Strs(input!["ImgEntry"]), Cmd = Strs(input["ImgCmd"]) };
                JsonNode src = input["Src"]!;
                return Res(() => GvxSdk.ComposeCommand(img, Strs(src["Argv"]), Strs(src["Entrypoint"]), src["EntrypointSet"]!.GetValue<bool>(), Strs(src["Cmd"])));
            }
            case "mergeenv":
                return Res(() => GvxSdk.MergeEnv(Strs(input![0]), Strs(input[1])));
            case "finalizeenv":
            {
                JsonNode d = input!["D"]!;
                return Ok(GvxSdk.FinalizeEnv(Strs(input["Env"]) ?? [], Str(d["Home"]), Str(d["Hostname"]), d["TTY"]!.GetValue<bool>()));
            }
            case "loadsegs":
            {
                string name = Str(input);
                byte[] b = Hex(Str(want!["hex"]));
                elfs[name] = b;
                bool ok = GvxSdk.ParseLoadSegments(b, out ushort ft, out List<LoadSegment>? segs);
                object?[]? sl = segs?.Select(s => new ulong[] { (ulong)s.Index, s.Flags, s.Offset, s.Vaddr, s.Memsz }).ToArray();
                var node = new JsonObject { ["ok"] = JsonSerializer.SerializeToNode(new object?[] { ft, sl, ok }), ["hex"] = Str(want["hex"]) };
                return node;
            }
            case "nonpie":
            {
                byte[] b = elfs[Str(input)];
                return Ok(new[] { GvxSdk.NonPIEHint(b, 0x100000, "linux"), GvxSdk.NonPIEHint(b, 0x100000, "darwin"), GvxSdk.NonPIEHint(b, 0x100000, "windows") });
            }
            case "elfarch":
            {
                byte[] b = elfs[Str(input![0])];
                return Res(() =>
                {
                    GvxSdk.ValidateELF64Arch(b, Str(input[1]));
                    return true;
                });
            }
            case "apparmor":
            {
                (string p, bool su, bool en) = GvxSdk.ParseEnforcingAppArmorLabel(Str(input));
                return Ok(new object[] { p, su, en });
            }
            case "systraphint":
            {
                string n = Str(input![0]);
                Exception? err = n == "nil" ? null : NamedError(n);
                return Ok(GvxSdk.LinuxSystrapFailureHint(err, Str(input[1]), input[2]!.GetValue<long>()));
            }
            case "platformhint":
            {
                string n = Str(input![1]);
                Exception? err = n == "nil" ? null : NamedError(n);
                return Ok(GvxSdk.PlatformFailureHint(Str(input[0]), err, static () => throw new InvalidOperationException("host read")));
            }
            case "posture":
                return Ok(GvxSdk.SecurityPostureFor(Str(input![0]), Str(input[1])));
            case "autoplatform":
            {
                string goos = Str(input![0]), hw = Str(input[1]), fb = Str(input[2]);
                bool allow = input[3]!.GetValue<bool>();
                static Opener Mk(string name, string errName) => (out object? plat, out string n) =>
                {
                    plat = null;
                    n = "";
                    if (errName.Length == 0)
                    {
                        plat = new object();
                        n = name;
                        return null;
                    }
                    return new GvxException(errName);
                };
                static string Hint(string g, Exception e) => e.Message.Contains("hinted", StringComparison.Ordinal) ? "fix " + g : "";
                try
                {
                    OpenedPlatform opened = GvxSdk.OpenAutoForOSWithHint(goos, Mk("whpx", hw), Mk("systrap", fb), allow, Hint);
                    return Ok(new object[] { opened.Name, opened.FallbackFrom?.Message ?? "" });
                }
                catch (GvxException e)
                {
                    return ErrNode(e);
                }
            }
            case "restoreplatform":
                return Res(() => GvxSdk.RestorePlatform(Str(input!["Goos"]), Str(input["Req"]), Str(input["Manifest"]), input["Allow"]!.GetValue<bool>()));
            case "normalize":
                return Normalize(input!, tmp, host);
            case "normalize-manifest":
                return Res(() =>
                {
                    var cfg = new Config { VolumeDir = Path.Combine(tmp, "vols"), RootVolume = "root" };
                    cfg.NormalizeWithMode(true, host);
                    return true;
                });
            default:
                throw new InvalidOperationException("unknown op " + op);
        }
    }

    private static JsonNode? Normalize(JsonNode c, string tmp, HostEnv host)
    {
        var cfg = new Config
        {
            Platform = Str(c["Platform"]),
            NetworkMode = Str(c["NetworkMode"]),
            PullPolicy = Str(c["PullPolicy"]),
            Architecture = Str(c["Architecture"]),
            CPUProfile = Str(c["CPUProfile"]),
            User = Str(c["User"]),
            Hostname = Str(c["Hostname"]),
            Name = Str(c["Name"]),
            ControlPolicy = Str(c["ControlPolicy"]),
            ControlToken = Str(c["ControlToken"]),
            AutoPublishAddr = Str(c["AutoPublishAddr"]),
            WorkspacePath = Str(c["WorkspacePath"]),
            WorkspaceMetaDir = Str(c["WorkspaceMetaDir"]),
            WorkspaceSymlinkMode = Str(c["WorkspaceSymlinkMode"]),
            WorkspacePermMode = Str(c["WorkspacePermMode"]),
            RootVolume = Str(c["RootVolume"]),
            OCIImage = Str(c["OCIImage"]),
            CheckpointDir = Str(c["CheckpointDir"]),
            VolumeDir = Str(c["VolumeDir"]),
            OCICacheDir = Str(c["OCICacheDir"]),
            WireGuardConfigPath = Str(c["WireGuardConfigPath"]),
            WorkDir = Str(c["WorkDir"]),
            HostDNSServers = Strs(c["HostDNSServers"]),
            DynamicPortAddrs = Strs(c["DynamicPortAddrs"]),
            ControlDisable = Strs(c["ControlDisable"]),
            Umask = c["Umask"] is JsonNode um ? um.GetValue<uint>() : null,
            LinkMTU = c["LinkMTU"]!.GetValue<uint>(),
            NetRaw = c["NetRaw"]!.GetValue<bool>(),
            AllowPacketSocketWrite = c["AllowPacketSocketWrite"]!.GetValue<bool>(),
            PublishAll = c["PublishAll"]!.GetValue<bool>(),
            AutoPublishPorts = c["AutoPublishPorts"]!.GetValue<bool>(),
            DynamicPorts = c["DynamicPorts"]!.GetValue<bool>(),
            HostIdentity = c["HostIdentity"]!.GetValue<bool>(),
            ReadOnlyRoot = c["ReadOnlyRoot"]!.GetValue<bool>(),
            IsolateLAN = c["IsolateLAN"]!.GetValue<bool>(),
            DisableHostLockdown = c["DisableHostLockdown"]!.GetValue<bool>(),
            NetworkBandwidth = new BandwidthRates(c["TxBPS"]!.GetValue<ulong>(), c["RxBPS"]!.GetValue<ulong>()),
            Resources = new Resources(c["Memory"]!.GetValue<long>(), c["CPUMillis"]!.GetValue<long>(), c["Pids"]!.GetValue<long>()),
            PortForwards = c["PortForwards"]?.Deserialize<List<PortForward>>(),
            Mounts = c["Mounts"]?.Deserialize<List<Mount>>(),
            ServeMounts = c["ServeMounts"]?.Deserialize<List<ServeMount>>(),
        };
        if (c["Link"]!.GetValue<bool>())
        {
            cfg.LinkConn = new MemoryStream();
        }
        if (c["Interceptor"]!.GetValue<bool>())
        {
            cfg.StreamInterceptor = static (_, _, _, _) => null;
        }
        if (c["Policy"]!.GetValue<bool>())
        {
            cfg.NetworkPolicy = new NATPolicyConfig();
        }
        if (c["WireGuard"]!.GetValue<bool>())
        {
            cfg.WireGuardConfig = new WireGuardConfig();
        }
        for (int i = 0; i < c["Layers"]!.GetValue<int>(); i++)
        {
            (cfg.OCILayerTars ??= []).Add([]);
        }
        if (c["UnixForwards"] is JsonArray ufs)
        {
            cfg.UnixForwards = [];
            foreach (JsonNode? u in ufs)
            {
                cfg.UnixForwards.Add(new UnixForward
                {
                    GuestPath = Str(u!["GuestPath"]),
                    HostSocket = Str(u["HostSocket"]),
                    Mode = u["Mode"]!.GetValue<uint>(),
                    Dial = u["Dial"]!.GetValue<bool>() ? static _ => Stream.Null : null,
                });
            }
        }
        Socket? sock = null;
        try
        {
            switch (Str(c["Listener"]))
            {
                case "tcp":
                    sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                    sock.Bind(new System.Net.IPEndPoint(System.Net.IPAddress.Loopback, 0));
                    sock.Listen();
                    cfg.ControlListener = new GvxControlNetListener(sock);
                    break;
                case "unix":
                    sock = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                    sock.Bind(new UnixDomainSocketEndPoint(Path.Combine(tmp, "ctl.sock")));
                    sock.Listen();
                    cfg.ControlListener = new GvxControlNetListener(sock);
                    break;
            }
            cfg.NormalizeWithMode(false, host);
        }
        catch (Exception e) when (e is GvxException or GoPathException)
        {
            return ErrNode(e);
        }
        finally
        {
            sock?.Dispose();
        }
        return Ok(new JsonObject
        {
            ["Platform"] = cfg.Platform,
            ["NetworkMode"] = cfg.NetworkMode,
            ["PullPolicy"] = cfg.PullPolicy,
            ["HostDNSServers"] = JsonSerializer.SerializeToNode(cfg.HostDNSServers),
            ["Architecture"] = cfg.Architecture,
            ["CPUProfile"] = cfg.CPUProfile,
            ["Hostname"] = cfg.Hostname,
            ["ControlPolicy"] = cfg.ControlPolicy,
            ["AutoPublishAddr"] = cfg.AutoPublishAddr,
            ["DynamicPortAddrs"] = JsonSerializer.SerializeToNode(cfg.DynamicPortAddrs),
            ["WorkDir"] = cfg.WorkDir,
            ["Umask"] = cfg.Umask is uint m ? m : null,
        });
    }
}
