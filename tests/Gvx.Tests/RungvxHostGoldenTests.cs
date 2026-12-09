// Replays the host goldens of tests/golden/rungvx (host_*.txt), which
// oracle/rungvxgolden/rungvx_host_golden_test.go records from the real
// pkg/rungvx: NAT policy files, cp path rules, host tar packing and
// extraction, the rpcfs server of mount serve, and its polling watcher.
// Each script runs in a fresh directory with the same fixture steps.

using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json.Nodes;
using Gvx.Errors;
using Gvx.GvxControl;
using Gvx.Interop;
using Gvx.Rungvx;
using Xunit;

namespace Gvx.Tests;

[Collection("rungvx-clock")]
public sealed class RungvxHostGoldenTests
{
    private const long NowNs = 1_700_000_000_000_000_000;

    private static long NormNs(long v) => v > NowNs ? 0 : v;

    [Fact]
    public void PureMatchesGo()
    {
        var failures = new List<string>();
        string dir = Directory.CreateTempSubdirectory("rg-host-").FullName;
        try
        {
            foreach (string line in Golden.Lines("rungvx", "host_pure.txt"))
            {
                JsonNode want = JsonNode.Parse(line)!;
                string kind = (string)want["step"]!;
                JsonNode? inp = want["args"]!["in"];
                JsonNode? got = kind switch
                {
                    "yaml" => Policy(() => Rungvx.Rungvx.ParseYAMLNATPolicy(Encoding.UTF8.GetBytes((string)inp!))),
                    "policyFile" => PolicyFile(dir, inp!),
                    "cpEndpoint" => CpEndpoint((string)inp!),
                    "sanitize" => Sanitize(inp!),
                    "symlinkTarget" => Err(() => Rungvx.Rungvx.ValidateSafeSymlinkTarget((string)inp![0]!, (string)inp[1]!)),
                    "renameSegment" => Err(() => Rungvx.Rungvx.ValidateRenameSingleSegment((string)inp!)),
                    "cleanRel" => CleanRel((string)inp!),
                    "serveSpec" => ServeSpec((string)inp!),
                    "ino" => Rungvx.Rungvx.StablePathIno((string)inp!).ToString(System.Globalization.CultureInfo.InvariantCulture),
                    "modeWin" => ModeWin((uint)inp!),
                    "affected" => new JsonArray([.. RpcfsHostWatcher.AffectedWatchPaths((bool)inp!["single"]!, [.. inp["rels"]!.AsArray().Select(x => (string)x!)]).Select(s => (JsonNode?)s)]),
                    _ => throw new InvalidOperationException(kind),
                };
                if (!JsonNode.DeepEquals(want["out"], got))
                {
                    failures.Add($"{kind} {inp?.ToJsonString()}\n  got  {got?.ToJsonString()}\n  want {want["out"]?.ToJsonString()}");
                }
            }
        }
        finally
        {
            Directory.Delete(dir, true);
        }
        Assert.True(failures.Count == 0, $"{failures.Count} cases differ:\n" + string.Join("\n", failures));
    }

    private static JsonNode Policy(Func<Gvx.Netbackend.NATPolicyConfig> f)
    {
        try
        {
            return new JsonObject { ["policy"] = f().ToJson(), ["err"] = "" };
        }
        catch (RungvxException e)
        {
            return new JsonObject { ["policy"] = null, ["err"] = e.Message };
        }
    }

    private static JsonNode PolicyFile(string dir, JsonNode inp)
    {
        string name = (string)inp["name"]!;
        if (inp["data"] is JsonNode data)
        {
            File.WriteAllText(Path.Join(dir, name), (string)data!);
        }
        JsonNode r = Policy(() => Rungvx.Rungvx.ReadNATPolicyFile(Path.Join(dir, name)));
        r["err"] = ((string)r["err"]!).Replace(dir, "$DIR", StringComparison.Ordinal);
        return r;
    }

    private static JsonNode CpEndpoint(string raw)
    {
        CpEndpoint e = Rungvx.Rungvx.ParseCPEndpoint(raw);
        return new JsonObject { ["guest"] = e.IsGuest, ["pipe"] = e.IsPipe, ["name"] = e.SandboxName, ["path"] = e.Path };
    }

    private static JsonNode Sanitize(JsonNode inp)
    {
        try
        {
            (string rel, bool skip) = Rungvx.Rungvx.SanitizeHostTarPath((string)inp["raw"]!, new HostExtractOptions((string)inp["rename"]!, (bool)inp["strip"]!));
            return new JsonObject { ["rel"] = rel, ["skip"] = skip, ["err"] = "" };
        }
        catch (RungvxException e)
        {
            return new JsonObject { ["rel"] = "", ["skip"] = false, ["err"] = e.Message };
        }
    }

    private static JsonNode Err(Action f)
    {
        try
        {
            f();
            return "";
        }
        catch (RungvxException e)
        {
            return e.Message;
        }
    }

    private static JsonNode CleanRel(string raw)
    {
        string? rel = Rungvx.Rungvx.CleanRPCFSRelPath(raw);
        return new JsonObject { ["rel"] = rel ?? "", ["ok"] = rel is not null };
    }

    private static JsonNode ServeSpec(string raw)
    {
        try
        {
            (string h, string g) = Rungvx.Rungvx.ParseServeMountSpec(raw);
            return new JsonObject { ["host"] = h, ["guest"] = g, ["err"] = "" };
        }
        catch (RungvxException e)
        {
            return new JsonObject { ["host"] = "", ["guest"] = "", ["err"] = e.Message };
        }
    }

    // Go os.FileMode bits: ModeDir 1<<31, ModeSymlink 1<<27, ModeSetuid 1<<23, ModeSetgid 1<<22, ModeSticky 1<<20.
    private static JsonNode ModeWin(uint m)
    {
        var st = new HostStat((m & (1u << 31)) != 0, (m & (1u << 27)) != 0, (m & ((1u << 31) | (1u << 27))) == 0, m & 0x1FF,
            (m & (1u << 23)) != 0, (m & (1u << 22)) != 0, (m & (1u << 20)) != 0, 0, 0, 0, 0, 0);
        return new JsonObject { ["windows"] = Rungvx.Rungvx.OsModeToLinuxMode("windows", st), ["linux"] = Rungvx.Rungvx.OsModeToLinuxMode("linux", st) };
    }

    [Fact]
    public void PackMatchesGo() => Replay("host_pack.txt");

    [Fact]
    public void ExtractMatchesGo() => Replay("host_extract.txt");

    [Fact]
    public void RpcfsMatchesGo() => Replay("host_rpcfs.txt");

    [Fact]
    public void WatchMatchesGo() => Replay("host_watch.txt");

    private sealed class Script(string dir) : IDisposable
    {
        public readonly string Dir = dir;
        public readonly HostRoot Fixture = HostRootOpen(dir);
        public RpcfsServeConfig? Cfg;
        public RpcfsHostWatcher? Watcher;
        public readonly List<RPCFSNotifyEvent> Events = [];

        private static HostRoot HostRootOpen(string d) => HostRoot.Open(d);

        public string P(string rel) => Path.Join(Dir, rel);

        public string Norm(string s) => s.Replace(Dir, "$DIR", StringComparison.Ordinal);

        public void Dispose()
        {
            Watcher?.Close();
            Directory.Delete(Dir, true);
        }
    }

    private static void Replay(string file)
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        uint umask = Rungvx.Rungvx.HostProcessUmask();
        Assert.True(umask == 0x12, $"the host goldens assume umask 022, not {umask:x}");
        var failures = new List<string>();
        using var s = new Script(Directory.CreateTempSubdirectory("rg-host-").FullName);
        foreach (string line in Golden.Lines("rungvx", file))
        {
            JsonNode step = JsonNode.Parse(line)!;
            string kind = (string)step["step"]!;
            JsonNode a = step["args"] ?? new JsonObject();
            JsonNode? got = null;
            switch (kind)
            {
                case "mkdir":
                    Directory.CreateDirectory(s.P((string)a["path"]!));
                    File.SetUnixFileMode(s.P((string)a["path"]!), (UnixFileMode)(uint)a["mode"]!);
                    break;
                case "write":
                {
                    string p = s.P((string)a["path"]!);
                    File.WriteAllText(p, (string)a["data"]!);
                    File.SetUnixFileMode(p, (UnixFileMode)(uint)a["mode"]!);
                    long ns = (long)a["ns"]!;
                    s.Fixture.Chtimes((string)a["path"]!, ns, ns);
                    break;
                }
                case "chtimes":
                {
                    long ns = (long)a["ns"]!;
                    s.Fixture.Chtimes((string)a["path"]!, ns, ns);
                    break;
                }
                case "symlink":
                    File.CreateSymbolicLink(s.P((string)a["path"]!), (string)a["target"]!);
                    break;
                case "chmod":
                    File.SetUnixFileMode(s.P((string)a["path"]!), (UnixFileMode)(uint)a["mode"]!);
                    break;
                case "rename":
                    s.Fixture.Rename((string)a["from"]!, (string)a["to"]!);
                    break;
                case "remove":
                    s.Fixture.Remove((string)a["path"]!);
                    break;
                case "tree":
                    got = Tree(s, (string)a["path"]!);
                    break;
                case "serve":
                {
                    s.Watcher?.Close();
                    s.Watcher = null;
                    HostRoot root = HostRoot.Open(s.P((string)a["root"]!));
                    bool single = (bool)a["single"]!;
                    string leaf = (string)a["leaf"]!;
                    if ((bool)a["watch"]!)
                    {
                        s.Watcher = new RpcfsHostWatcher(root, single, leaf, 3_600_000_000_000, 3, ev =>
                        {
                            lock (s.Events)
                            {
                                s.Events.Add(ev);
                            }
                        });
                    }
                    s.Cfg = new RpcfsServeConfig(root, single, leaf, (bool)a["ro"]!, (long)a["maxRead"]!, (int)a["maxEvent"]!, s.Watcher);
                    break;
                }
                case "rpcfs":
                {
                    var req = new RPCFSRequest();
                    Assert.Null(ControlJson.Unmarshal(Encoding.UTF8.GetBytes(a.ToJsonString()), req));
                    RPCFSResponse resp = Rungvx.Rungvx.ServeRPCFSRequestWithConfig(s.Cfg!, req);
                    if (resp.Entry is not null)
                    {
                        NormEntry(resp.Entry);
                    }
                    foreach (RPCFSEntry e in resp.Entries ?? [])
                    {
                        NormEntry(e);
                    }
                    got = Encoding.UTF8.GetString(ControlJson.Marshal(resp));
                    break;
                }
                case "watchAdd":
                    got = s.Watcher!.Add((string)a["path"]!);
                    break;
                case "watchRemove":
                    s.Watcher!.Remove((string)a["path"]!);
                    break;
                case "scan":
                {
                    s.Events.Clear();
                    s.Watcher!.ScanAll(CancellationToken.None);
                    var evs = s.Events.ToList();
                    var sorted = evs.Select((e, i) => (e, i)).OrderBy(x => x.e.Path, StringComparer.Ordinal).ThenBy(x => x.i).Select(x => x.e);
                    got = new JsonArray([.. sorted.Select(e => (JsonNode?)Encoding.UTF8.GetString(ControlJson.Marshal(e)))]);
                    break;
                }
                case "extract":
                {
                    string err = "";
                    try
                    {
                        Rungvx.Rungvx.ExtractTarToHostDir(new MemoryStream(Convert.FromBase64String((string)a["tar"]!)), s.P((string)a["dest"]!),
                            new HostExtractOptions((string)a["rename"]!, (bool)a["strip"]!));
                    }
                    catch (RungvxException e)
                    {
                        err = s.Norm(e.Message);
                    }
                    got = new JsonObject { ["err"] = err, ["tree"] = Tree(s, (string)a["dest"]!) };
                    break;
                }
                case "pack":
                    got = Pack(s, (string)a["src"]!, (string)a["rename"]!, (bool)a["follow"]!);
                    break;
                default:
                    throw new InvalidOperationException(kind);
            }
            if (step["out"] is JsonNode want && !JsonNode.DeepEquals(want, got))
            {
                failures.Add($"{kind} {a.ToJsonString()}\n  got  {got?.ToJsonString()}\n  want {want.ToJsonString()}");
            }
        }
        Assert.True(failures.Count == 0, $"{failures.Count} steps differ:\n" + string.Join("\n", failures));
    }

    private static void NormEntry(RPCFSEntry e)
    {
        e.AtimeNS = NormNs(e.AtimeNS);
        e.MtimeNS = NormNs(e.MtimeNS);
        e.CtimeNS = NormNs(e.CtimeNS);
        if ((e.Mode & 0xF000) == 0x4000)
        {
            e.Size = 0;
        }
    }

    private static string Oct(uint m) => "0" + Convert.ToString(m, 8);

    // The listing of the Go script: type, chmod bits, nlink, mtime, and contents.
    private static JsonNode Tree(Script s, string rel)
    {
        var outp = new List<string>();
        string b = s.P(rel);
        void Walk(string p, string r)
        {
            Span<byte> st = stackalloc byte[256];
            int rc = Posix.Fstatat(-100, Encoding.UTF8.GetBytes(p + "\0"), st, 0x100);
            if (rc < 0)
            {
                outp.Add("error " + s.Norm(new GoPathErrorText("lstat", p, rc).Text));
                return;
            }
            bool x64 = RuntimeInformation.ProcessArchitecture == Architecture.X64;
            uint mode = MemoryMarshal.Read<uint>(st[(x64 ? 24 : 16)..]);
            uint perm = mode & 0xFFF;
            switch (mode & 0xF000)
            {
                case 0xA000:
                    outp.Add("l " + r + " -> " + new FileInfo(p).LinkTarget);
                    break;
                case 0x4000:
                    outp.Add("d " + r + " " + Oct(perm));
                    foreach (string c in Directory.EnumerateFileSystemEntries(p).Select(Path.GetFileName).Order(StringComparer.Ordinal)!)
                    {
                        Walk(Path.Join(p, c), r == "." ? c : r + "/" + c);
                    }
                    break;
                default:
                {
                    ulong nlink = x64 ? MemoryMarshal.Read<ulong>(st[16..]) : MemoryMarshal.Read<uint>(st[20..]);
                    long mt = MemoryMarshal.Read<long>(st[88..]) * 1_000_000_000 + MemoryMarshal.Read<long>(st[96..]);
                    outp.Add($"f {r} {Oct(perm)} nlink={nlink} mtime={NormNs(mt)} {File.ReadAllText(p)}");
                    break;
                }
            }
        }
        Walk(b, ".");
        outp.Sort(string.CompareOrdinal);
        return new JsonArray([.. outp.Select(x => (JsonNode?)x)]);
    }

    private readonly record struct GoPathErrorText(string Op, string Path, int Rc)
    {
        public string Text => $"{Op} {Path}: {Gvx.Host.HostErrno.FromResult(Rc).HostMessage()}";
    }

    private static string Field(ReadOnlySpan<byte> b)
    {
        int n = b.IndexOf((byte)0);
        return Encoding.UTF8.GetString(n < 0 ? b : b[..n]);
    }

    private static long Octal(ReadOnlySpan<byte> b) => Convert.ToInt64(Field(b).Trim(' ') is { Length: > 0 } t ? t : "0", 8);

    // The fields that the Go script prints from tar.Reader for USTAR archives.
    private static List<string> TarEntries(byte[] raw)
    {
        var outp = new List<string>();
        int off = 0;
        while (off + 512 <= raw.Length)
        {
            ReadOnlySpan<byte> h = raw.AsSpan(off, 512);
            if (h.IndexOfAnyExcept((byte)0) < 0)
            {
                break;
            }
            string name = Field(h[..100]);
            string prefix = Field(h.Slice(345, 155));
            if (prefix.Length != 0)
            {
                name = prefix + "/" + name;
            }
            long size = Octal(h.Slice(124, 12));
            long mtime = Octal(h.Slice(136, 12));
            char typ = (char)h[156];
            string magic = Encoding.Latin1.GetString(h.Slice(257, 8));
            string format = magic == "ustar\u000000" ? "USTAR" : magic == "ustar  \u0000" ? "GNU" : "<unknown>";
            bool self = Octal(h.Slice(108, 8)) == Posix.Getuid() && Octal(h.Slice(116, 8)) == Posix.Getgid();
            bool named = Field(h.Slice(265, 32)).Length != 0 && Field(h.Slice(297, 32)).Length != 0;
            string data = Encoding.UTF8.GetString(raw, off + 512, (int)size);
            outp.Add($"{typ} {name} mode={Oct((uint)Octal(h.Slice(100, 8)))} size={size} mtime={NormNs(mtime * 1_000_000_000)} link={Field(h.Slice(157, 100))} self={(self ? "true" : "false")} named={(named ? "true" : "false")} format={format} data={data}");
            off += 512 + (int)((size + 511) / 512 * 512);
        }
        return outp;
    }

    private static JsonNode Pack(Script s, string src, string rename, bool follow)
    {
        var ms = new MemoryStream();
        string err = "";
        try
        {
            Rungvx.Rungvx.PackHostToTar(ms, s.Dir + "/" + src, rename, follow);
        }
        catch (RungvxException e)
        {
            err = s.Norm(e.Message);
        }
        byte[] raw = ms.ToArray();
        var entries = new JsonArray();
        foreach (string e in TarEntries(raw))
        {
            entries.Add(e);
        }
        return new JsonObject { ["entries"] = entries.Count == 0 ? null : entries, ["err"] = err, ["len"] = raw.Length };
    }
}
