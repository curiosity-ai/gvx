// Differential tests for the unexported parts of pkg/sentry/fsimpl/hostfs
// (oracle/hostfsshadow/emit.go): the .gvx_meta codec, the journal, and the
// orphan collector.

using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.Versioning;
using System.Text;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Hostfs;
using Workspace = Gvx.Sentry.Fsimpl.Hostfs.Workspace;

namespace Gvx.Tests;

/// <summary>Replays codec.txt and journal.txt of the hostfs shadow golden.</summary>
[SupportedOSPlatform("linux")]
public class HostfsShadowTests
{
    private static string Q(string s) => GoText.Quote(Encoding.Latin1.GetBytes(s));

    private static byte[] L1(string s) => Encoding.Latin1.GetBytes(s);

    private static string O(ulong v) => Convert.ToString((long)v, 8);

    private static List<MetaOp> Recs()
    {
        var fk = new FileKey(0, 12345, 0, 1_700_000_000_123);
        return
        [
            new(RecKey.OfInode(fk), new Rec { Attr = new POSIXAttr { Mode = 0x81A4, UID = 1000, GID = 1000, Ctime = 5 }, Hint = "a.txt", Parent = new FileKey(0, 2, 0, 0), Leaf = "a.txt" }),
            new(new RecKey(RecKind.Name, new FileKey(7, 2, 0, 0), null, "ln"), new Rec { Attr = new POSIXAttr { Mode = 0xA1FF, Symlink = "target/x", Atime = -1, Mtime = 1L << 40, Ctime = -(1L << 62) }, Hint = "ln" }),
            new(RecKey.OfPath("sub/b"), new Rec
            {
                Attr = new POSIXAttr
                {
                    Mode = 0x21A4,
                    Rdev = (1UL << 32) | 3,
                    Xattrs = new Dictionary<string, byte[]>(StringComparer.Ordinal) { ["user.z"] = "zz"u8.ToArray(), ["trusted.a"] = [0, 1, 2], ["user.e"] = [] },
                },
                Hint = "sub/b",
            }),
            new(new RecKey(RecKind.PathName, default, "sub", "lÿ"), new Rec { Attr = new POSIXAttr { Mode = 0xA1FF, Symlink = "\u0001þ" }, Hint = "sub/lÿ" }),
            new(RecKey.OfInode(fk), null),
            new(new RecKey(RecKind.PathName, default, "d", "n"), null),
        ];
    }

    private static byte[] Op(MetaOp op)
    {
        var b = new List<byte>();
        MetaCodec.AppendOp(b, op);
        return [.. b];
    }

    private static byte[] Frame(byte[] payload)
    {
        var b = new List<byte>();
        MetaCodec.AppendFrame(b, [.. payload]);
        return [.. b];
    }

    private static string OpString(RecKey k, Rec? r)
    {
        string s = string.Create(CultureInfo.InvariantCulture,
            $"k={(int)k.Kind} id={k.Id.Dev}/{k.Id.Ino}/{k.Id.Ino2}/{k.Id.Btime} path={Q(k.Path ?? "")} name={Q(k.Name ?? "")}");
        if (r is null)
        {
            return s + " del";
        }
        POSIXAttr a = r.Attr;
        var xs = new List<string>();
        if (a.Xattrs is not null)
        {
            foreach (KeyValuePair<string, byte[]> kv in a.Xattrs)
            {
                xs.Add(kv.Key + "=" + Convert.ToHexStringLower(kv.Value));
            }
        }
        xs.Sort(string.CompareOrdinal);
        return s + string.Create(CultureInfo.InvariantCulture,
            $" mode={O(a.Mode)} uid={a.UID} gid={a.GID} rdev={a.Rdev} a={a.Atime} m={a.Mtime} c={a.Ctime} sym={Q(a.Symlink)} hint={Q(r.Hint)} x=[{string.Join(',', xs)}] parent={r.Parent.Dev}/{r.Parent.Ino}/{r.Parent.Ino2}/{r.Parent.Btime} leaf={Q(r.Leaf)}");
    }

    private static string ImageString(MetaImage img, string? err)
    {
        if (err is not null)
        {
            return "error " + err;
        }
        var lines = new List<string>();
        if (img.Recs is not null)
        {
            foreach (KeyValuePair<RecKey, Rec> kv in img.Recs)
            {
                lines.Add(OpString(kv.Key, kv.Value));
            }
        }
        if (img.Paths is not null)
        {
            foreach (KeyValuePair<string, POSIXAttr> kv in img.Paths)
            {
                POSIXAttr a = kv.Value;
                lines.Add(string.Create(CultureInfo.InvariantCulture,
                    $"path {Q(kv.Key)} mode={O(a.Mode)} uid={a.UID} gid={a.GID} sym={Q(a.Symlink)} x={a.Xattrs?.Count ?? 0} rdev={a.Rdev} c={a.Ctime}"));
            }
        }
        lines.Sort(string.CompareOrdinal);
        return string.Create(CultureInfo.InvariantCulture,
            $"legacy={(img.Legacy ? "true" : "false")} size={img.Size} ops={img.Ops} torn={(img.Torn ? "true" : "false")} recs={img.Recs?.Count ?? 0} paths={(img.Paths is not null ? "true" : "false")} [{string.Join("; ", lines)}]");
    }

    private static void Uvarint(List<byte> b, ulong v) => MetaCodec.AppendUvarint(b, v);

    private static byte[] V3Op(byte op, string key, string body)
    {
        var b = new List<byte> { op };
        Uvarint(b, (ulong)key.Length);
        b.AddRange(L1(key));
        if (op == 1)
        {
            byte[] bb = Encoding.UTF8.GetBytes(body);
            Uvarint(b, (ulong)bb.Length);
            b.AddRange(bb);
        }
        return [.. b];
    }

    private static byte[] Cat(params byte[][] parts) => [.. parts.SelectMany(p => p)];

    private static List<(string Name, byte[] Raw)> ParseCases(List<MetaOp> ops)
    {
        byte[] header = [.. "GVXMETA"u8, 4];
        byte[] J(params byte[][] frames) => Cat([header, .. frames]);
        byte[] put0 = Op(ops[0]), put1 = Op(ops[1]), del0 = Op(ops[4]);
        byte[] bad = Frame(put0);
        bad[5] ^= 1;
        byte[] escKey = Op(new MetaOp(RecKey.OfPath("../x"), new Rec()));
        byte[] escName = Op(new MetaOp(new RecKey(RecKind.Name, default, null, "a/b"), new Rec()));
        byte[] escHint = Op(new MetaOp(RecKey.OfPath("x"), new Rec { Hint = "/abs" }));
        byte[] unknownKind = [1, 9, 0];
        byte[] badOp = [3, .. put0.AsSpan(1)];
        var extra = new List<byte> { 1 };
        MetaCodec.AppendKey(extra, RecKey.OfPath("e"));
        var body = new List<byte>();
        MetaCodec.AppendBody(body, new Rec { Attr = new POSIXAttr { Mode = 0x8180 }, Hint = "e" });
        body.Add(0xAA);
        body.Add(0xBB);
        Uvarint(extra, (ulong)body.Count);
        extra.AddRange(body);
        var shortOp = new List<byte> { 1 };
        MetaCodec.AppendKey(shortOp, RecKey.OfPath("s"));
        var sbody = new List<byte>();
        Uvarint(sbody, 0x81A4);
        for (int i = 0; i < 3; i++)
        {
            Uvarint(sbody, 0);
        }
        for (int i = 0; i < 3; i++)
        {
            MetaCodec.AppendVarint(sbody, 0);
        }
        sbody.AddRange([0, 0, 0]);
        Uvarint(shortOp, (ulong)sbody.Count);
        shortOp.AddRange(sbody);
        byte[] v3h = [.. "GVXMETA"u8, 3];
        return
        [
            ("empty", []),
            ("header", J()),
            ("prefix", "GVXM"u8.ToArray()),
            ("prefix-full7", "GVXMETA"u8.ToArray()),
            ("bad-prefix", "GVXN"u8.ToArray()),
            ("unknown", "hello world"u8.ToArray()),
            ("version9", "GVXMETA9"u8.ToArray()),
            ("puts", J(Frame(put0), Frame(put1))),
            ("put-del", J(Frame(Cat(put0, put1)), Frame(del0))),
            ("torn-len", Cat(J(Frame(put0)), [1, 2, 3])),
            ("torn-crc", J(Frame(put1), bad, Frame(put0))),
            ("esc-key", J(Frame(escKey))),
            ("esc-name", J(Frame(escName))),
            ("esc-hint", J(Frame(escHint))),
            ("unknown-kind", J(Frame(unknownKind))),
            ("bad-op", J(Frame(badOp))),
            ("extra-fields", J(Frame([.. extra]))),
            ("short-body", J(Frame([.. shortOp]))),
            ("v3", Cat(v3h, Frame(Cat(V3Op(1, "a.txt", """{"mode":33188,"uid":3,"xattrs":{"user.k":"dmFs"}}"""), V3Op(1, "../x", """{"mode":1}"""))))),
            ("v3-del", Cat(v3h, Frame(V3Op(1, "b", """{"mode":33188}""")), Frame(V3Op(2, "b", "")))),
            ("v3-badop", Cat(v3h, Frame(V3Op(5, "b", "")))),
            ("json-v1", Encoding.UTF8.GetBytes("""{"version":1,"entries":{"a":{"mode":33188,"uid":1,"gid":2},"/abs":{"mode":1},"./b//c":{"MODE":420,"Symlink":"t"},".":{"mode":1},".GVX_META.lock":{"mode":2}}}""")),
            ("json-v2-x", Encoding.UTF8.GetBytes("""{"version":2,"entries":{"d":{"mode":16877,"xattrs":{"user.a":"AAEC","user.n":null},"rdev":7,"atime":-5,"mtime":6}}}""")),
            ("json-null-entry", Encoding.UTF8.GetBytes("""{"version":2,"entries":{"n":null}}""")),
            ("json-v3num", Encoding.UTF8.GetBytes("""{"version":3,"entries":{}}""")),
            ("json-noversion", Encoding.UTF8.GetBytes("""{"entries":{"a":{"mode":1}}}""")),
        ];
    }

    [Fact]
    public void CodecMatchesGo()
    {
        List<MetaOp> ops = Recs();
        var got = new List<string>();
        var all = new List<byte>();
        for (int i = 0; i < ops.Count; i++)
        {
            byte[] b = Op(ops[i]);
            all.AddRange(b);
            got.Add($"op {i} {Convert.ToHexStringLower(b)}");
        }
        got.Add("frame " + Convert.ToHexStringLower(Frame([.. all])));
        byte[] snap = MetaCodec.Snapshot(ops.GetRange(0, 4));
        got.Add($"snapshot {snap.Length} {Convert.ToHexStringLower(snap)}");
        foreach ((string name, byte[] raw) in ParseCases(ops))
        {
            string? err = MetaCodec.ParseMeta(raw, out MetaImage img);
            got.Add($"parse {name} => {ImageString(img, err)}");
        }
        foreach (string name in new[] { ".gvx_meta", ".GVX_Meta", ".gvx_meta.lock", ".gvx_meta.tmp", ".gvx_meta.tmp.abc", ".gvx_meta.tmpx", "sub/.gvx_meta", ".gvx_metaX" })
        {
            got.Add($"reserved {Q(name)} => {(Workspace.IsReservedName(name) ? "true" : "false")}");
        }
        string[] want = Golden.Lines("hostfsshadow", "codec.txt");
        Compare(want, got);
    }

    private static void Compare(string[] want, List<string> got)
    {
        var mismatches = new List<string>();
        for (int i = 0; i < Math.Max(want.Length, got.Count); i++)
        {
            string w = i < want.Length ? want[i] : "<none>";
            string g = i < got.Count ? got[i] : "<none>";
            if (w != g)
            {
                mismatches.Add($"line {i}\n  want: {w}\n  got:  {g}");
            }
        }
        Assert.True(mismatches.Count == 0, string.Join('\n', mismatches.Take(20)) + $"\n({mismatches.Count} mismatches)");
    }

    [Fact]
    public void CrcMatchesCastagnoli()
    {
        // The check value of CRC-32C.
        Assert.Equal(0xE3069283u, MetaCodec.Crc32C("123456789"u8));
        Span<byte> b = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(b, MetaCodec.Crc32C([]));
        Assert.Equal(0u, BinaryPrimitives.ReadUInt32LittleEndian(b));
    }

    private sealed class ShadowState
    {
        private string _base = "";
        private Workspace? _w;
        private int _fault;
        private long _now;
        private static readonly string[] s_tree = ["a.txt", "b.txt", "sub/", "sub/c.txt", "sub/deep/", "sub/deep/d.txt"];

        private static string ErrText(Errno err) =>
            err == Errno.NOERRNO ? "ok" : "e" + ((uint)HostfsErrors.TranslateError(err)).ToString(CultureInfo.InvariantCulture);

        private string Ws => Path.Combine(_base, "ws");

        private string Open(string[] f)
        {
            var opts = new WorkspaceOptions { Coalesce = 0, NoOrphanGC = true };
            foreach (string o in f.Skip(1))
            {
                string[] kv = o.Split('=');
                if (kv[0] == "slack")
                {
                    opts.JournalSlack = int.Parse(kv[1], CultureInfo.InvariantCulture);
                }
                else if (kv[0] == "pathkeys")
                {
                    opts.PathKeys = true;
                }
                else if (kv[0] == "clock")
                {
                    opts.Clock = () => _now;
                }
            }
            _w?.Close();
            string? err = Workspace.OpenWorkspaceInternal(Ws, false, opts, out _w);
            if (err is not null)
            {
                return "error " + err;
            }
            _w!.AppendFault = frame =>
            {
                if (_fault == 0)
                {
                    return (frame.Length, Errno.NOERRNO);
                }
                int n = _fault;
                _fault = 0;
                return (Math.Min(n, frame.Length), Errno.EIO);
            };
            return "ok";
        }

        private static string Frames(string path)
        {
            if (!File.Exists(path))
            {
                return "missing";
            }
            byte[] raw = File.ReadAllBytes(path);
            if (raw.Length < MetaCodec.JournalHeader)
            {
                return "short " + raw.Length.ToString(CultureInfo.InvariantCulture);
            }
            var counts = new List<string>();
            int off = MetaCodec.JournalHeader;
            bool torn = false;
            while (off < raw.Length)
            {
                if (!MetaCodec.NextFrame(raw.AsSpan(off), out int start, out int len))
                {
                    torn = true;
                    break;
                }
                int puts = 0, dels = 0;
                ReadOnlySpan<byte> p = raw.AsSpan(off + start, len);
                while (!p.IsEmpty && MetaCodec.ReadOp(p, out MetaOp op, out int used))
                {
                    if (op.R is null)
                    {
                        dels++;
                    }
                    else
                    {
                        puts++;
                    }
                    p = p[used..];
                }
                counts.Add(string.Create(CultureInfo.InvariantCulture, $"{puts}+{dels}"));
                off += MetaCodec.FrameHeader + len;
            }
            return string.Create(CultureInfo.InvariantCulture, $"v{raw[7]} [{string.Join(' ', counts)}] torn={(torn ? "true" : "false")}");
        }

        public string Run(string line)
        {
            string[] f = line.Split(' ');
            Workspace w = _w!;
            switch (f[0])
            {
                case "open":
                    _base = Directory.CreateTempSubdirectory("hostfs-shadow-").FullName;
                    Directory.CreateDirectory(Ws);
                    foreach (string e in s_tree)
                    {
                        string p = Path.Combine(Ws, e.TrimEnd('/'));
                        if (e.EndsWith('/'))
                        {
                            Directory.CreateDirectory(p);
                        }
                        else
                        {
                            File.WriteAllText(p, e);
                        }
                    }
                    return Open(f);
                case "reopen":
                    return Open(f);
                case "close":
                {
                    Errno err = w.Close();
                    _w = null;
                    Directory.Delete(_base, true);
                    return ErrText(err);
                }
                case "mkdir":
                    return ErrText(w.Mkdir(f[1], 0x1C0, 0, 0));
                case "chmod":
                    return ErrText(w.SetAttr(f[1], Convert.ToUInt32(f[2], 8) & 0xFFF, null, null));
                case "chown":
                    return ErrText(w.SetAttr(f[1], null, uint.Parse(f[2], CultureInfo.InvariantCulture), uint.Parse(f[3], CultureInfo.InvariantCulture)));
                case "symlink":
                    return ErrText(w.Symlink(f[1], f[2], 0, 0));
                case "unlink":
                    return ErrText(w.UnlinkLast(f[1], out _));
                case "rename":
                    return ErrText(w.Rename(f[1], f[2], out _));
                case "hostrm":
                    File.Delete(Path.Combine(Ws, f[1]));
                    return "ok";
                case "hostrmdir":
                    Directory.Delete(Path.Combine(Ws, f[1]), true);
                    return "ok";
                case "hostmv":
                    File.Move(Path.Combine(Ws, f[1]), Path.Combine(Ws, f[2]));
                    return "ok";
                case "hostwrite":
                    File.WriteAllText(Path.Combine(Ws, f[1]), "new");
                    return "ok";
                case "fault":
                    _fault = int.Parse(f[1], CultureInfo.InvariantCulture);
                    return "ok";
                case "flush":
                {
                    string res = w.FlushMeta() is null ? "ok" : "error";
                    (int ops, bool compact) = w.JournalStats();
                    return string.Create(CultureInfo.InvariantCulture, $"{res} ops={ops} compact={(compact ? "true" : "false")} pending={w.Meta.Pending()}");
                }
                case "frames":
                    return Frames(Path.Combine(Ws, Workspace.MetaFileName));
                case "advance":
                    _now += long.Parse(f[1], CultureInfo.InvariantCulture) * 1_000_000_000L;
                    return "ok";
                case "sweep":
                    w.SweepPins();
                    return "ok";
                case "pins":
                    return w.PinCount().ToString(CultureInfo.InvariantCulture);
                case "lookup":
                    return ErrText(w.Lookup(f[1], out _));
                case "orphanpass":
                    w.OrphanPass();
                    return "ok";
                case "count":
                    return w.Meta.Count().ToString(CultureInfo.InvariantCulture);
                case "paths":
                {
                    List<string> p = w.Meta.Paths();
                    p.Sort(string.CompareOrdinal);
                    return "[" + string.Join(' ', p) + "]";
                }
            }
            throw new InvalidOperationException("unknown command " + f[0]);
        }
    }

    [Fact]
    public void JournalMatchesGo()
    {
        var got = new List<string>();
        ShadowState? s = null;
        foreach (string line in Golden.Lines("hostfsshadow", "journal.txt"))
        {
            string cmd = line[..line.IndexOf(" => ", StringComparison.Ordinal)];
            if (cmd.StartsWith("open", StringComparison.Ordinal))
            {
                s = new ShadowState();
            }
            got.Add($"{cmd} => {s!.Run(cmd)}");
        }
        Compare(Golden.Lines("hostfsshadow", "journal.txt"), got);
    }
}
