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
            new(new RecKey(RecKind.PathName, default, "sub", "l\u00ff"), new Rec { Attr = new POSIXAttr { Mode = 0xA1FF, Symlink = "\u0001\u00fe" }, Hint = "sub/l\u00ff" }),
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

    private static readonly string[] s_names =
    [
        "plain", "a.txt", "MiXeD.Case", "UPPER", "lower", "a:b", "q?x", "pipe|x", "star*", "lt<gt>",
        "back\\slash", "quote\"x", "tab\tx", "nl\nx", "trail.", "trail ", "a. ", "...",
        "CON", "con.txt", "Com1", "LPT9.log", G("COM\u00b9"), "COM0", "COMa", "AUX ", "nul.a.b", "CONIN$", "conout$.x", "CONS",
        "~gvx~x", "~gvx~tmp.y", "tmp.a", "swap.b", "50%", "%41", G("caf\u00e9"), G("cafe\u0301"), G("\u00c9COLE"),
        G("stra\u00dfe"), "STRASSE", G("\u212a"), "k", G("\u017f"), "S", G("\u03a3\u03c3\u03c2"), G("\u0130"), G("\u0131"),
        G("\U0001F600x"), G("\U00010400\U00010428"), "bad\u00ffbyte", "\u00e2\u0082", "\u00ed\u00a0\u0080", "", ".", "..",
        new string('a', 255), new string('a', 256), G(string.Concat(Enumerable.Repeat("\U0001F600", 64))), G(string.Concat(Enumerable.Repeat("\u00e9", 128))),
    ];

    // G: the Latin-1 workspace form of a UTF-8 string.
    private static string G(string s) => Encoding.Latin1.GetString(Encoding.UTF8.GetBytes(s));

    private static string CodecErr(Errno e) => e == Errno.NOERRNO ? "ok" : e == HostfsErrors.ErrNameTooLong ? "toolong" : "error";

    private static string Bool(bool b) => b ? "true" : "false";

    [Fact]
    public void NameCodecMatchesGo()
    {
        var got = new List<string>();
        (string Name, WorkspaceCaps Caps)[] caps =
        [
            ("linux", new WorkspaceCaps { CaseSensitive = true }),
            ("darwin", new WorkspaceCaps { CaseSensitive = false, UnicodeNormalized = true }),
            ("windows", new WorkspaceCaps { CaseSensitive = false, RestrictsWinNames = true }),
            ("wincs", new WorkspaceCaps { CaseSensitive = true, RestrictsWinNames = true }),
            ("norm", new WorkspaceCaps { CaseSensitive = true, UnicodeNormalized = true }),
        ];
        foreach ((string cname, WorkspaceCaps c) in caps)
        {
            var codec = new NameCodec(c);
            got.Add($"codec {cname} active={Bool(codec.Active)} win={Bool(codec.WinNames)} fold={Bool(codec.FoldCase)} max={codec.MaxLevel()}");
            foreach (string n in s_names)
            {
                Errno ferr = codec.Forms(n, out List<string> forms);
                Errno lerr = codec.LeafForm(n, out string leaf);
                Errno herr = codec.ToHost(n, null, out string host);
                int taken = 0;
                Errno h2err = codec.ToHost(n, _ => ++taken < 2, out string host2);
                if (herr != Errno.NOERRNO)
                {
                    host = "";
                }
                if (h2err != Errno.NOERRNO)
                {
                    host2 = "";
                }
                string back = codec.ToGuest(host);
                bool cok = codec.CanonicalGuest(host, out string canon);
                got.Add($"  {Q(n)} forms={CodecErr(ferr)}[{string.Join(' ', forms.Select(Q))}] leaf={CodecErr(lerr)}:{Q(leaf)} host={CodecErr(herr)}:{Q(host)} host2={CodecErr(h2err)}:{Q(host2)} back={Q(back)} canon={Bool(cok)}:{Q(canon)} prefix={Bool(n.Length != 0 && codec.NeedsPrefix(n))}");
            }
        }
        foreach (string n in s_names)
        {
            bool fr = false;
            if (n.Length != 0)
            {
                (int r, _) = GoText.DecodeRune(L1(n));
                fr = NameCodec.IsFoldRepresentative(r);
            }
            got.Add($"fold {Q(n)} => {Q(NameCodec.FoldKey(n, false))} {Q(NameCodec.FoldKey(n, true))} device={Bool(NameCodec.IsReservedDeviceName(n))} fr={Bool(fr)}");
        }
        foreach (string host in new[] { "~gvx~", "~gvx~a%2", "~gvx~a%zz", "~gvx~%2F", "~gvx~%41b", "~gvx~a%3Ab", "~gvx~%2E%2E", "~gvx~ok" })
        {
            bool ok = NameCodec.Decode(host, out string g);
            got.Add($"decode {Q(host)} => {Q(g)} {Bool(ok)}");
        }
        foreach (string goos in new[] { "linux", "darwin", "windows" })
        {
            ClutterRules r = ClutterRules.For(goos);
            foreach (string leaf in new[] { ".DS_Store", ".ds_store", "Thumbs.db", "THUMBS.DB", "._", "._x", "._.DS_Store", "x" })
            {
                got.Add($"clutter {goos} {Q(leaf)} candidate={Bool(r.Candidate(leaf))} content={Bool(r.NeedsContent(leaf))}");
            }
        }
        foreach (string n in s_nfc)
        {
            got.Add($"nfc {Q(n)} => {GoText.Quote(FoldTable.Nfc(L1(n)))}");
        }
        var buf = new List<byte>(50_000_000);
        Span<int> rs = stackalloc int[3];
        Span<byte> enc = stackalloc byte[12];
        for (int r = 0; r <= 0x10FFFF; r++)
        {
            if (!Rune.IsValid(r))
            {
                continue;
            }
            for (int form = 0; form < 6; form++)
            {
                int len = form switch
                {
                    0 => Set(rs, r),
                    1 => Set(rs, r, 0x301),
                    2 => Set(rs, r, 0x302, 0x323),
                    3 => Set(rs, 0x1100, r),
                    4 => Set(rs, r, 0x11A8),
                    _ => Set(rs, 0x301, r),
                };
                int w = 0;
                for (int k = 0; k < len; k++)
                {
                    w += new Rune(rs[k]).EncodeToUtf8(enc[w..]);
                }
                buf.AddRange(FoldTable.Nfc(enc[..w]));
                buf.Add((byte)'\n');
            }
        }
        got.Add($"nfcsum {buf.Count} {MetaCodec.Crc32C(System.Runtime.InteropServices.CollectionsMarshal.AsSpan(buf)):x8}");
        Compare(Golden.Lines("hostfsshadow", "names.txt"), got);
    }

    private static int Set(Span<int> rs, params ReadOnlySpan<int> v)
    {
        v.CopyTo(rs);
        return v.Length;
    }

    private static readonly string[] s_nfc =
    [
        G("\u1100\u1161\u11a8"), G("\uac00\u11a8"), G("\u1100\u1161x"), G("a\u0328\u0301"), G("A\u0301\u0328"), G("\u1e0b\u0323"), G("\u0344"),
        G("\u0958"), G("e\u0301\u0301"), "\u00ff" + G("e\u0301"), "e\u00ff" + G("\u0301"), G("\u0301e"), G("e\u0301") + "\u00ff", "\u00e2\u0082" + G("\u0301"), G("o\u031b\u0323\u0302"),
        G("\u212b"), G("\u2126x"), G("\u00c5\u0327"), G("\u0bca\u0bd7"), G("\u0b47\u0b3e"), G("\U0001d15e\U0001d165"),
        G("e" + string.Concat(Enumerable.Repeat("\u0301", 31)) + "x"), G("e" + string.Concat(Enumerable.Repeat("\u0316\u0301", 20))), G(string.Concat(Enumerable.Repeat("\u0301", 35))),
    ];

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
