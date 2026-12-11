// Port of pkg/sentry/fsimpl/hostfs meta_rec.go (the journal encoding),
// metastore.go (parseMeta, frames, snapshots), and metastore_legacy.go (the
// JSON document and the version 3 journal of earlier releases).

using System.Buffers.Binary;
using System.Numerics;
using System.Text;
using System.Text.Json;

using Gvx.Errors;

namespace Gvx.Sentry.Fsimpl.Hostfs;

/// <summary>One journal operation (Go: metaOp): a put, or a delete when R is null.</summary>
internal readonly record struct MetaOp(RecKey Key, Rec? R);

/// <summary>The content of a .gvx_meta file (Go: metaImage).</summary>
internal sealed class MetaImage
{
    /// <summary>The records of the current form.</summary>
    public Dictionary<RecKey, Rec>? Recs;

    /// <summary>The records of an older form, by guest path.</summary>
    public Dictionary<string, POSIXAttr>? Paths;

    public bool Legacy;
    public long Size;
    public int Ops;
    public bool Torn;
}

/// <summary>The binary form of .gvx_meta records and frames.</summary>
internal static class MetaCodec
{
    public const string JournalMagic = "GVXMETA";
    public const byte JournalVersion = 4;
    public const byte JournalVersionV3 = 3;
    public const int JournalHeader = 8;
    public const int FrameHeader = 8;
    public const int MaxFrameBytes = 32 << 20;
    public const int SnapshotFrameOps = 2048;

    private const byte OpPut = 1;
    private const byte OpDel = 2;
    private const byte OpSetV3 = 1;
    private const byte OpDeleteV3 = 2;
    private const int MetaVersion = 2;
    private const int MetaVersionV1 = 1;

    /// <summary>keysCarryBirthTime (caps_ids_linux.go).</summary>
    public static readonly bool KeysCarryBirthTime = OperatingSystem.IsLinux();

    /// <summary>The CRC-32C (Castagnoli) of data, as crc32.Checksum computes it.</summary>
    public static uint Crc32C(ReadOnlySpan<byte> data)
    {
        uint crc = uint.MaxValue;
        while (data.Length >= 8)
        {
            crc = BitOperations.Crc32C(crc, BinaryPrimitives.ReadUInt64LittleEndian(data));
            data = data[8..];
        }
        foreach (byte b in data)
        {
            crc = BitOperations.Crc32C(crc, b);
        }
        return ~crc;
    }

    public static void AppendUvarint(List<byte> buf, ulong v)
    {
        while (v >= 0x80)
        {
            buf.Add((byte)(v | 0x80));
            v >>= 7;
        }
        buf.Add((byte)v);
    }

    public static void AppendVarint(List<byte> buf, long v)
    {
        ulong ux = (ulong)v << 1;
        if (v < 0)
        {
            ux = ~ux;
        }
        AppendUvarint(buf, ux);
    }

    public static void AppendString(List<byte> buf, string s)
    {
        AppendUvarint(buf, (ulong)s.Length);
        foreach (char c in s)
        {
            buf.Add((byte)c);
        }
    }

    public static void AppendFileKey(List<byte> buf, FileKey k)
    {
        AppendUvarint(buf, k.Dev);
        AppendUvarint(buf, k.Ino);
        AppendUvarint(buf, k.Ino2);
        AppendVarint(buf, k.Btime);
    }

    public static void AppendKey(List<byte> buf, RecKey k)
    {
        buf.Add((byte)k.Kind);
        switch (k.Kind)
        {
            case RecKind.Inode:
                AppendFileKey(buf, k.Id);
                break;
            case RecKind.Name:
                AppendFileKey(buf, k.Id);
                AppendString(buf, k.Name!);
                break;
            case RecKind.Path:
                AppendString(buf, k.Path!);
                break;
            case RecKind.PathName:
                AppendString(buf, k.Path!);
                AppendString(buf, k.Name!);
                break;
        }
    }

    public static void AppendOp(List<byte> buf, MetaOp op)
    {
        if (op.R is null)
        {
            buf.Add(OpDel);
            AppendKey(buf, op.Key);
            return;
        }
        buf.Add(OpPut);
        AppendKey(buf, op.Key);
        var body = new List<byte>();
        AppendBody(body, op.R);
        AppendUvarint(buf, (ulong)body.Count);
        buf.AddRange(body);
    }

    /// <summary>appendBody: the fields of r, xattrs in sorted order.</summary>
    public static void AppendBody(List<byte> buf, Rec r)
    {
        POSIXAttr a = r.Attr;
        AppendUvarint(buf, a.Mode);
        AppendUvarint(buf, a.UID);
        AppendUvarint(buf, a.GID);
        AppendUvarint(buf, a.Rdev);
        AppendVarint(buf, a.Atime);
        AppendVarint(buf, a.Mtime);
        AppendVarint(buf, a.Ctime);
        AppendString(buf, a.Symlink);
        AppendString(buf, r.Hint);
        int n = a.Xattrs?.Count ?? 0;
        AppendUvarint(buf, (ulong)n);
        if (n > 0)
        {
            var names = new List<string>(a.Xattrs!.Keys);
            names.Sort(string.CompareOrdinal);
            foreach (string name in names)
            {
                AppendString(buf, name);
                byte[] v = a.Xattrs[name];
                AppendUvarint(buf, (ulong)v.Length);
                buf.AddRange(v);
            }
        }
        AppendFileKey(buf, r.Parent);
        AppendString(buf, r.Leaf);
    }

    /// <summary>appendFrame: wraps payload in a frame at the end of buf.</summary>
    public static void AppendFrame(List<byte> buf, List<byte> payload)
    {
        Span<byte> h = stackalloc byte[FrameHeader];
        BinaryPrimitives.WriteUInt32LittleEndian(h, (uint)payload.Count);
        BinaryPrimitives.WriteUInt32LittleEndian(h[4..], Crc32C(System.Runtime.InteropServices.CollectionsMarshal.AsSpan(payload)));
        foreach (byte b in h)
        {
            buf.Add(b);
        }
        buf.AddRange(payload);
    }

    /// <summary>nextFrame: the payload of the frame at the start of b, unless it is incomplete or its checksum fails.</summary>
    public static bool NextFrame(ReadOnlySpan<byte> b, out int start, out int length)
    {
        start = FrameHeader;
        length = 0;
        if (b.Length < FrameHeader)
        {
            return false;
        }
        uint n = BinaryPrimitives.ReadUInt32LittleEndian(b);
        uint sum = BinaryPrimitives.ReadUInt32LittleEndian(b[4..]);
        if (n > MaxFrameBytes || (long)n > b.Length - FrameHeader)
        {
            return false;
        }
        if (Crc32C(b.Slice(FrameHeader, (int)n)) != sum)
        {
            return false;
        }
        length = (int)n;
        return true;
    }

    /// <summary>byteReader: the first malformed field sets Bad, and later reads return zero.</summary>
    private ref struct ByteReader(ReadOnlySpan<byte> b)
    {
        public ReadOnlySpan<byte> B = b;
        public bool Bad;

        public byte Byte()
        {
            if (Bad || B.IsEmpty)
            {
                Bad = true;
                return 0;
            }
            byte c = B[0];
            B = B[1..];
            return c;
        }

        public ulong Uvarint()
        {
            if (Bad)
            {
                return 0;
            }
            if (!TryUvarint(B, out ulong v, out int n))
            {
                Bad = true;
                return 0;
            }
            B = B[n..];
            return v;
        }

        public long Varint()
        {
            ulong ux = Uvarint();
            long x = (long)(ux >> 1);
            if ((ux & 1) != 0)
            {
                x = ~x;
            }
            return x;
        }

        public ReadOnlySpan<byte> Bytes()
        {
            ulong n = Uvarint();
            if (Bad || n > (ulong)B.Length)
            {
                Bad = true;
                return default;
            }
            ReadOnlySpan<byte> v = B[..(int)n];
            B = B[(int)n..];
            return v;
        }

        public string Str() => HostRoot.FromBytes(Bytes());

        public FileKey FileKey()
        {
            var k = new FileKey(Uvarint(), Uvarint(), Uvarint(), Varint());
            return KeysCarryBirthTime ? k : k with { Btime = 0 };
        }
    }

    /// <summary>binary.Uvarint: false for a truncated or overlong value.</summary>
    public static bool TryUvarint(ReadOnlySpan<byte> b, out ulong v, out int n)
    {
        v = 0;
        n = 0;
        int s = 0;
        for (int i = 0; i < b.Length; i++)
        {
            if (i == 10)
            {
                return false;
            }
            byte c = b[i];
            if (c < 0x80)
            {
                if (i == 9 && c > 1)
                {
                    return false;
                }
                v |= (ulong)c << s;
                n = i + 1;
                return true;
            }
            v |= (ulong)(c & 0x7f) << s;
            s += 7;
        }
        v = 0;
        return false;
    }

    /// <summary>storedPathEscapes: a stored path is relative and has no ".." component.</summary>
    public static bool StoredPathEscapes(string? p)
    {
        if (p is null)
        {
            return false;
        }
        if (p.StartsWith('/'))
        {
            return true;
        }
        foreach (string part in p.Split('/'))
        {
            if (part == "..")
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>storedNameEscapes: a stored name is one path component.</summary>
    public static bool StoredNameEscapes(string? name) => name is not null && (name == ".." || name.Contains('/'));

    private static bool ReadKey(ref ByteReader r, out RecKey key)
    {
        key = default;
        var kind = (RecKind)r.Byte();
        FileKey id = default;
        string? path = null, name = null;
        switch (kind)
        {
            case RecKind.Inode:
                id = r.FileKey();
                break;
            case RecKind.Name:
                id = r.FileKey();
                name = r.Str();
                break;
            case RecKind.Path:
                path = r.Str();
                break;
            case RecKind.PathName:
                path = r.Str();
                name = r.Str();
                break;
            default:
                return false;
        }
        if (StoredPathEscapes(path) || StoredNameEscapes(name))
        {
            return false;
        }
        key = new RecKey(kind, id, path, name);
        return !r.Bad;
    }

    /// <summary>readBody: decodes the body of one record.</summary>
    public static Rec? ReadBody(ReadOnlySpan<byte> body)
    {
        var r = new ByteReader(body);
        var output = new Rec();
        var a = new POSIXAttr
        {
            Mode = (uint)r.Uvarint(),
            UID = (uint)r.Uvarint(),
            GID = (uint)r.Uvarint(),
            Rdev = r.Uvarint(),
            Atime = r.Varint(),
            Mtime = r.Varint(),
            Ctime = r.Varint(),
            Symlink = r.Str(),
        };
        output.Hint = r.Str();
        ulong n = r.Uvarint();
        if (n > (ulong)r.B.Length)
        {
            return null;
        }
        if (n > 0)
        {
            a.Xattrs = new Dictionary<string, byte[]>((int)n, StringComparer.Ordinal);
            for (ulong i = 0; i < n; i++)
            {
                string name = r.Str();
                ReadOnlySpan<byte> v = r.Bytes();
                if (r.Bad)
                {
                    return null;
                }
                a.Xattrs[name] = v.ToArray();
            }
        }
        if (!r.B.IsEmpty)
        {
            output.Parent = r.FileKey();
            output.Leaf = r.Str();
        }
        output.Attr = a;
        if (StoredPathEscapes(output.Hint) || StoredNameEscapes(output.Leaf))
        {
            return null;
        }
        return r.Bad ? null : output;
    }

    /// <summary>readOp: decodes the next operation of a payload and returns the length it used.</summary>
    public static bool ReadOp(ReadOnlySpan<byte> payload, out MetaOp op, out int used)
    {
        op = default;
        used = 0;
        var r = new ByteReader(payload);
        byte code = r.Byte();
        if (!ReadKey(ref r, out RecKey key) || (code != OpPut && code != OpDel))
        {
            return false;
        }
        if (code == OpDel)
        {
            op = new MetaOp(key, null);
            used = payload.Length - r.B.Length;
            return true;
        }
        ReadOnlySpan<byte> body = r.Bytes();
        if (r.Bad)
        {
            return false;
        }
        Rec? rc = ReadBody(body);
        if (rc is null)
        {
            return false;
        }
        op = new MetaOp(key, rc);
        used = payload.Length - r.B.Length;
        return true;
    }

    /// <summary>decodeFrameOps: every operation of one verified frame.</summary>
    public static bool DecodeFrameOps(ReadOnlySpan<byte> payload, List<MetaOp> ops)
    {
        while (!payload.IsEmpty)
        {
            if (!ReadOp(payload, out MetaOp op, out int used))
            {
                return false;
            }
            payload = payload[used..];
            ops.Add(op);
        }
        return true;
    }

    /// <summary>The error of a .gvx_meta file that hostfs cannot read. Messages follow Go.</summary>
    public static string ErrCorrupt => "hostfs: corrupt .gvx_meta record";

    /// <summary>parseMeta: decodes a .gvx_meta file. A non-null error is Go's message.</summary>
    public static string? ParseMeta(ReadOnlySpan<byte> raw, out MetaImage img)
    {
        img = new MetaImage();
        if (raw.IsEmpty)
        {
            img.Recs = [];
            return null;
        }
        if (raw[0] == (byte)'{')
        {
            return ParseLegacyJSON(raw, img);
        }
        return ParseJournal(raw, img);
    }

    private static bool IsHeaderPrefix(ReadOnlySpan<byte> raw)
    {
        ReadOnlySpan<byte> full = "GVXMETA\u0004"u8;
        return raw.Length <= full.Length && full.StartsWith(raw);
    }

    private static string? ParseJournal(ReadOnlySpan<byte> raw, MetaImage img)
    {
        if (raw.Length < JournalHeader && IsHeaderPrefix(raw))
        {
            img.Recs = [];
            img.Torn = true;
            return null;
        }
        if (raw.Length < JournalHeader || !raw[..7].SequenceEqual("GVXMETA"u8))
        {
            return "hostfs: .gvx_meta has an unknown format";
        }
        byte v = raw[7];
        if (v == JournalVersionV3)
        {
            return ParseJournalV3(raw, img);
        }
        if (v != JournalVersion)
        {
            return $"hostfs: .gvx_meta has unsupported version {v}";
        }
        img.Recs = [];
        img.Size = JournalHeader;
        int off = JournalHeader;
        var ops = new List<MetaOp>();
        while (off < raw.Length)
        {
            if (!NextFrame(raw[off..], out int start, out int len))
            {
                img.Torn = true;
                break;
            }
            ops.Clear();
            bool ok = DecodeFrameOps(raw.Slice(off + start, len), ops);
            foreach (MetaOp op in ops)
            {
                if (op.R is null)
                {
                    img.Recs.Remove(op.Key);
                }
                else
                {
                    img.Recs[op.Key] = op.R;
                }
            }
            if (!ok)
            {
                return ErrCorrupt;
            }
            img.Ops += ops.Count;
            off += FrameHeader + len;
            img.Size = off;
        }
        return null;
    }

    /// <summary>parseJournalTail: the operations of the valid frames of an appended tail.</summary>
    public static bool ParseJournalTail(ReadOnlySpan<byte> tail, List<MetaOp> ops, out long consumed, out bool torn)
    {
        int off = 0;
        torn = false;
        consumed = 0;
        while (off < tail.Length)
        {
            if (!NextFrame(tail[off..], out int start, out int len))
            {
                torn = true;
                break;
            }
            if (!DecodeFrameOps(tail.Slice(off + start, len), ops))
            {
                ops.Clear();
                torn = false;
                return false;
            }
            off += FrameHeader + len;
        }
        consumed = off;
        return true;
    }

    /// <summary>writeSnapshot: the journal header and the records of ops, in frames.</summary>
    public static byte[] Snapshot(List<MetaOp> ops)
    {
        var buf = new List<byte>(1 << 16);
        foreach (char c in JournalMagic)
        {
            buf.Add((byte)c);
        }
        buf.Add(JournalVersion);
        var payload = new List<byte>();
        for (int i = 0; i < ops.Count; i++)
        {
            AppendOp(payload, ops[i]);
            if ((i + 1) % SnapshotFrameOps == 0 || payload.Count > MaxFrameBytes / 2)
            {
                AppendFrame(buf, payload);
                payload.Clear();
            }
        }
        if (payload.Count > 0)
        {
            AppendFrame(buf, payload);
        }
        return [.. buf];
    }

    // --- metastore_legacy.go ---

    /// <summary>legacyPathKey: the normalized guest path of an older key, unless hostfs does not honor it.</summary>
    private static bool LegacyPathKey(string k, out string key)
    {
        key = "";
        if (Workspace.CleanRelativePath(k, out string clean) != Errors.Errno.NOERRNO || clean == "." || Workspace.IsReservedName(clean))
        {
            return false;
        }
        key = clean;
        return true;
    }

    private static string? ParseLegacyJSON(ReadOnlySpan<byte> raw, MetaImage img)
    {
        long version = 0;
        var entries = new Dictionary<string, POSIXAttr>(StringComparer.Ordinal);
        try
        {
            using JsonDocument doc = JsonDocument.Parse(raw.ToArray());
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return "hostfs: parse .gvx_meta: json: cannot unmarshal " + JsonKind(doc.RootElement) + " into Go value of type hostfs.metaStoreFile";
            }
            foreach (JsonProperty p in doc.RootElement.EnumerateObject())
            {
                if (p.Name.Equals("version", StringComparison.OrdinalIgnoreCase))
                {
                    if (p.Value.ValueKind != JsonValueKind.Null && !p.Value.TryGetInt64(out version))
                    {
                        return "hostfs: parse .gvx_meta: json: cannot unmarshal " + JsonKind(p.Value) + " into Go struct field metaStoreFile.version of type int";
                    }
                }
                else if (p.Name.Equals("entries", StringComparison.OrdinalIgnoreCase) && p.Value.ValueKind == JsonValueKind.Object)
                {
                    foreach (JsonProperty e in p.Value.EnumerateObject())
                    {
                        string? err = ParseAttrJSON(e.Value, out POSIXAttr a);
                        if (err is not null)
                        {
                            return "hostfs: parse .gvx_meta: " + err;
                        }
                        entries[Utf8ToLatin1(e.Name)] = a;
                    }
                }
            }
        }
        catch (JsonException)
        {
            return "hostfs: parse .gvx_meta: invalid JSON";
        }
        if (version != MetaVersion && version != MetaVersionV1)
        {
            return $"hostfs: .gvx_meta has unsupported version {version}";
        }
        img.Paths = new Dictionary<string, POSIXAttr>(StringComparer.Ordinal);
        img.Legacy = true;
        foreach (KeyValuePair<string, POSIXAttr> kv in entries)
        {
            if (LegacyPathKey(kv.Key, out string key))
            {
                img.Paths[key] = kv.Value;
            }
        }
        return null;
    }

    private static string JsonKind(JsonElement e) => e.ValueKind switch
    {
        JsonValueKind.Array => "array",
        JsonValueKind.String => "string",
        JsonValueKind.Number => "number",
        JsonValueKind.True or JsonValueKind.False => "bool",
        _ => "object",
    };

    private static string Utf8ToLatin1(string s) => HostRoot.FromBytes(Encoding.UTF8.GetBytes(s));

    /// <summary>json.Unmarshal of one POSIXAttr; field names match without case, as in Go.</summary>
    private static string? ParseAttrJSON(JsonElement v, out POSIXAttr a)
    {
        a = new POSIXAttr();
        if (v.ValueKind == JsonValueKind.Null)
        {
            return null;
        }
        if (v.ValueKind != JsonValueKind.Object)
        {
            return "json: cannot unmarshal " + JsonKind(v) + " into Go value of type hostfs.POSIXAttr";
        }
        foreach (JsonProperty p in v.EnumerateObject())
        {
            JsonElement x = p.Value;
            if (x.ValueKind == JsonValueKind.Null)
            {
                continue;
            }
            string f = p.Name.ToLowerInvariant();
            bool ok = true;
            switch (f)
            {
                case "mode":
                    ok = x.TryGetUInt32(out a.Mode);
                    break;
                case "uid":
                    ok = x.TryGetUInt32(out a.UID);
                    break;
                case "gid":
                    ok = x.TryGetUInt32(out a.GID);
                    break;
                case "symlink":
                    ok = x.ValueKind == JsonValueKind.String;
                    if (ok)
                    {
                        a.Symlink = Utf8ToLatin1(x.GetString()!);
                    }
                    break;
                case "atime":
                    ok = x.TryGetInt64(out a.Atime);
                    break;
                case "mtime":
                    ok = x.TryGetInt64(out a.Mtime);
                    break;
                case "ctime":
                    ok = x.TryGetInt64(out a.Ctime);
                    break;
                case "rdev":
                    ok = x.TryGetUInt64(out a.Rdev);
                    break;
                case "xattrs":
                    ok = x.ValueKind == JsonValueKind.Object;
                    if (ok)
                    {
                        a.Xattrs = new Dictionary<string, byte[]>(StringComparer.Ordinal);
                        foreach (JsonProperty xp in x.EnumerateObject())
                        {
                            if (xp.Value.ValueKind == JsonValueKind.Null)
                            {
                                a.Xattrs[Utf8ToLatin1(xp.Name)] = [];
                                continue;
                            }
                            if (xp.Value.ValueKind != JsonValueKind.String || !xp.Value.TryGetBytesFromBase64(out byte[]? bytes))
                            {
                                return "json: cannot unmarshal xattrs into Go struct field POSIXAttr.xattrs of type []uint8";
                            }
                            a.Xattrs[Utf8ToLatin1(xp.Name)] = bytes;
                        }
                    }
                    break;
            }
            if (!ok)
            {
                return $"json: cannot unmarshal {JsonKind(x)} into Go struct field POSIXAttr.{f} of type {GoFieldType(f)}";
            }
        }
        return null;
    }

    private static string GoFieldType(string f) => f switch
    {
        "mode" or "uid" or "gid" => "uint32",
        "symlink" => "string",
        "rdev" => "uint64",
        "xattrs" => "map[string][]uint8",
        _ => "int64",
    };

    private static string? ParseJournalV3(ReadOnlySpan<byte> raw, MetaImage img)
    {
        img.Paths = new Dictionary<string, POSIXAttr>(StringComparer.Ordinal);
        img.Legacy = true;
        img.Size = JournalHeader;
        int off = JournalHeader;
        while (off < raw.Length)
        {
            if (!NextFrame(raw[off..], out int start, out int len))
            {
                img.Torn = true;
                break;
            }
            string? err = ApplyFrameV3(raw.Slice(off + start, len), img.Paths, out int n);
            if (err is not null)
            {
                return err;
            }
            img.Ops += n;
            off += FrameHeader + len;
            img.Size = off;
        }
        return null;
    }

    private static bool CutBytes(ReadOnlySpan<byte> b, out ReadOnlySpan<byte> field, out ReadOnlySpan<byte> rest)
    {
        field = default;
        rest = default;
        if (!TryUvarint(b, out ulong n, out int w) || n > (ulong)(b.Length - w))
        {
            return false;
        }
        field = b.Slice(w, (int)n);
        rest = b[(w + (int)n)..];
        return true;
    }

    private static string? ApplyFrameV3(ReadOnlySpan<byte> payload, Dictionary<string, POSIXAttr> entries, out int ops)
    {
        ops = 0;
        while (!payload.IsEmpty)
        {
            byte op = payload[0];
            payload = payload[1..];
            if (!CutBytes(payload, out ReadOnlySpan<byte> key, out ReadOnlySpan<byte> rest) || (op != OpSetV3 && op != OpDeleteV3))
            {
                return ErrCorrupt;
            }
            payload = rest;
            string k = HostRoot.FromBytes(key);
            if (op == OpSetV3)
            {
                if (!CutBytes(payload, out ReadOnlySpan<byte> body, out rest))
                {
                    return ErrCorrupt;
                }
                payload = rest;
                POSIXAttr attr;
                try
                {
                    using JsonDocument doc = JsonDocument.Parse(body.ToArray());
                    string? err = ParseAttrJSON(doc.RootElement, out attr);
                    if (err is not null)
                    {
                        return ErrCorrupt + ": " + err;
                    }
                }
                catch (JsonException)
                {
                    return ErrCorrupt + ": invalid JSON";
                }
                if (LegacyPathKey(k, out string lk))
                {
                    entries[lk] = attr;
                }
            }
            else if (LegacyPathKey(k, out string lk))
            {
                entries.Remove(lk);
            }
            ops++;
        }
        return null;
    }
}
