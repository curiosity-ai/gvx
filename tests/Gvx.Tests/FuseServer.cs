// The scripted FUSE server of the fuse golden. Twin of
// oracle/kernelgolden/fuse_server_test.go; the two must stay identical. It
// answers requests read from /dev/fuse from a small in-memory filesystem,
// with knobs that the script sets: INIT reply fields, entry and attribute
// validity, error injection by opcode, short writes, and interrupt handling.

using System.Buffers.Binary;
using System.Globalization;
using System.Text;

namespace Gvx.Tests;

internal sealed class FuseSrvNode
{
    public ulong Id, Gen;
    public uint Mode;
    public uint Nlink;
    public uint Uid, Gid;
    public uint Rdev;
    public ulong Time;
    public byte[] Data = [];
    public byte[] Target = [];
    public readonly List<(string Name, byte[] Value)> Xattrs = [];
    public readonly List<(string Name, ulong Id)> Kids = [];
}

internal sealed class FuseServer
{
    private static readonly Dictionary<uint, string> s_opNames = new()
    {
        [1] = "LOOKUP", [2] = "FORGET", [3] = "GETATTR", [4] = "SETATTR", [5] = "READLINK", [6] = "SYMLINK",
        [8] = "MKNOD", [9] = "MKDIR", [10] = "UNLINK", [11] = "RMDIR", [12] = "RENAME", [13] = "LINK",
        [14] = "OPEN", [15] = "READ", [16] = "WRITE", [17] = "STATFS", [18] = "RELEASE", [20] = "FSYNC",
        [21] = "SETXATTR", [22] = "GETXATTR", [23] = "LISTXATTR", [24] = "REMOVEXATTR", [25] = "FLUSH",
        [26] = "INIT", [27] = "OPENDIR", [28] = "READDIR", [29] = "RELEASEDIR", [34] = "ACCESS",
        [35] = "CREATE", [36] = "INTERRUPT", [43] = "FALLOCATE",
    };

    /// <summary>The knob values before any fcfg.</summary>
    private static readonly Dictionary<string, ulong> s_defaults = new()
    {
        ["init_major"] = 7,
        ["init_minor"] = 31,
        ["init_flags"] = 0xffffffff, // AND with the request flags
        ["init_maxwrite"] = 65536,
        ["init_maxpages"] = 32,
        ["init_maxbg"] = 0,
        ["init_cong"] = 0,
        ["init_len"] = 64,
        ["entry_valid"] = 50, // milliseconds
        ["attr_valid"] = 50, // milliseconds
        ["open_flags"] = 0,
        ["wshort"] = 0,
        ["intr"] = 0,
        ["rbuf"] = 135168,
        ["readmax"] = 0,
    };

    private readonly Dictionary<ulong, FuseSrvNode> _nodes = [];
    private ulong _next = 2;
    private readonly Dictionary<ulong, ulong> _fhs = [];
    private ulong _nextFh = 100;
    private ulong _tick = 1000;
    public readonly Dictionary<string, ulong> Cfg = new(s_defaults);
    private readonly Dictionary<uint, int> _errs = [];

    /// <summary>The number of requests to hold unanswered.</summary>
    public int Hold;

    /// <summary>The held requests.</summary>
    public List<byte[]> Held = [];

    public FuseServer() => _nodes[1] = new FuseSrvNode { Id = 1, Mode = 0x41ED /* 040755 */, Nlink = 2, Time = 1000 };

    private static uint U32(ReadOnlySpan<byte> b, int off) => BinaryPrimitives.ReadUInt32LittleEndian(b[off..]);

    private static ulong U64(ReadOnlySpan<byte> b, int off) => BinaryPrimitives.ReadUInt64LittleEndian(b[off..]);

    private static void P32(Span<byte> b, int off, uint v) => BinaryPrimitives.WriteUInt32LittleEndian(b[off..], v);

    private static void P64(Span<byte> b, int off, ulong v) => BinaryPrimitives.WriteUInt64LittleEndian(b[off..], v);

    private static string OpName(uint op) => s_opNames.TryGetValue(op, out string? n) ? n : $"OP{op}";

    /// <summary>Formats bytes: hex up to 64 bytes, else the length and FNV-1a hash.</summary>
    public static string Hex(ReadOnlySpan<byte> b)
    {
        if (b.Length <= 64)
        {
            return Convert.ToHexStringLower(b);
        }
        uint h = 2166136261;
        foreach (byte c in b)
        {
            h ^= c;
            h *= 16777619;
        }
        return string.Create(CultureInfo.InvariantCulture, $"len={b.Length},fnv={h:x8}");
    }

    private FuseSrvNode NewNode(uint mode, uint uid, uint gid)
    {
        _tick++;
        var n = new FuseSrvNode { Id = _next, Mode = mode, Nlink = 1, Uid = uid, Gid = gid, Time = _tick };
        if ((mode & 0xF000) == 0x4000)
        {
            n.Nlink = 2;
        }
        _next++;
        _nodes[n.Id] = n;
        return n;
    }

    private void Touch(FuseSrvNode n)
    {
        _tick++;
        n.Time = _tick;
    }

    private static byte[] Attr(FuseSrvNode n)
    {
        var b = new byte[88];
        ulong size = (ulong)n.Data.Length;
        if ((n.Mode & 0xF000) == 0xA000)
        {
            size = (ulong)n.Target.Length;
        }
        P64(b, 0, n.Id);
        P64(b, 8, size);
        P64(b, 16, (size + 511) / 512);
        P64(b, 24, n.Time);
        P64(b, 32, n.Time);
        P64(b, 40, n.Time);
        P32(b, 48, (uint)n.Time * 1000);
        P32(b, 52, (uint)n.Time * 1000);
        P32(b, 56, (uint)n.Time * 1000);
        P32(b, 60, n.Mode);
        P32(b, 64, n.Nlink);
        P32(b, 68, n.Uid);
        P32(b, 72, n.Gid);
        P32(b, 76, n.Rdev);
        P32(b, 80, 4096);
        return b;
    }

    private byte[] Entry(FuseSrvNode n)
    {
        var b = new byte[128];
        P64(b, 0, n.Id);
        P64(b, 8, n.Gen);
        P64(b, 16, Cfg["entry_valid"] / 1000);
        P64(b, 24, Cfg["attr_valid"] / 1000);
        P32(b, 32, (uint)(Cfg["entry_valid"] % 1000) * 1000000);
        P32(b, 36, (uint)(Cfg["attr_valid"] % 1000) * 1000000);
        Attr(n).CopyTo(b, 40);
        return b;
    }

    private byte[] AttrOut(FuseSrvNode n)
    {
        var b = new byte[104];
        P64(b, 0, Cfg["attr_valid"] / 1000);
        P32(b, 8, (uint)(Cfg["attr_valid"] % 1000) * 1000000);
        Attr(n).CopyTo(b, 16);
        return b;
    }

    // Splits a NUL-terminated string off b. Go strings are bytes; names here are ASCII.
    private static string Cstr(ReadOnlySpan<byte> b, out ReadOnlySpan<byte> rest)
    {
        int i = b.IndexOf((byte)0);
        if (i < 0)
        {
            rest = default;
            return Encoding.Latin1.GetString(b);
        }
        rest = b[(i + 1)..];
        return Encoding.Latin1.GetString(b[..i]);
    }

    private static int Kid(FuseSrvNode dir, string name) => dir.Kids.FindIndex(k => k.Name == name);

    private void AddKid(FuseSrvNode dir, string name, FuseSrvNode n)
    {
        dir.Kids.Add((name, n.Id));
        Touch(dir);
    }

    private FuseSrvNode? MkEntry(FuseSrvNode? dir, string name, uint mode, uint uid, uint gid, out int errno)
    {
        errno = 0;
        if (dir is null || (dir.Mode & 0xF000) != 0x4000)
        {
            errno = 20; // ENOTDIR
            return null;
        }
        if (Kid(dir, name) >= 0)
        {
            errno = 17; // EEXIST
            return null;
        }
        var n = NewNode(mode, uid, gid);
        if ((mode & 0xF000) == 0x4000)
        {
            dir.Nlink++;
        }
        AddKid(dir, name, n);
        return n;
    }

    public static byte[] Reply(ulong unique, int errno, ReadOnlySpan<byte> payload)
    {
        var b = new byte[16 + payload.Length];
        P32(b, 0, (uint)b.Length);
        P32(b, 4, (uint)-errno);
        P64(b, 8, unique);
        payload.CopyTo(b.AsSpan(16));
        return b;
    }

    /// <summary>Formats a request for the golden.</summary>
    public static string Describe(ReadOnlySpan<byte> req)
    {
        if (req.Length < 40)
        {
            return "short " + Hex(req);
        }
        return string.Create(CultureInfo.InvariantCulture,
            $"op={OpName(U32(req, 4))} u={U64(req, 8)} n={U64(req, 16)} uid={U32(req, 24)} gid={U32(req, 28)} pid={U32(req, 32)} body={Hex(req[40..])}");
    }

    private byte[]? TakeHeld(ulong unique)
    {
        for (int i = 0; i < Held.Count; i++)
        {
            if (U64(Held[i], 8) == unique)
            {
                byte[] h = Held[i];
                Held.RemoveAt(i);
                return h;
            }
        }
        return null;
    }

    private static byte[] Resize(byte[] data, ulong size)
    {
        var d = new byte[size];
        data.AsSpan(0, (int)Math.Min((ulong)data.Length, size)).CopyTo(d);
        return d;
    }

    /// <summary>Returns the replies to req, in order. Most requests have one.</summary>
    public List<byte[]> Handle(byte[] reqArr)
    {
        ReadOnlySpan<byte> req = reqArr;
        uint op = U32(req, 4);
        ulong unique = U64(req, 8);
        ulong nid = U64(req, 16);
        uint uid = U32(req, 24);
        uint gid = U32(req, 28);
        ReadOnlySpan<byte> body = req[40..];
        List<byte[]> One(int errno, ReadOnlySpan<byte> payload) => [Reply(unique, errno, payload)];
        if (op == 36) // INTERRUPT
        {
            ulong target = U64(body, 0);
            switch (Cfg["intr"])
            {
                case 1:
                    return One(38, default); // ENOSYS
                case 2:
                    return One(11, default); // EAGAIN
            }
            if (TakeHeld(target) is not null)
            {
                return [Reply(target, 4, default)]; // EINTR
            }
            return [];
        }
        if (_errs.TryGetValue(op, out int e0) && e0 != 0)
        {
            return One(e0, default);
        }
        FuseSrvNode? n = _nodes.GetValueOrDefault(nid);
        if (n is null && op != 26)
        {
            return One(2, default); // ENOENT
        }
        switch (op)
        {
            case 26: // INIT
                {
                    var @out = new byte[64];
                    uint flags = (uint)Cfg["init_flags"] & U32(body, 12);
                    P32(@out, 0, (uint)Cfg["init_major"]);
                    P32(@out, 4, (uint)Cfg["init_minor"]);
                    P32(@out, 8, U32(body, 8));
                    P32(@out, 12, flags);
                    BinaryPrimitives.WriteUInt16LittleEndian(@out.AsSpan(16), (ushort)Cfg["init_maxbg"]);
                    BinaryPrimitives.WriteUInt16LittleEndian(@out.AsSpan(18), (ushort)Cfg["init_cong"]);
                    P32(@out, 20, (uint)Cfg["init_maxwrite"]);
                    P32(@out, 24, 1);
                    BinaryPrimitives.WriteUInt16LittleEndian(@out.AsSpan(28), (ushort)Cfg["init_maxpages"]);
                    return One(0, @out.AsSpan(0, (int)Cfg["init_len"]));
                }
            case 1: // LOOKUP
                {
                    string name = Cstr(body, out _);
                    int i = Kid(n!, name);
                    if (i < 0)
                    {
                        return One(2, default);
                    }
                    return One(0, Entry(_nodes[n!.Kids[i].Id]));
                }
            case 3: // GETATTR
                return One(0, AttrOut(n!));
            case 4: // SETATTR
                {
                    uint valid = U32(body, 0);
                    if ((valid & 1) != 0) // FATTR_MODE
                    {
                        n!.Mode = (n.Mode & 0xF000) | (U32(body, 68) & 0xFFF);
                    }
                    if ((valid & 2) != 0)
                    {
                        n!.Uid = U32(body, 76);
                    }
                    if ((valid & 4) != 0)
                    {
                        n!.Gid = U32(body, 80);
                    }
                    if ((valid & 8) != 0) // FATTR_SIZE
                    {
                        n!.Data = Resize(n.Data, U64(body, 16));
                    }
                    Touch(n!);
                    if ((valid & 0x30) != 0) // FATTR_ATIME|FATTR_MTIME
                    {
                        n!.Time = U64(body, 40);
                    }
                    return One(0, AttrOut(n!));
                }
            case 5: // READLINK
                return One(0, n!.Target);
            case 6: // SYMLINK
                {
                    string name = Cstr(body, out var rest);
                    string target = Cstr(rest, out _);
                    var c = MkEntry(n, name, 0xA1FF /* 0120777 */, uid, gid, out int e);
                    if (e != 0)
                    {
                        return One(e, default);
                    }
                    c!.Target = Encoding.Latin1.GetBytes(target);
                    return One(0, Entry(c));
                }
            case 8: // MKNOD
                {
                    uint mode = U32(body, 0);
                    uint umask = U32(body, 8);
                    string name = Cstr(body[16..], out _);
                    var c = MkEntry(n, name, mode & ~umask, uid, gid, out int e);
                    if (e != 0)
                    {
                        return One(e, default);
                    }
                    c!.Rdev = U32(body, 4);
                    return One(0, Entry(c));
                }
            case 9: // MKDIR
                {
                    uint mode = U32(body, 0);
                    uint umask = U32(body, 4);
                    string name = Cstr(body[8..], out _);
                    var c = MkEntry(n, name, 0x4000 | (mode & ~umask & 0xFFF), uid, gid, out int e);
                    if (e != 0)
                    {
                        return One(e, default);
                    }
                    return One(0, Entry(c!));
                }
            case 10:
            case 11: // UNLINK, RMDIR
                {
                    string name = Cstr(body, out _);
                    int i = Kid(n!, name);
                    if (i < 0)
                    {
                        return One(2, default);
                    }
                    var c = _nodes[n!.Kids[i].Id];
                    bool isDir = (c.Mode & 0xF000) == 0x4000;
                    if (op == 11 && !isDir)
                    {
                        return One(20, default); // ENOTDIR
                    }
                    if (op == 10 && isDir)
                    {
                        return One(21, default); // EISDIR
                    }
                    if (op == 11 && c.Kids.Count > 0)
                    {
                        return One(39, default); // ENOTEMPTY
                    }
                    n.Kids.RemoveAt(i);
                    if (isDir)
                    {
                        n.Nlink--;
                        c.Nlink = 0;
                    }
                    else
                    {
                        c.Nlink--;
                    }
                    Touch(n);
                    return One(0, default);
                }
            case 12: // RENAME
                {
                    var newdir = _nodes.GetValueOrDefault(U64(body, 0));
                    string oldname = Cstr(body[8..], out var rest);
                    string newname = Cstr(rest, out _);
                    int i = Kid(n!, oldname);
                    if (i < 0 || newdir is null)
                    {
                        return One(2, default);
                    }
                    ulong id = n!.Kids[i].Id;
                    n.Kids.RemoveAt(i);
                    int j = Kid(newdir, newname);
                    if (j >= 0)
                    {
                        _nodes[newdir.Kids[j].Id].Nlink--;
                        newdir.Kids.RemoveAt(j);
                    }
                    AddKid(newdir, newname, _nodes[id]);
                    Touch(n);
                    return One(0, default);
                }
            case 13: // LINK
                {
                    var old = _nodes.GetValueOrDefault(U64(body, 0));
                    string name = Cstr(body[8..], out _);
                    if (old is null)
                    {
                        return One(2, default);
                    }
                    if (Kid(n!, name) >= 0)
                    {
                        return One(17, default);
                    }
                    old.Nlink++;
                    AddKid(n!, name, old);
                    return One(0, Entry(old));
                }
            case 14:
            case 27: // OPEN, OPENDIR
                {
                    if ((U32(body, 0) & 0x200 /* O_TRUNC */) != 0)
                    {
                        n!.Data = [];
                        Touch(n);
                    }
                    ulong fh = _nextFh;
                    _nextFh++;
                    _fhs[fh] = n!.Id;
                    var @out = new byte[16];
                    P64(@out, 0, fh);
                    P32(@out, 8, (uint)Cfg["open_flags"]);
                    return One(0, @out);
                }
            case 15: // READ
                {
                    ulong off = U64(body, 8);
                    ulong size = U32(body, 16);
                    ulong m = Cfg["readmax"];
                    if (m != 0 && size > m)
                    {
                        size = m;
                    }
                    if (off >= (ulong)n!.Data.Length)
                    {
                        return One(0, default);
                    }
                    ulong end = Math.Min(off + size, (ulong)n.Data.Length);
                    return One(0, n.Data.AsSpan((int)off, (int)(end - off)));
                }
            case 16: // WRITE
                {
                    ulong off = U64(body, 8);
                    ulong size = U32(body, 16);
                    ReadOnlySpan<byte> data = body[40..];
                    ulong w = Cfg["wshort"];
                    if (w != 0 && size > w)
                    {
                        size = w;
                    }
                    ulong end = off + size;
                    if (end > (ulong)n!.Data.Length)
                    {
                        n.Data = Resize(n.Data, end);
                    }
                    data[..(int)size].CopyTo(n.Data.AsSpan((int)off));
                    Touch(n);
                    var @out = new byte[8];
                    P32(@out, 0, (uint)size);
                    return One(0, @out);
                }
            case 17: // STATFS
                {
                    var @out = new byte[80];
                    P64(@out, 0, 1000);
                    P64(@out, 8, 600);
                    P64(@out, 16, 500);
                    P64(@out, 24, 100);
                    P64(@out, 32, 90);
                    P32(@out, 40, 4096);
                    P32(@out, 44, 255);
                    P32(@out, 48, 4096);
                    return One(0, @out);
                }
            case 18:
            case 29: // RELEASE, RELEASEDIR
                _fhs.Remove(U64(body, 0));
                return One(0, default);
            case 20:
            case 25:
            case 34: // FSYNC, FLUSH, ACCESS
                return One(0, default);
            case 21: // SETXATTR
                {
                    uint size = U32(body, 0);
                    uint flags = U32(body, 4);
                    string name = Cstr(body[8..], out var rest);
                    byte[] value = rest[..(int)size].ToArray();
                    for (int i = 0; i < n!.Xattrs.Count; i++)
                    {
                        if (n.Xattrs[i].Name == name)
                        {
                            if ((flags & 1) != 0) // XATTR_CREATE
                            {
                                return One(17, default);
                            }
                            n.Xattrs[i] = (name, value);
                            return One(0, default);
                        }
                    }
                    if ((flags & 2) != 0) // XATTR_REPLACE
                    {
                        return One(61, default); // ENODATA
                    }
                    n.Xattrs.Add((name, value));
                    return One(0, default);
                }
            case 22: // GETXATTR
                {
                    uint size = U32(body, 0);
                    string name = Cstr(body[8..], out _);
                    foreach (var x in n!.Xattrs)
                    {
                        if (x.Name == name)
                        {
                            if (size == 0)
                            {
                                var @out = new byte[8];
                                P32(@out, 0, (uint)x.Value.Length);
                                return One(0, @out);
                            }
                            if ((uint)x.Value.Length > size)
                            {
                                return One(34, default); // ERANGE
                            }
                            return One(0, x.Value);
                        }
                    }
                    return One(61, default);
                }
            case 23: // LISTXATTR
                {
                    uint size = U32(body, 0);
                    var list = new List<byte>();
                    foreach (var x in n!.Xattrs)
                    {
                        list.AddRange(Encoding.Latin1.GetBytes(x.Name));
                        list.Add(0);
                    }
                    if (size == 0)
                    {
                        var @out = new byte[8];
                        P32(@out, 0, (uint)list.Count);
                        return One(0, @out);
                    }
                    if ((uint)list.Count > size)
                    {
                        return One(34, default);
                    }
                    return One(0, list.ToArray());
                }
            case 24: // REMOVEXATTR
                {
                    string name = Cstr(body, out _);
                    for (int i = 0; i < n!.Xattrs.Count; i++)
                    {
                        if (n.Xattrs[i].Name == name)
                        {
                            n.Xattrs.RemoveAt(i);
                            return One(0, default);
                        }
                    }
                    return One(61, default);
                }
            case 28: // READDIR
                {
                    ulong off = U64(body, 8);
                    ulong size = U32(body, 16);
                    var @out = new List<byte>();
                    for (ulong i = off; i < (ulong)n!.Kids.Count; i++)
                    {
                        var k = n.Kids[(int)i];
                        int rec = (24 + k.Name.Length + 7) & ~7;
                        if ((ulong)(@out.Count + rec) > size)
                        {
                            break;
                        }
                        var d = new byte[rec];
                        P64(d, 0, k.Id);
                        P64(d, 8, i + 1);
                        P32(d, 16, (uint)k.Name.Length);
                        P32(d, 20, _nodes[k.Id].Mode >> 12);
                        Encoding.Latin1.GetBytes(k.Name).CopyTo(d, 24);
                        @out.AddRange(d);
                    }
                    return One(0, @out.ToArray());
                }
            case 35: // CREATE
                {
                    uint flags = U32(body, 0);
                    uint mode = U32(body, 4);
                    uint umask = U32(body, 8);
                    string name = Cstr(body[16..], out _);
                    if (Kid(n!, name) >= 0 && (flags & 0x80 /* O_EXCL */) != 0)
                    {
                        return One(17, default);
                    }
                    var c = MkEntry(n, name, mode & ~umask, uid, gid, out int e);
                    if (e != 0)
                    {
                        return One(e, default);
                    }
                    ulong fh = _nextFh;
                    _nextFh++;
                    _fhs[fh] = c!.Id;
                    var @out = new byte[144];
                    Entry(c).CopyTo(@out, 0);
                    P64(@out, 128, fh);
                    P32(@out, 136, (uint)Cfg["open_flags"]);
                    return One(0, @out);
                }
            case 43: // FALLOCATE
                {
                    ulong off = U64(body, 8);
                    ulong length = U64(body, 16);
                    uint mode = U32(body, 24);
                    ulong end = off + length;
                    if ((mode & 1) == 0 && end > (ulong)n!.Data.Length)
                    {
                        n.Data = Resize(n.Data, end);
                    }
                    Touch(n!);
                    return One(0, default);
                }
        }
        return One(38, default); // ENOSYS
    }

    /// <summary>
    /// Sets a knob: a name of the defaults, "err OPCODE ERRNO" error
    /// injection, "gen NODE" to bump a node's generation, or "hold N".
    /// </summary>
    public string Config(string[] fs, Func<int, ulong> n)
    {
        switch (fs[1])
        {
            case "err":
                _errs[(uint)n(2)] = (int)n(3);
                break;
            case "gen":
                _nodes[n(2)].Gen++;
                break;
            case "hold":
                Hold = (int)n(2);
                break;
            default:
                if (!s_defaults.ContainsKey(fs[1]))
                {
                    return "unknown " + fs[1];
                }
                Cfg[fs[1]] = n(2);
                break;
        }
        return "ok";
    }

    /// <summary>Lists the nodes for the golden.</summary>
    public string Summary()
    {
        var parts = new List<string>();
        foreach (ulong id in _nodes.Keys.Order())
        {
            var n = _nodes[id];
            string kids = string.Join(',', n.Kids.Select(k => string.Create(CultureInfo.InvariantCulture, $"{k.Name}:{k.Id}")));
            parts.Add(string.Create(CultureInfo.InvariantCulture, $"{id}:{Convert.ToString(n.Mode, 8)}:{n.Nlink}:{n.Data.Length}[{kids}]"));
        }
        return string.Join(' ', parts);
    }
}
