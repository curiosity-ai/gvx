// Differential tests for pkg/sentry/fsimpl/fsutilx (oracle/golden_fsutilx.go).
// The credential, mode, and owner tables are those of
// VfsPermissionsGoldenTests; the value table is MemxattrGoldenTests'.

using System.Globalization;
using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Fsutilx;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Vfs;
using Gvx.Time;
using FileMode = Gvx.Abi.FileMode;
using FsutilxPkg = Gvx.Sentry.Fsimpl.Fsutilx.Fsutilx;
using LimitsPkg = Gvx.Sentry.Limits.Limits;

namespace Gvx.Tests;

public class FsutilxGoldenTests
{
    private static readonly string[] s_names =
    [
        "user.a", "user.", "trusted.t", "security.selinux", "security.capability", "system.posix_acl_access",
        "other.x", "", "user", "USER.a", "trusted.", "security.",
        "user." + new string('n', 250), "user." + new string('n', 251),
    ];

    private static readonly CultureInfo s_inv = CultureInfo.InvariantCulture;

    private static string E(Errno e) => e == Errno.NOERRNO ? "0" : ((ulong)e).ToString(s_inv);

    private static string B(bool b) => b ? "true" : "false";

    private static string O(uint v) => Convert.ToString(v, 8);

    private static string Hex(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(b);

    private static int I(string s) => int.Parse(s, s_inv);

    private static uint UI(string s) => uint.Parse(s, s_inv);

    private static ulong U(string s) => ulong.Parse(s, s_inv);

    private static long L(string s) => long.Parse(s, s_inv);

    private static uint Oct(string s) => Convert.ToUInt32(s, 8);

    private static IContext LimitCtx(ulong limit)
    {
        var ls = new LimitSet();
        ls.SetUnchecked(LimitType.FileSize, new Limit(limit, limit));
        return Context.WithValue(Context.Background(), LimitsPkg.CtxLimits, ls);
    }

    private static string Prefix(string[] f) => string.Join(' ', f[..Array.IndexOf(f, "=>")]) + " =>";

    [Fact]
    public void Checks()
    {
        Credentials[] creds = VfsPermissionsGoldenTests.CredsTable();
        FileMode[] modes = VfsPermissionsGoldenTests.s_modes;
        var owners = VfsPermissionsGoldenTests.s_owners;
        byte[][] values = MemxattrGoldenTests.Values();
        ulong[] limits = [0, 4096, 1 << 20, long.MaxValue, LimitsPkg.Infinity];
        string[] lines = Golden.Lines("fsutilx", "checks.txt");
        Assert.True(lines.Length > 10000);
        foreach (string line in lines)
        {
            string[] f = line.Split(' ');
            string p = Prefix(f);
            string got;
            switch (f[0])
            {
                case "name":
                {
                    string n = s_names[I(f[1])];
                    got = $"{p} {E(FsutilxPkg.CheckXattrPrefix(n))} {E(FsutilxPkg.CheckXattrName(n))}";
                    break;
                }
                case "setflags":
                    got = $"{p} {E(FsutilxPkg.CheckSetXattrFlags(UI(f[1]), f[2] == "true"))}";
                    break;
                case "xperm":
                {
                    Credentials c = creds[I(f[1])];
                    FileMode m = modes[I(f[2])];
                    var (uid, gid) = owners[I(f[3])];
                    string n = s_names[I(f[4])];
                    var kuid = new KUID(uid);
                    var kgid = new KGID(gid);
                    got = $"{p} {E(FsutilxPkg.CheckGetXattr(c, m, kuid, kgid, n))} {E(FsutilxPkg.CheckSetXattr(c, m, kuid, kgid, n))} {E(FsutilxPkg.CheckRemoveXattr(c, m, kuid, kgid, n))}";
                    break;
                }
                case "filter":
                {
                    Errno err = FsutilxPkg.FilterXattrList(s_names, creds[I(f[1])], U(f[2]), out List<string>? names);
                    got = $"{p} {E(err)} [{string.Join(',', names ?? [])}] {B(names is null)}";
                    break;
                }
                case "finish":
                {
                    var opts = new GetXattrOptions { Name = f[3], RawCapability = f[4] == "true", Size = U(f[5]) };
                    Errno err = FsutilxPkg.FinishGetXattr(creds[I(f[1])], opts, values[I(f[2])], out ByteString v);
                    got = $"{p} {E(err)} {Hex(v.Span)}";
                    break;
                }
                case "prepare":
                {
                    var (uid, gid) = owners[I(f[4])];
                    var opts = new SetXattrOptions { Name = f[3], Value = values[I(f[2])] };
                    Errno err = FsutilxPkg.PrepareSetXattrValue(creds[I(f[1])], new KUID(uid), new KGID(gid), opts, out byte[] v);
                    got = $"{p} {E(err)} {Hex(err == Errno.NOERRNO ? v : [])}";
                    break;
                }
                case "setstat":
                {
                    FileMode m = modes[I(f[2])];
                    var (uid, gid) = owners[I(f[3])];
                    uint mask = UI(f[4]);
                    uint nsec = UI(f[5]);
                    var ts = new StatxTimestamp { Nsec = nsec };
                    var opts = new SetStatOptions
                    {
                        Stat = new Statx { Mask = mask, Mode = (ushort)(m.Value | Linux.S_ISGID), UID = 1000, GID = 2000, Size = 5000, Atime = ts, Mtime = ts, Ctime = ts },
                        NeedWritePerm = nsec == 0,
                    };
                    Errno err = FsutilxPkg.CheckSetStat(LimitCtx(4096), creds[I(f[1])], ref opts, m, new KUID(uid), new KGID(gid));
                    got = $"{p} {E(err)} {O(opts.Stat.Mode)}";
                    break;
                }
                case "clearprivs":
                {
                    var (uid, gid) = owners[I(f[3])];
                    got = $"{p} {O(FsutilxPkg.ClearPrivsMode(creds[I(f[1])], Oct(f[2]), uid, gid))}";
                    break;
                }
                case "mode":
                {
                    uint mode = Oct(f[1]);
                    got = $"{p} {E(FsutilxPkg.CheckTruncateFileType(mode))} {O(FsutilxPkg.ClearSUIDAndSGID(mode))} {O(FsutilxPkg.ClearPrivsMode(null, mode, 0, 0))}";
                    break;
                }
                case "falloc":
                {
                    Errno err = FsutilxPkg.ParseFallocateMode(U(f[2]), U(f[1]), out FallocateOp op, out bool keep);
                    got = $"{p} {(int)op} {B(keep)} {E(err)}";
                    break;
                }
                case "frange":
                {
                    Errno err = FsutilxPkg.CheckFallocateRange(U(f[1]), U(f[2]), U(f[3]), out ulong end);
                    got = $"{p} {end} {E(err)}";
                    break;
                }
                case "flimit":
                {
                    IContext ctx = f[1] == "none" ? Context.Background() : LimitCtx(limits[I(f[1])]);
                    got = $"{p} {E(FsutilxPkg.CheckFallocateLimit(ctx, U(f[2]), U(f[3]), f[4] == "true"))}";
                    break;
                }
                case "rwf":
                    got = $"{p} {E(FsutilxPkg.CheckRWFlags(UI(f[1])))}";
                    break;
                case "appends":
                    got = $"{p} {B(FsutilxPkg.AppendsWrite(UI(f[1]), UI(f[2])))}";
                    break;
                case "statx":
                {
                    var a = new StatxAttr
                    {
                        Blksize = UI(f[1]), Nlink = UI(f[2]), UID = UI(f[3]), GID = UI(f[4]), Mode = ushort.Parse(f[5], s_inv),
                        Ino = U(f[6]), Size = U(f[7]), Blocks = U(f[8]),
                        Atime = new StatxTimestamp { Sec = L(f[9]), Nsec = UI(f[10]) },
                        Mtime = new StatxTimestamp { Sec = L(f[11]), Nsec = UI(f[12]) },
                        Ctime = new StatxTimestamp { Sec = L(f[13]), Nsec = UI(f[14]) },
                        Btime = new StatxTimestamp { Sec = L(f[15]), Nsec = UI(f[16]) },
                        DevMajor = UI(f[17]), DevMinor = UI(f[18]), RdevMajor = UI(f[19]), RdevMinor = UI(f[20]),
                    };
                    Statx s = FsutilxPkg.NewStatx(a);
                    got = $"{p} {Hex(MemoryMarshal.AsBytes(new ReadOnlySpan<Statx>(in s)))}";
                    break;
                }
                case "ts":
                {
                    StatxTimestamp ts = FsutilxPkg.StatxTimestampFromTime(GoTime.FromUnix(L(f[1]), L(f[2])));
                    got = $"{p} {ts.Sec} {ts.Nsec}";
                    break;
                }
                case "resolve":
                {
                    GoTime now = GoTime.FromUnix(1700000000, 123456789);
                    StatxTimestamp nowTS = FsutilxPkg.StatxTimestampFromTime(now);
                    var input = new StatxTimestamp { Sec = L(f[1]), Nsec = UI(f[2]) };
                    GoTime res = FsutilxPkg.ResolveStatxTime(input, now);
                    StatxTimestamp rts = FsutilxPkg.ResolveStatxTimestamp(input, nowTS);
                    got = $"{p} {res.Unix()} {res.Nanosecond()} {rts.Sec} {rts.Nsec}";
                    break;
                }
                default:
                    throw new InvalidDataException(line);
            }
            Assert.Equal(line, got);
        }
    }

    [Fact]
    public void XattrMap()
    {
        string[] lines = Golden.Lines("fsutilx", "xattrmap.txt");
        Dictionary<string, byte[]>? cur = null;
        foreach (string line in lines)
        {
            string[] f = line.Split(' ');
            string got;
            switch (f[0])
            {
                case "new":
                    cur = null;
                    got = "new";
                    break;
                case "remove":
                {
                    Errno err = FsutilxPkg.RemoveXattrMap(cur, f[1], out var next);
                    if (err == Errno.NOERRNO)
                    {
                        cur = next;
                    }
                    got = $"{Prefix(f)} {E(err)}";
                    break;
                }
                case "set":
                {
                    byte[] value = OracleData.PatternBytes(I(f[2]), U(f[3]));
                    Errno err = FsutilxPkg.SetXattrMap(cur, f[1], value, UI(f[4]), L(f[5]), out var next);
                    if (err == Errno.NOERRNO)
                    {
                        cur = next;
                    }
                    got = $"{Prefix(f)} {E(err)}";
                    break;
                }
                case "state":
                {
                    string parts = cur is null ? "" : string.Join(',', cur.Keys.Order(StringComparer.Ordinal).Select(k => $"{k}={cur[k].Length}:{OracleData.Fnv(cur[k])}"));
                    got = $"state {B(cur is null)} {FsutilxPkg.XattrMapBytes(cur)} {{{parts}}}";
                    break;
                }
                default:
                    throw new InvalidDataException(line);
            }
            Assert.Equal(line, got);
        }
    }

    private const Errno SizeErr = Errno.EBADMSG;

    private static string SeekErr(Errno e) => e == SizeErr ? "size" : E(e);

    [Fact]
    public void Seek()
    {
        string[] lines = Golden.Lines("fsutilx", "seek.txt");
        Assert.Equal(3000, lines.Length);
        foreach (string line in lines)
        {
            string[] f = line.Split(' ');
            long cur = L(f[1]), offset = L(f[2]);
            int whence = I(f[3]);
            long size = L(f[4]);
            bool sizeFails = f[5] == "true";
            int dh = I(f[6]);
            long dhVal = L(f[7]);
            Errno SizeFn(out long s)
            {
                s = sizeFails ? 0 : size;
                return sizeFails ? SizeErr : Errno.NOERRNO;
            }
            SeekDataHoleFunc? hole = dh switch
            {
                1 => (long off, bool data, out long n) =>
                {
                    n = data ? dhVal : dhVal + off;
                    return Errno.NOERRNO;
                },
                2 => (long _, bool _, out long n) =>
                {
                    n = 0;
                    return Errno.ENXIO;
                },
                3 => (long _, bool _, out long n) =>
                {
                    n = -5;
                    return Errno.NOERRNO;
                },
                _ => null,
            };
            Errno berr = FsutilxPkg.SeekBasic(cur, offset, whence, SizeFn, out long b);
            Errno oerr = FsutilxPkg.SeekOffset(cur, offset, whence, SizeFn, hole, out long o);
            Errno gerr = FsutilxPkg.SeekRegular(cur, offset, whence, SizeFn, out long g);
            Assert.Equal(line, $"{Prefix(f)} {b} {SeekErr(berr)} {o} {SeekErr(oerr)} {g} {SeekErr(gerr)}");
        }
    }

    private struct FixedSize(long size) : ISeekSize
    {
        public readonly Errno Size(out long s)
        {
            s = size;
            return Errno.NOERRNO;
        }
    }

    [Fact]
    public void HotPathsDoNotAllocate()
    {
        Credentials creds = VfsPermissionsGoldenTests.CredsTable()[1];
        FileMode mode = VfsPermissionsGoldenTests.s_modes[0];
        long sink = 0;
        long bytes = Alloc.Min(() =>
        {
            var size = new FixedSize(1 << 20);
            for (int i = 0; i < 1000; i++)
            {
                FsutilxPkg.SeekRegular(i, 100, Linux.SEEK_END, ref size, out long off);
                sink += off;
                sink += (long)FsutilxPkg.CheckRWFlags((uint)i & 0x3f);
                sink += FsutilxPkg.AppendsWrite((uint)i, 0) ? 1 : 0;
                sink += (long)FsutilxPkg.CheckGetXattr(creds, mode, new KUID(1000), new KGID(1000), "user.a");
                FsutilxPkg.ParseFallocateMode((ulong)i & 0x7f, FsutilxPkg.Ext4FallocateModes, out FallocateOp op, out _);
                sink += (long)op;
            }
        });
        Assert.Equal(0, bytes);
        Assert.NotEqual(0, sink);
    }
}
