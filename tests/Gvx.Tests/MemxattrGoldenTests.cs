// Differential tests for pkg/sentry/vfs/memxattr (oracle/golden_memxattr.go).
// The credential, mode, and owner tables are those of
// VfsPermissionsGoldenTests; the name and value tables mirror the oracle's.

using System.Buffers.Binary;
using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Sentry.Vfs.Memxattr;

namespace Gvx.Tests;

public class MemxattrGoldenTests
{
    internal static byte[][] Values()
    {
        byte[] v2 = new byte[Linux.XATTR_CAPS_SZ_2];
        BinaryPrimitives.WriteUInt32LittleEndian(v2, (uint)(Linux.VFS_CAP_REVISION_2 | Linux.VFS_CAP_FLAGS_EFFECTIVE));
        BinaryPrimitives.WriteUInt32LittleEndian(v2.AsSpan(4), 0x3000);
        BinaryPrimitives.WriteUInt32LittleEndian(v2.AsSpan(8), 0x1);
        byte[] v3 = new byte[Linux.XATTR_CAPS_SZ_3];
        BinaryPrimitives.WriteUInt32LittleEndian(v3, (uint)Linux.VFS_CAP_REVISION_3);
        BinaryPrimitives.WriteUInt32LittleEndian(v3.AsSpan(4), 0x20);
        BinaryPrimitives.WriteUInt32LittleEndian(v3.AsSpan(20), 1000);
        byte[] v3root = (byte[])v3.Clone();
        BinaryPrimitives.WriteUInt32LittleEndian(v3root.AsSpan(20), 0);
        return [[], "v"u8.ToArray(), "value-two"u8.ToArray(), [0, 0xff, 0x80, (byte)'x'], v2, v3, v3root, [1, 2, 3]];
    }

    private static string E(Errno e) => ((ulong)e).ToString(CultureInfo.InvariantCulture);

    private static string Hex(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(b);

    private static string Raw(Dictionary<string, ByteString>? m)
    {
        if (m is null)
        {
            return "nil";
        }
        List<string> parts = [.. m.Select(kv => kv.Key + "=" + Hex(kv.Value.Span))];
        parts.Sort(StringComparer.Ordinal);
        return "{" + string.Join(",", parts) + "}";
    }

    private static int I(string s) => int.Parse(s, CultureInfo.InvariantCulture);

    [Fact]
    public void Ops()
    {
        Credentials[] creds = VfsPermissionsGoldenTests.CredsTable();
        byte[][] values = Values();
        string[] lines = Golden.Lines("memxattr", "ops.txt");
        Assert.True(lines.Length > 1000);
        SimpleExtendedAttributes x = new();
        foreach (string line in lines)
        {
            string[] f = line.Split(' ');
            string got;
            switch (f[0])
            {
                case "new":
                    x = new SimpleExtendedAttributes();
                    got = "new";
                    break;
                case "get":
                {
                    var (uid, _) = VfsPermissionsGoldenTests.s_owners[I(f[3])];
                    var opts = new GetXattrOptions { Name = f[4], Size = ulong.Parse(f[5], CultureInfo.InvariantCulture), RawCapability = f[6] == "true" };
                    Errno err = x.GetXattr(creds[I(f[1])], VfsPermissionsGoldenTests.s_modes[I(f[2])], new KUID(uid), opts, out ByteString v);
                    got = $"{string.Join(' ', f[..7])} => {E(err)} {Hex(v.Span)}";
                    break;
                }
                case "set":
                {
                    var (uid, gid) = VfsPermissionsGoldenTests.s_owners[I(f[3])];
                    var opts = new SetXattrOptions { Name = f[4], Value = (byte[])values[I(f[5])].Clone(), Flags = uint.Parse(f[6], CultureInfo.InvariantCulture) };
                    Errno err = x.SetXattr(creds[I(f[1])], VfsPermissionsGoldenTests.s_modes[I(f[2])], new KUID(uid), new KGID(gid), ref opts);
                    got = $"{string.Join(' ', f[..7])} => {E(err)} {Hex(opts.Value)}";
                    break;
                }
                case "list":
                {
                    Errno err = x.ListXattr(creds[I(f[1])], ulong.Parse(f[2], CultureInfo.InvariantCulture), out List<string>? names);
                    // Go lists in map order; the oracle sorts.
                    names?.Sort(StringComparer.Ordinal);
                    got = $"{string.Join(' ', f[..3])} => {E(err)} [{string.Join(",", names ?? [])}]";
                    break;
                }
                case "remove":
                {
                    var (uid, _) = VfsPermissionsGoldenTests.s_owners[I(f[3])];
                    Errno err = x.RemoveXattr(creds[I(f[1])], VfsPermissionsGoldenTests.s_modes[I(f[2])], new KUID(uid), f[4]);
                    got = $"{string.Join(' ', f[..5])} => {E(err)}";
                    break;
                }
                case "killpriv":
                    x.KillPriv();
                    got = "killpriv";
                    break;
                case "raw":
                    got = $"raw => {Raw(x.RawXattrs())}";
                    break;
                default:
                    throw new InvalidDataException(line);
            }
            Assert.Equal(line, got);
        }
    }

    [Fact]
    public void RawRoundTrip()
    {
        var x = new SimpleExtendedAttributes();
        Assert.Null(x.RawXattrs());
        var m = new Dictionary<string, ByteString> { ["user.a"] = new ByteString("1"u8) };
        x.SetRawXattrs(m);
        Dictionary<string, ByteString>? copy = x.RawXattrs();
        Assert.NotSame(m, copy);
        Assert.Equal("1"u8.ToArray(), copy!["user.a"].Span.ToArray());
    }

    [Fact]
    public void GetDoesNotAllocate()
    {
        Credentials root = VfsPermissionsGoldenTests.CredsTable()[0];
        var x = new SimpleExtendedAttributes();
        var set = new SetXattrOptions { Name = "user.a", Value = "value"u8.ToArray() };
        Assert.Equal(Errno.NOERRNO, x.SetXattr(root, new Gvx.Abi.FileMode((ushort)(Linux.ModeRegular | 0x1a4)), new KUID(0), new KGID(0), ref set));
        var opts = new GetXattrOptions { Name = "user.a" };
        var mode = new Gvx.Abi.FileMode((ushort)(Linux.ModeRegular | 0x1a4));
        x.GetXattr(root, mode, new KUID(0), opts, out _);
        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < 1000; i++)
        {
            x.GetXattr(root, mode, new KUID(0), opts, out _);
        }
        Assert.Equal(0, GC.GetAllocatedBytesForCurrentThread() - before);
    }
}
