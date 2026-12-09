// Compares the macOS host ABI of the gvxshim port (ShimAbi.Mac, ShimAbi.
// ParseDarwinStat, the xucred offsets of LOCAL_PEERCRED) with
// tests/golden/gvxshimdarwin/layout.txt, which oracle/golden_gvxshimdarwin.go
// writes by type-checking syscall and internal/xsys/unix for darwin/amd64
// and darwin/arm64.

using System.Buffers.Binary;
using System.Globalization;
using Gvx.Internal.Gvxshim;

namespace Gvx.Tests;

public class GvxshimDarwinTests
{
    private static Dictionary<string, long> Load(string goarch)
    {
        var d = new Dictionary<string, long>();
        foreach (string line in Golden.Lines("gvxshimdarwin", "layout.txt"))
        {
            string[] f = line.Split(' ');
            if (f[1] != goarch)
            {
                continue;
            }
            switch (f[0])
            {
                case "const":
                    d[f[2]] = long.Parse(f[3], CultureInfo.InvariantCulture);
                    break;
                case "field":
                    d[$"{f[2]}.{f[3]}"] = long.Parse(f[4], CultureInfo.InvariantCulture);
                    d[$"{f[2]}.{f[3]}#size"] = long.Parse(f[5], CultureInfo.InvariantCulture);
                    break;
                case "size":
                    d[f[2] + "#size"] = long.Parse(f[3], CultureInfo.InvariantCulture);
                    break;
            }
        }
        return d;
    }

    [Theory]
    [InlineData("amd64")]
    [InlineData("arm64")]
    public void ConstantsMatchGo(string goarch)
    {
        Dictionary<string, long> g = Load(goarch);
        Assert.Equal(ShimAbi.Mac.O_CREAT, g["syscall.O_CREAT"]);
        Assert.Equal(ShimAbi.Mac.O_EXCL, g["syscall.O_EXCL"]);
        Assert.Equal(ShimAbi.Mac.O_TRUNC, g["syscall.O_TRUNC"]);
        Assert.Equal(ShimAbi.Mac.O_APPEND, g["syscall.O_APPEND"]);
        Assert.Equal(ShimAbi.Mac.O_NONBLOCK, g["syscall.O_NONBLOCK"]);
        Assert.Equal(ShimAbi.Mac.O_CLOEXEC, g["syscall.O_CLOEXEC"]);
        Assert.Equal(ShimAbi.Mac.O_NOFOLLOW, g["syscall.O_NOFOLLOW"]);
        Assert.Equal(ShimAbi.Mac.O_DIRECTORY, g["syscall.O_DIRECTORY"]);
        Assert.Equal(Platform.ORdonly, g["syscall.O_RDONLY"]);
        Assert.Equal(Platform.OWronly, g["syscall.O_WRONLY"]);
        Assert.Equal(Platform.ORdwr, g["syscall.O_RDWR"]);
        Assert.Equal(ShimAbi.Mac.AT_FDCWD, g["unix.AT_FDCWD"]);
        Assert.Equal(ShimAbi.Mac.AT_REMOVEDIR, g["unix.AT_REMOVEDIR"]);
        Assert.Equal(ShimAbi.Mac.AT_SYMLINK_NOFOLLOW, g["unix.AT_SYMLINK_NOFOLLOW"]);
        Assert.Equal(ShimAbi.Mac.F_DUPFD_CLOEXEC, g["unix.F_DUPFD_CLOEXEC"]);
        Assert.Equal(ShimAbi.F_GETFL, g["unix.F_GETFL"]);
        Assert.Equal(ShimAbi.F_SETFL, g["unix.F_SETFL"]);
        Assert.Equal(ShimAbi.LOCK_EX, g["unix.LOCK_EX"]);
        Assert.Equal(ShimAbi.LOCK_NB, g["unix.LOCK_NB"]);
        Assert.Equal(ShimAbi.LOCK_UN, g["unix.LOCK_UN"]);
        Assert.Equal(ShimAbi.SOL_LOCAL, g["unix.SOL_LOCAL"]);
        Assert.Equal(ShimAbi.LOCAL_PEERCRED, g["unix.LOCAL_PEERCRED"]);
        Assert.Equal(ShimAbi.Mac.SOL_SOCKET, g["unix.SOL_SOCKET"]);
        Assert.Equal(ShimAbi.Mac.S_IFSOCK, g["unix.S_IFSOCK"]);
        Assert.Equal(ShimAbi.XucredSize, g["unix.Xucred#size"]);
        Assert.Equal(ShimAbi.XucredUid, g["unix.Xucred.Uid"]);
    }

    [Theory]
    [InlineData("amd64")]
    [InlineData("arm64")]
    public void StatLayoutMatchesGo(string goarch)
    {
        Dictionary<string, long> g = Load(goarch);
        Assert.Equal(ShimAbi.Mac.StatSize, g["syscall.Stat_t#size"]);
        Assert.Equal((ShimAbi.Mac.StatDev, 4), (g["syscall.Stat_t.Dev"], g["syscall.Stat_t.Dev#size"]));
        Assert.Equal((ShimAbi.Mac.StatMode, 2), (g["syscall.Stat_t.Mode"], g["syscall.Stat_t.Mode#size"]));
        Assert.Equal((ShimAbi.Mac.StatNlink, 2), (g["syscall.Stat_t.Nlink"], g["syscall.Stat_t.Nlink#size"]));
        Assert.Equal((ShimAbi.Mac.StatIno, 8), (g["syscall.Stat_t.Ino"], g["syscall.Stat_t.Ino#size"]));
        Assert.Equal((ShimAbi.Mac.StatUid, 4), (g["syscall.Stat_t.Uid"], g["syscall.Stat_t.Uid#size"]));

        // A record with a negative device: Go's uint64(st.Dev) sign-extends the int32.
        byte[] st = new byte[ShimAbi.Mac.StatSize];
        BinaryPrimitives.WriteInt32LittleEndian(st.AsSpan((int)g["syscall.Stat_t.Dev"]), -5);
        BinaryPrimitives.WriteUInt16LittleEndian(st.AsSpan((int)g["syscall.Stat_t.Mode"]), 0xc180);
        BinaryPrimitives.WriteUInt16LittleEndian(st.AsSpan((int)g["syscall.Stat_t.Nlink"]), 1);
        BinaryPrimitives.WriteUInt64LittleEndian(st.AsSpan((int)g["syscall.Stat_t.Ino"]), 0x123456789);
        BinaryPrimitives.WriteUInt32LittleEndian(st.AsSpan((int)g["syscall.Stat_t.Uid"]), 501);
        HostStat hs = ShimAbi.ParseDarwinStat(st);
        Assert.Equal(new HostStat(unchecked((ulong)-5L), 0x123456789, 1, 0xc180, 501), hs);
        Assert.True(hs.IsSocket);
        Assert.Equal(0x180u, hs.Perm);
    }
}
