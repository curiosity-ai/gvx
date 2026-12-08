using System.Globalization;
using Gvx.P9;
using P = Gvx.P9.P9;
using FileMode = Gvx.P9.FileMode;

namespace Gvx.Tests;

/// <summary>Differential tests for pkg/p9 (oracle/golden_p9.go).</summary>
public class P9GoldenTests
{
    private static AttrMask Mask(uint v)
    {
        bool B(int i) => (v & (1u << i)) != 0;
        return new AttrMask
        {
            Mode = B(0), NLink = B(1), UID = B(2), GID = B(3), RDev = B(4), ATime = B(5), MTime = B(6), CTime = B(7),
            INo = B(8), Size = B(9), Blocks = B(10), BTime = B(11), Gen = B(12), DataVersion = B(13),
        };
    }

    private static uint Bits(AttrMask a)
    {
        bool[] bs = [a.Mode, a.NLink, a.UID, a.GID, a.RDev, a.ATime, a.MTime, a.CTime, a.INo, a.Size, a.Blocks, a.BTime, a.Gen, a.DataVersion];
        uint v = 0;
        for (int i = 0; i < bs.Length; i++)
        {
            v |= bs[i] ? 1u << i : 0;
        }
        return v;
    }

    private static int B(bool b) => b ? 1 : 0;

    [Fact]
    public void VectorsMatchGo()
    {
        int n = 0;
        foreach (var line in Golden.Lines("p9", "vectors.txt"))
        {
            var f = line.Split(' ');
            ulong U(int i) => ulong.Parse(f[i], CultureInfo.InvariantCulture);
            long L(int i) => long.Parse(f[i], CultureInfo.InvariantCulture);
            switch (f[0])
            {
                case "of":
                    Assert.Equal(f[2], new OpenFlags((uint)U(1)).ToString());
                    break;
                case "fm":
                {
                    var m = new FileMode((uint)U(1));
                    string got = string.Join(' ', (uint)m.FileType(), (uint)m.Permissions(), (uint)m.Writable(), B(m.IsReadable()), B(m.IsWritable()),
                        B(m.IsExecutable()), B(m.IsRegular()), B(m.IsDir()), B(m.IsNamedPipe()), B(m.IsCharacterDevice()), B(m.IsBlockDevice()),
                        B(m.IsSocket()), B(m.IsSymlink()), m.OSMode());
                    Assert.Equal(string.Join(' ', f[2..]), got);
                    break;
                }
                case "os":
                    Assert.Equal(U(2), (ulong)(uint)FileMode.ModeFromOS((uint)U(1)));
                    break;
                case "am":
                {
                    var a = Mask((uint)U(1));
                    Assert.Equal(f[3], B(a.Contains(Mask((uint)U(2)))).ToString(CultureInfo.InvariantCulture));
                    Assert.Equal(f[4], B(a.Empty()).ToString(CultureInfo.InvariantCulture));
                    Assert.Equal(line[(line.IndexOf("AttrMask{", StringComparison.Ordinal))..], a.ToString());
                    break;
                }
                case "st":
                {
                    var s = new HostStat((uint)U(1), U(2), (uint)U(3), (uint)U(4), U(5), L(6), L(7), L(8), L(9), L(10), L(11), L(12), L(13), L(14));
                    var attr = P.StatToAttr(s, Mask((uint)U(15)), out var valid);
                    Assert.Equal(U(17), Bits(valid));
                    Assert.Equal(line[(line.IndexOf("Attr{", StringComparison.Ordinal))..], attr.ToString());
                    break;
                }
                case "al":
                    Assert.Equal(U(2), AllocateMode.From(U(1)).ToLinux());
                    break;
                case "sk":
                {
                    bool ok = ((SocketType)U(1)).ToLinux(out uint l);
                    Assert.Equal($"{f[2]} {f[3]}", $"{l} {B(ok)}");
                    bool ok2 = P.SocketTypeFromLinux((uint)U(5), out var st);
                    Assert.Equal($"{f[6]} {f[7]}", $"{(uint)st} {B(ok2)}");
                    break;
                }
            }
            n++;
        }
        Assert.True(n > 1000);
    }
}
