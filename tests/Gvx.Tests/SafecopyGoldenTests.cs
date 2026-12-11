using System.Globalization;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Safecopy;
using SC = Gvx.Safecopy.Safecopy;

namespace Gvx.Tests;

/// <summary>Replays pkg/safecopy vectors from tests/golden/safecopy.</summary>
public sealed class SafecopyGoldenTests
{
    private const int Size = 256;

    private static string Err(GoError? e, nint dstBase) => e switch
    {
        null => "nil",
        AlignmentError a => $"align:{(long)a.Addr - dstBase}:{a.Alignment}",
        _ => "other:" + e.Message.Replace(' ', '_'),
    };

    [Fact]
    public void MatchesGoVectors()
    {
        using HostBuffer srcBuf = HostBuffer.Allocate(Size, 8);
        using HostBuffer dstBuf = HostBuffer.Allocate(Size, 8);
        Span<byte> src = srcBuf.Span(0, Size);
        Span<byte> dst = dstBuf.Span(0, Size);
        nint s = srcBuf.Address, d = dstBuf.Address;
        bool atomicsStarted = false;
        int count = 0;
        foreach (string line in Golden.Lines("safecopy", "vectors.txt"))
        {
            string[] f = line.Split(' ');
            string got;
            switch (f[0])
            {
                case "msg":
                {
                    ulong addr = ulong.Parse(f[2], CultureInfo.InvariantCulture);
                    string want = string.Join(' ', f[(f[1] == "align" ? 4 : 3)..]);
                    GoError e = f[1] switch
                    {
                        "segv" => new SegvError(addr),
                        "bus" => new BusError(addr),
                        _ => new AlignmentError(addr, ulong.Parse(f[3], CultureInfo.InvariantCulture)),
                    };
                    Assert.Equal(want, e.Message);
                    Assert.True(SC.TryToErrno(e, out Errno errno));
                    Assert.Equal(Errno.EFAULT, errno);
                    count++;
                    continue;
                }
                case "in" or "out" or "cp" or "zr":
                {
                    for (int j = 0; j < Size; j++)
                    {
                        src[j] = (byte)(j * 13 + 5);
                        dst[j] = 0xee;
                    }
                    int so = int.Parse(f[1], CultureInfo.InvariantCulture);
                    int dOff = int.Parse(f[2], CultureInfo.InvariantCulture);
                    int n = int.Parse(f[3], CultureInfo.InvariantCulture);
                    ulong done;
                    GoError? e;
                    switch (f[0])
                    {
                        case "in":
                            e = SC.CopyIn(dst.Slice(dOff, n), s + so, out int di);
                            done = (ulong)di;
                            break;
                        case "out":
                            e = SC.CopyOut(d + dOff, src.Slice(so, n), out int dw);
                            done = (ulong)dw;
                            break;
                        case "cp":
                            e = SC.Copy(d + dOff, s + so, (ulong)n, out done);
                            break;
                        default:
                            e = SC.ZeroOut(d + dOff, (ulong)n, out done);
                            break;
                    }
                    got = $"{f[0]} {so} {dOff} {n} {done} {Err(e, d)} {Convert.ToHexStringLower(dst)}";
                    break;
                }
                default:
                {
                    Span<byte> buf = dst[..32];
                    if (!atomicsStarted)
                    {
                        for (int j = 0; j < 32; j++)
                        {
                            buf[j] = (byte)(j * 29 + 3);
                        }
                        atomicsStarted = true;
                    }
                    int off = int.Parse(f[1], CultureInfo.InvariantCulture);
                    nint p = d + off;
                    ulong res;
                    GoError? e;
                    switch (f[0])
                    {
                        case "sw32":
                            e = SC.SwapUint32(p, uint.Parse(f[2], CultureInfo.InvariantCulture), out uint o32);
                            res = o32;
                            break;
                        case "sw64":
                            e = SC.SwapUint64(p, ulong.Parse(f[2], CultureInfo.InvariantCulture), out res);
                            break;
                        case "cas32":
                        {
                            string[] a = f[2].Split(',');
                            e = SC.CompareAndSwapUint32(p, uint.Parse(a[0], CultureInfo.InvariantCulture), uint.Parse(a[1], CultureInfo.InvariantCulture), out uint prev);
                            res = prev;
                            break;
                        }
                        default:
                            e = SC.LoadUint32(p, out uint v);
                            res = v;
                            break;
                    }
                    got = $"{f[0]} {off} {f[2]} {res} {Err(e, d)} {Convert.ToHexStringLower(buf)}";
                    break;
                }
            }
            Assert.Equal(line, got);
            count++;
        }
        Assert.True(count > 700, $"only {count} vectors");
    }

    [Fact]
    public void ErrorsOtherThanSafecopyDoNotUnwrap()
    {
        Assert.False(SC.TryToErrno(GoError.EOF, out _));
        Assert.False(SC.TryToErrno(null, out _));
    }

    [Fact]
    public void HotPathsDoNotAllocate()
    {
        using HostBuffer hb = HostBuffer.Allocate(4096, 8);
        byte[] local = new byte[4096];
        nint p = hb.Address;
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                SC.CopyIn(local, p, out _);
                SC.CopyOut(p, local, out _);
                SC.Copy(p + 2048, p, 1024, out _);
                SC.ZeroOut(p, 512, out _);
                SC.SwapUint32(p, 1, out _);
                SC.SwapUint64(p + 8, 2, out _);
                SC.CompareAndSwapUint32(p, 1, 3, out _);
                SC.LoadUint32(p, out _);
            }
        });
        Assert.Equal(0, bytes);
    }
}
