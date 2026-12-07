using System.Buffers;
using System.Runtime.CompilerServices;

namespace Gvx.Tests;

/// <summary>Replays tests/golden/binary (pkg/binary).</summary>
public sealed class BinaryGoldenTests
{
    // Mirrors of binInner and binSample in oracle/golden_binary.go. Private
    // fields stand for Go's unexported fields.
    [InlineArray(3)]
    private struct Int32x3
    {
        private int _e;
    }

    private struct BinInner
    {
        public ushort A;
        private sbyte _b;
        public Int32x3 C;

        public void SetB(sbyte b) => _b = b;
    }

    [InlineArray(2)]
    private struct Inner2
    {
        private BinInner _e;
    }

    private struct BinSample
    {
        public sbyte I8;
        public ushort U16;
        public int I32;
        public ulong U64;
        public BinInner In;
        public Inner2 Arr;
        private uint _u32;
        public long I64;
        public byte U8;
        private BinInner _in;

        public void SetPrivate(uint u32, BinInner inner)
        {
            _u32 = u32;
            _in = inner;
        }
    }

    /// <summary>
    /// Builds the same values as fillBinSample. Each draw is a uint64 from
    /// Go's PCG; Go's Uint32 takes the high 32 bits of the next uint64.
    /// </summary>
    private sealed class Pcg(ulong hi, ulong lo)
    {
        private ulong _hi = hi;
        private ulong _lo = lo;

        public ulong Uint64()
        {
            const ulong mulHi = 2549297995355413924, mulLo = 4865540595714422341;
            const ulong incHi = 6364136223846793005, incLo = 1442695040888963407;
            // state = state * mul + inc (128-bit).
            ulong hi = Math.BigMul(_lo, mulLo, out ulong lo);
            hi += (_hi * mulLo) + (_lo * mulHi);
            ulong newLo = lo + incLo;
            hi += incHi + (newLo < lo ? 1UL : 0UL);
            _lo = newLo;
            _hi = hi;
            // DXSM output.
            const ulong cheapMul = 0xda942042e4dd58b5;
            hi ^= hi >> 32;
            hi *= cheapMul;
            hi ^= hi >> 48;
            hi *= _lo | 1;
            return hi;
        }

        public uint Uint32() => (uint)(Uint64() >> 32);
    }

    private static BinInner Inner(Pcg r)
    {
        var i = new BinInner { A = (ushort)r.Uint32() };
        i.SetB((sbyte)r.Uint32());
        i.C[0] = (int)r.Uint32();
        i.C[1] = (int)r.Uint32();
        i.C[2] = (int)r.Uint32();
        return i;
    }

    private static BinSample Fill(Pcg r)
    {
        var s = new BinSample
        {
            I8 = (sbyte)r.Uint32(),
            U16 = (ushort)r.Uint32(),
            I32 = (int)r.Uint32(),
            U64 = r.Uint64(),
            In = Inner(r),
        };
        s.Arr[0] = Inner(r);
        s.Arr[1] = Inner(r);
        uint u32 = r.Uint32();
        s.I64 = (long)r.Uint64();
        s.U8 = (byte)r.Uint32();
        s.SetPrivate(u32, Inner(r));
        return s;
    }

    private static string Hex<T>(ByteOrder order, in T v)
        where T : unmanaged
    {
        var w = new ArrayBufferWriter<byte>();
        Binary.Marshal(w, order, in v);
        return Convert.ToHexStringLower(w.WrittenSpan);
    }

    [Fact]
    public void MatchesGoVectors()
    {
        int n = 0;
        foreach (string line in Golden.Lines("binary", "vectors.txt"))
        {
            string[] f = line.Split(' ');
            string got = f[0] switch
            {
                "size" => $"size {Binary.Size<BinSample>()} {Binary.Size<BinInner>()}",
                "m" => M(ulong.Parse(f[1])),
                "u" => U(int.Parse(f[1]), f[2]),
                "s" => S(f[1]),
                "a" => $"a {f[1]} {f[2]} {Binary.AlignUp(long.Parse(f[1]), ulong.Parse(f[2]))} {Binary.AlignDown(long.Parse(f[1]), ulong.Parse(f[2]))}",
                "p" => P(int.Parse(f[1]), ulong.Parse(f[2])),
                "w" => W(int.Parse(f[1]), ulong.Parse(f[2])),
                _ => throw new InvalidDataException(line),
            };
            Assert.True(line == got, $"want {line}\n got {got}");
            n++;
        }
        Assert.Equal(382, n);
    }

    private static string M(ulong seed)
    {
        BinSample s = Fill(new Pcg(seed, 0));
        return $"m {seed} {Hex(Binary.LittleEndian, s)} {Hex(Binary.BigEndian, s)}";
    }

    private static string U(int order, string inHex)
    {
        BinSample dst = Fill(new Pcg(7, 0));
        Binary.Unmarshal(Convert.FromHexString(inHex), (ByteOrder)order, ref dst);
        return $"u {order} {inHex} {Hex(Binary.LittleEndian, dst)}";
    }

    private static string S(string want)
    {
        // The golden step builds the slice from the first three draws of PCG(101, 102).
        var r = new Pcg(101, 102);
        BinInner[] sl = [Fill(r).In, Fill(r).In, Fill(r).In];
        var w = new ArrayBufferWriter<byte>();
        w.Write("pre"u8);
        Binary.Marshal<BinInner>(w, Binary.LittleEndian, sl);
        Assert.Equal((ulong)want.Length / 2 - 3, Binary.Size<BinInner>(sl));
        return $"s {Convert.ToHexStringLower(w.WrittenSpan)}";
    }

    private static string P(int bits, ulong v)
    {
        var le = new ArrayBufferWriter<byte>();
        var be = new ArrayBufferWriter<byte>();
        le.Write("x"u8);
        be.Write("x"u8);
        switch (bits)
        {
            case 16:
                Binary.AppendUint16(le, Binary.LittleEndian, (ushort)v);
                Binary.AppendUint16(be, Binary.BigEndian, (ushort)v);
                break;
            case 32:
                Binary.AppendUint32(le, Binary.LittleEndian, (uint)v);
                Binary.AppendUint32(be, Binary.BigEndian, (uint)v);
                break;
            default:
                Binary.AppendUint64(le, Binary.LittleEndian, v);
                Binary.AppendUint64(be, Binary.BigEndian, v);
                break;
        }
        return $"p {bits} {v} {Convert.ToHexStringLower(le.WrittenSpan)} {Convert.ToHexStringLower(be.WrittenSpan)}";
    }

    private static string W(int bits, ulong v)
    {
        var le = new MemoryStream();
        var be = new MemoryStream();
        ulong back;
        switch (bits)
        {
            case 16:
                Binary.WriteUint16(le, Binary.LittleEndian, (ushort)v);
                Binary.WriteUint16(be, Binary.BigEndian, (ushort)v);
                back = Binary.ReadUint16(new MemoryStream(be.ToArray()), Binary.BigEndian);
                Assert.Equal((ushort)v, back);
                break;
            case 32:
                Binary.WriteUint32(le, Binary.LittleEndian, (uint)v);
                Binary.WriteUint32(be, Binary.BigEndian, (uint)v);
                back = Binary.ReadUint32(new MemoryStream(be.ToArray()), Binary.BigEndian);
                Assert.Equal((uint)v, back);
                break;
            default:
                Binary.WriteUint64(le, Binary.LittleEndian, v);
                Binary.WriteUint64(be, Binary.BigEndian, v);
                back = Binary.ReadUint64(new MemoryStream(be.ToArray()), Binary.BigEndian);
                Assert.Equal(v, back);
                break;
        }
        return $"w {bits} {v} {Convert.ToHexStringLower(le.ToArray())} {Convert.ToHexStringLower(be.ToArray())}";
    }

    [Fact]
    public void UnmarshalRejectsWrongLengths()
    {
        BinInner x = default;
        Assert.Equal("buffer too long by 1 bytes", Assert.Throws<ArgumentException>(() => Binary.Unmarshal(new byte[16], Binary.LittleEndian, ref x)).Message);
        Assert.Throws<IndexOutOfRangeException>(() => Binary.Unmarshal(new byte[14], Binary.LittleEndian, ref x));
        Assert.Throws<EndOfStreamException>(() => Binary.ReadUint32(new MemoryStream(new byte[3]), Binary.LittleEndian));
    }

    private struct WithBool
    {
        public bool B = false;

        public WithBool()
        {
        }
    }

    [Fact]
    public void UnsupportedTypesThrow()
    {
        var ex = Assert.Throws<TypeInitializationException>(() => Binary.Size<WithBool>());
        Assert.StartsWith("invalid type: ", ex.InnerException!.Message);
    }

    [Fact]
    public void MarshalDoesNotAllocateAfterPlan()
    {
        BinSample s = Fill(new Pcg(3, 0));
        byte[] dst = new byte[88];
        Binary.Marshal<BinSample>(dst, Binary.BigEndian, new ReadOnlySpan<BinSample>(in s));
        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < 100; i++)
        {
            Binary.Marshal<BinSample>(dst, Binary.BigEndian, new ReadOnlySpan<BinSample>(in s));
            Binary.Unmarshal(dst, Binary.BigEndian, ref s);
        }
        Assert.Equal(0, GC.GetAllocatedBytesForCurrentThread() - before);
    }
}
