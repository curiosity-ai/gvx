// Port of pkg/state/graph_buf_unsafe.go: the graph engine's byte buffers.

using System.Buffers.Binary;
using System.Runtime.CompilerServices;

namespace Gvx.State;

/// <summary>An append-only byte buffer (encBuf).</summary>
internal sealed class EncBuf
{
    public byte[] B = new byte[256];
    public int N;

    public void Reset() => N = 0;

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void GrowFor(int n)
    {
        int size = Math.Max(B.Length * 2, N + n);
        Array.Resize(ref B, size);
    }

    public void Grow(int n)
    {
        if (B.Length - N < n)
        {
            GrowFor(n);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Byte(byte v)
    {
        if (N == B.Length)
        {
            GrowFor(1);
        }
        B[N++] = v;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Uvarint(ulong v)
    {
        if (v < 0x80 && N < B.Length)
        {
            B[N++] = (byte)v;
            return;
        }
        UvarintSlow(v);
    }

    private void UvarintSlow(ulong v)
    {
        if (B.Length - N < 10)
        {
            GrowFor(10);
        }
        byte[] b = B;
        int i = N;
        while (v >= 0x80)
        {
            b[i++] = (byte)(v | 0x80);
            v >>= 7;
        }
        b[i++] = (byte)v;
        N = i;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Varint(long v)
    {
        ulong u = (ulong)v << 1;
        if (v < 0)
        {
            u = ~u;
        }
        Uvarint(u);
    }

    /// <summary>Appends the low size bytes of v, little endian.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Raw(ulong v, int size)
    {
        if (B.Length - N < 8)
        {
            GrowFor(8);
        }
        BinaryPrimitives.WriteUInt64LittleEndian(B.AsSpan(N), v);
        N += size;
    }

    public void Uint32(uint v)
    {
        Grow(4);
        BinaryPrimitives.WriteUInt32LittleEndian(B.AsSpan(N), v);
        N += 4;
    }

    public void Uint64(ulong v)
    {
        Grow(8);
        BinaryPrimitives.WriteUInt64LittleEndian(B.AsSpan(N), v);
        N += 8;
    }

    public void Bytes(ReadOnlySpan<byte> p)
    {
        Grow(p.Length);
        p.CopyTo(B.AsSpan(N));
        N += p.Length;
    }

    /// <summary>Appends out[off:off+len] of this buffer to itself.</summary>
    public void CopyWithin(int off, int len)
    {
        Grow(len);
        B.AsSpan(off, len).CopyTo(B.AsSpan(N));
        N += len;
    }

    public void String(ReadOnlySpan<byte> s)
    {
        Uvarint((ulong)s.Length);
        Bytes(s);
    }

    public ReadOnlySpan<byte> Span(int off, int len) => B.AsSpan(off, len);

    public ReadOnlySpan<byte> Written => B.AsSpan(0, N);
}

/// <summary>A reader over a byte span (decBuf). Errors throw StateException.</summary>
internal sealed class DecBuf(byte[] b, int start, int end)
{
    public readonly byte[] B = b;
    public int Pos = start;
    public readonly int End = end;

    [System.Diagnostics.CodeAnalysis.DoesNotReturn]
    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Truncated() => throw new StateException("state data truncated");

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public byte Byte()
    {
        if (Pos >= End)
        {
            Truncated();
        }
        return B[Pos++];
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public ulong Uvarint()
    {
        if (Pos < End)
        {
            byte v = B[Pos];
            if (v < 0x80)
            {
                Pos++;
                return v;
            }
        }
        return UvarintSlow();
    }

    private ulong UvarintSlow()
    {
        // binary.Uvarint.
        ulong x = 0;
        int s = 0;
        for (int i = 0; i < 10; i++)
        {
            if (Pos + i >= End)
            {
                Truncated();
            }
            byte b = B[Pos + i];
            if (b < 0x80)
            {
                if (i == 9 && b > 1)
                {
                    State.Failf("varint overflow");
                }
                Pos += i + 1;
                return x | (ulong)b << s;
            }
            x |= (ulong)(b & 0x7f) << s;
            s += 7;
        }
        State.Failf("varint overflow");
        return 0;
    }

    public long Varint()
    {
        ulong u = Uvarint();
        long v = (long)(u >> 1);
        if ((u & 1) != 0)
        {
            v = ~v;
        }
        return v;
    }

    public int ByteLength()
    {
        ulong v = Uvarint();
        if (v > (ulong)(End - Pos))
        {
            Truncated();
        }
        return (int)v;
    }

    public int Count(int minBytes)
    {
        ulong v = Uvarint();
        if (v > int.MaxValue || v > (ulong)((End - Pos) / minBytes))
        {
            State.Failf($"invalid count {v} with {End - Pos} bytes remaining");
        }
        return (int)v;
    }

    public uint Uint32()
    {
        if (End - Pos < 4)
        {
            Truncated();
        }
        uint v = BinaryPrimitives.ReadUInt32LittleEndian(B.AsSpan(Pos));
        Pos += 4;
        return v;
    }

    public ulong Uint64()
    {
        if (End - Pos < 8)
        {
            Truncated();
        }
        ulong v = BinaryPrimitives.ReadUInt64LittleEndian(B.AsSpan(Pos));
        Pos += 8;
        return v;
    }

    /// <summary>Reads size bytes as a little-endian integer, zero extended.</summary>
    public ulong Raw(int size)
    {
        if (End - Pos < size)
        {
            Truncated();
        }
        ulong v = 0;
        for (int i = size - 1; i >= 0; i--)
        {
            v = v << 8 | B[Pos + i];
        }
        Pos += size;
        return v;
    }

    public ReadOnlySpan<byte> Next(int n)
    {
        if (n < 0 || End - Pos < n)
        {
            Truncated();
        }
        var v = new ReadOnlySpan<byte>(B, Pos, n);
        Pos += n;
        return v;
    }

    public int Remaining => End - Pos;
}
