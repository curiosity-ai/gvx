// Port of the Go compress/flate decompressor (inflate.go, dict_decoder.go).
//
// The port keeps Go's byte-at-a-time input consumption, so the offsets in
// "flate: corrupt input before offset N" and the input position after the
// final block match Go exactly. compress/gzip reads the member trailer from
// that position, which System.IO.Compression cannot expose.

using System.Runtime.CompilerServices;

namespace Gvx.Oci;

/// <summary>A Huffman decoder table (huffmanDecoder).</summary>
internal sealed class HuffmanDecoder
{
    public const int MaxCodeLen = 16;
    public const int ChunkBits = 9;
    public const int NumChunks = 1 << ChunkBits;
    public const int CountMask = 15;
    public const int ValueShift = 4;

    public int Min;
    public readonly uint[] Chunks = new uint[NumChunks];
    // Flattened overflow links: link table i occupies [i*NumLinks, (i+1)*NumLinks).
    public uint[] Links = [];
    public int NumLinks;
    public uint LinkMask;

    private static readonly byte[] s_rev8 = BuildRev8();

    private static byte[] BuildRev8()
    {
        var t = new byte[256];
        for (int i = 0; i < 256; i++)
        {
            int r = 0;
            for (int b = 0; b < 8; b++)
            {
                if ((i & (1 << b)) != 0)
                {
                    r |= 0x80 >> b;
                }
            }
            t[i] = (byte)r;
        }
        return t;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte Reverse8(byte b) => s_rev8[b];

    public static int Reverse16(int v) => (s_rev8[v & 0xff] << 8) | s_rev8[(v >> 8) & 0xff];

    /// <summary>Initializes the table from code lengths. Returns false for an over- or under-subscribed code.</summary>
    public bool Init(ReadOnlySpan<int> lengths)
    {
        if (Min != 0)
        {
            Min = 0;
            Array.Clear(Chunks);
            NumLinks = 0;
            LinkMask = 0;
        }
        Span<int> count = stackalloc int[MaxCodeLen];
        int min = 0, max = 0;
        foreach (int n in lengths)
        {
            if (n == 0)
            {
                continue;
            }
            if (min == 0 || n < min)
            {
                min = n;
            }
            if (n > max)
            {
                max = n;
            }
            count[n]++;
        }
        if (max == 0)
        {
            return true;
        }
        int code = 0;
        Span<int> nextcode = stackalloc int[MaxCodeLen];
        for (int i = min; i <= max; i++)
        {
            code <<= 1;
            nextcode[i] = code;
            code += count[i];
        }
        if (code != 1 << max && !(code == 1 && max == 1))
        {
            return false;
        }
        Min = min;
        int link = 0;
        if (max > ChunkBits)
        {
            int numLinks = 1 << (max - ChunkBits);
            NumLinks = numLinks;
            LinkMask = (uint)(numLinks - 1);
            link = nextcode[ChunkBits + 1] >> 1;
            int need = (NumChunks - link) * numLinks;
            if (Links.Length < need)
            {
                Links = new uint[need];
            }
            else
            {
                Array.Clear(Links, 0, need);
            }
            for (int j = link; j < NumChunks; j++)
            {
                int reverse = Reverse16(j) >> (16 - ChunkBits);
                int off = j - link;
                Chunks[reverse] = (uint)(off << ValueShift | (ChunkBits + 1));
            }
        }
        for (int i = 0; i < lengths.Length; i++)
        {
            int n = lengths[i];
            if (n == 0)
            {
                continue;
            }
            int c = nextcode[n];
            nextcode[n]++;
            uint chunk = (uint)(i << ValueShift | n);
            int reverse = Reverse16(c) >> (16 - n);
            if (n <= ChunkBits)
            {
                for (int off = reverse; off < NumChunks; off += 1 << n)
                {
                    Chunks[off] = chunk;
                }
            }
            else
            {
                int j = reverse & (NumChunks - 1);
                int value = (int)(Chunks[j] >> ValueShift);
                int baseIdx = value * NumLinks;
                reverse >>= ChunkBits;
                for (int off = reverse; off < NumLinks; off += 1 << (n - ChunkBits))
                {
                    Links[baseIdx + off] = chunk;
                }
            }
        }
        return true;
    }

    public static readonly HuffmanDecoder Fixed = BuildFixed();

    private static HuffmanDecoder BuildFixed()
    {
        var bits = new int[288];
        for (int i = 0; i < 144; i++)
        {
            bits[i] = 8;
        }
        for (int i = 144; i < 256; i++)
        {
            bits[i] = 9;
        }
        for (int i = 256; i < 280; i++)
        {
            bits[i] = 7;
        }
        for (int i = 280; i < 288; i++)
        {
            bits[i] = 8;
        }
        var h = new HuffmanDecoder();
        h.Init(bits);
        return h;
    }
}

/// <summary>flate.CorruptInputError.</summary>
public sealed class FlateCorruptInputException(long offset) : Exception($"flate: corrupt input before offset {offset}")
{
    public long Offset { get; } = offset;
}

/// <summary>The DEFLATE decompressor (flate.decompressor) reading from a BufReader.</summary>
internal sealed class Inflater : IGoReader
{
    private const int MaxNumLit = 286;
    private const int MaxNumDist = 30;
    private const int NumCodes = 19;
    private const int EndBlockMarker = 256;
    private const int MaxMatchOffset = 1 << 15;

    private static ReadOnlySpan<byte> CodeOrder => [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

    private enum Step : byte
    {
        NextBlock,
        HuffmanBlock,
        CopyData,
    }

    private BufReader _r = null!;
    private long _roffset;
    private uint _b;
    private int _nb;

    private readonly HuffmanDecoder _h1 = new();
    private readonly HuffmanDecoder _h2 = new();
    private readonly int[] _bits = new int[MaxNumLit + MaxNumDist];
    private readonly int[] _codebits = new int[NumCodes];

    // dictDecoder.
    private readonly byte[] _hist = new byte[MaxMatchOffset];
    private int _wrPos;
    private int _rdPos;
    private bool _full;

    private Step _step;
    private bool _stateDict;
    private bool _final;
    private Exception? _err;
    private int _toReadOff;
    private int _toReadLen;
    private HuffmanDecoder _hl = null!;
    private HuffmanDecoder? _hd;
    private int _copyLen;
    private int _copyDist;

    /// <summary>flate.Resetter.Reset with no dictionary.</summary>
    public void Reset(BufReader r)
    {
        _r = r;
        _roffset = 0;
        _b = 0;
        _nb = 0;
        _wrPos = 0;
        _rdPos = 0;
        _full = false;
        _step = Step.NextBlock;
        _stateDict = false;
        _final = false;
        _err = null;
        _toReadOff = 0;
        _toReadLen = 0;
        _hd = null;
        _copyLen = 0;
        _copyDist = 0;
    }

    private int HistSize => _full ? _hist.Length : _wrPos;

    private int AvailWrite => _hist.Length - _wrPos;

    private void ReadFlush()
    {
        _toReadOff = _rdPos;
        _toReadLen = _wrPos - _rdPos;
        _rdPos = _wrPos;
        if (_wrPos == _hist.Length)
        {
            _wrPos = 0;
            _rdPos = 0;
            _full = true;
        }
    }

    public int Read(Span<byte> b, out Exception? err)
    {
        while (true)
        {
            if (_toReadLen > 0)
            {
                int n = Math.Min(b.Length, _toReadLen);
                _hist.AsSpan(_toReadOff, n).CopyTo(b);
                _toReadOff += n;
                _toReadLen -= n;
                err = _toReadLen == 0 ? _err : null;
                return n;
            }
            if (_err is not null)
            {
                err = _err;
                return 0;
            }
            switch (_step)
            {
                case Step.NextBlock:
                    NextBlock();
                    break;
                case Step.HuffmanBlock:
                    HuffmanBlock();
                    break;
                default:
                    CopyData();
                    break;
            }
            if (_err is not null && _toReadLen == 0)
            {
                ReadFlush();
            }
        }
    }

    private Exception Corrupt() => new FlateCorruptInputException(_roffset);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private Exception? MoreBits()
    {
        int c = _r.ReadByte(out Exception? err);
        if (err is not null)
        {
            return GoIO.NoEOF(err);
        }
        _roffset++;
        _b |= (uint)c << _nb;
        _nb += 8;
        return null;
    }

    private void NextBlock()
    {
        while (_nb < 1 + 2)
        {
            if ((_err = MoreBits()) is not null)
            {
                return;
            }
        }
        _final = (_b & 1) == 1;
        _b >>= 1;
        uint typ = _b & 3;
        _b >>= 2;
        _nb -= 1 + 2;
        switch (typ)
        {
            case 0:
                DataBlock();
                break;
            case 1:
                _hl = HuffmanDecoder.Fixed;
                _hd = null;
                HuffmanBlock();
                break;
            case 2:
                if ((_err = ReadHuffman()) is not null)
                {
                    break;
                }
                _hl = _h1;
                _hd = _h2;
                HuffmanBlock();
                break;
            default:
                _err = Corrupt();
                break;
        }
    }

    private Exception? ReadHuffman()
    {
        Exception? err;
        while (_nb < 5 + 5 + 4)
        {
            if ((err = MoreBits()) is not null)
            {
                return err;
            }
        }
        int nlit = (int)(_b & 0x1F) + 257;
        if (nlit > MaxNumLit)
        {
            return Corrupt();
        }
        _b >>= 5;
        int ndist = (int)(_b & 0x1F) + 1;
        if (ndist > MaxNumDist)
        {
            return Corrupt();
        }
        _b >>= 5;
        int nclen = (int)(_b & 0xF) + 4;
        _b >>= 4;
        _nb -= 5 + 5 + 4;
        for (int i = 0; i < nclen; i++)
        {
            while (_nb < 3)
            {
                if ((err = MoreBits()) is not null)
                {
                    return err;
                }
            }
            _codebits[CodeOrder[i]] = (int)(_b & 0x7);
            _b >>= 3;
            _nb -= 3;
        }
        for (int i = nclen; i < CodeOrder.Length; i++)
        {
            _codebits[CodeOrder[i]] = 0;
        }
        if (!_h1.Init(_codebits))
        {
            return Corrupt();
        }
        for (int i = 0, n = nlit + ndist; i < n;)
        {
            int x = HuffSym(_h1, out err);
            if (err is not null)
            {
                return err;
            }
            if (x < 16)
            {
                _bits[i] = x;
                i++;
                continue;
            }
            int rep;
            int nb;
            int b;
            switch (x)
            {
                case 16:
                    rep = 3;
                    nb = 2;
                    if (i == 0)
                    {
                        return Corrupt();
                    }
                    b = _bits[i - 1];
                    break;
                case 17:
                    rep = 3;
                    nb = 3;
                    b = 0;
                    break;
                case 18:
                    rep = 11;
                    nb = 7;
                    b = 0;
                    break;
                default:
                    return new GoError("flate: internal error: unexpected length code");
            }
            while (_nb < nb)
            {
                if ((err = MoreBits()) is not null)
                {
                    return err;
                }
            }
            rep += (int)(_b & (uint)((1 << nb) - 1));
            _b >>= nb;
            _nb -= nb;
            if (i + rep > n)
            {
                return Corrupt();
            }
            for (int j = 0; j < rep; j++)
            {
                _bits[i] = b;
                i++;
            }
        }
        if (!_h1.Init(_bits.AsSpan(0, nlit)) || !_h2.Init(_bits.AsSpan(nlit, ndist)))
        {
            return Corrupt();
        }
        if (_h1.Min < _bits[EndBlockMarker])
        {
            _h1.Min = _bits[EndBlockMarker];
        }
        return null;
    }

    private void HuffmanBlock()
    {
        Exception? err;
        if (_stateDict)
        {
            goto copyHistory;
        }
    readLiteral:
        {
            int v = HuffSym(_hl, out err);
            if (err is not null)
            {
                _err = err;
                return;
            }
            int n;
            int length;
            if (v < 256)
            {
                _hist[_wrPos++] = (byte)v;
                if (_wrPos == _hist.Length)
                {
                    ReadFlush();
                    _step = Step.HuffmanBlock;
                    _stateDict = false;
                    return;
                }
                goto readLiteral;
            }
            else if (v == 256)
            {
                FinishBlock();
                return;
            }
            else if (v < 265)
            {
                length = v - (257 - 3);
                n = 0;
            }
            else if (v < 269)
            {
                length = v * 2 - (265 * 2 - 11);
                n = 1;
            }
            else if (v < 273)
            {
                length = v * 4 - (269 * 4 - 19);
                n = 2;
            }
            else if (v < 277)
            {
                length = v * 8 - (273 * 8 - 35);
                n = 3;
            }
            else if (v < 281)
            {
                length = v * 16 - (277 * 16 - 67);
                n = 4;
            }
            else if (v < 285)
            {
                length = v * 32 - (281 * 32 - 131);
                n = 5;
            }
            else if (v < MaxNumLit)
            {
                length = 258;
                n = 0;
            }
            else
            {
                _err = Corrupt();
                return;
            }
            if (n > 0)
            {
                while (_nb < n)
                {
                    if ((err = MoreBits()) is not null)
                    {
                        _err = err;
                        return;
                    }
                }
                length += (int)(_b & (uint)((1 << n) - 1));
                _b >>= n;
                _nb -= n;
            }
            int dist;
            if (_hd is null)
            {
                while (_nb < 5)
                {
                    if ((err = MoreBits()) is not null)
                    {
                        _err = err;
                        return;
                    }
                }
                dist = HuffmanDecoder.Reverse8((byte)((_b & 0x1F) << 3));
                _b >>= 5;
                _nb -= 5;
            }
            else
            {
                dist = HuffSym(_hd, out err);
                if (err is not null)
                {
                    _err = err;
                    return;
                }
            }
            if (dist < 4)
            {
                dist++;
            }
            else if (dist < MaxNumDist)
            {
                int nb = (dist - 2) >> 1;
                int extra = (dist & 1) << nb;
                while (_nb < nb)
                {
                    if ((err = MoreBits()) is not null)
                    {
                        _err = err;
                        return;
                    }
                }
                extra |= (int)(_b & (uint)((1 << nb) - 1));
                _b >>= nb;
                _nb -= nb;
                dist = (1 << (nb + 1)) + 1 + extra;
            }
            else
            {
                _err = Corrupt();
                return;
            }
            if (dist > HistSize)
            {
                _err = Corrupt();
                return;
            }
            _copyLen = length;
            _copyDist = dist;
        }
    copyHistory:
        {
            int cnt = TryWriteCopy(_copyDist, _copyLen);
            if (cnt == 0)
            {
                cnt = WriteCopy(_copyDist, _copyLen);
            }
            _copyLen -= cnt;
            if (_wrPos == _hist.Length || _copyLen > 0)
            {
                ReadFlush();
                _step = Step.HuffmanBlock;
                _stateDict = true;
                return;
            }
            _stateDict = false;
            goto readLiteral;
        }
    }

    private int WriteCopy(int dist, int length)
    {
        int dstBase = _wrPos;
        int dstPos = dstBase;
        int srcPos = dstPos - dist;
        int endPos = Math.Min(dstPos + length, _hist.Length);
        if (srcPos < 0)
        {
            srcPos += _hist.Length;
            int c = Math.Min(endPos - dstPos, _hist.Length - srcPos);
            _hist.AsSpan(srcPos, c).CopyTo(_hist.AsSpan(dstPos));
            dstPos += c;
            srcPos = 0;
        }
        while (dstPos < endPos)
        {
            int c = Math.Min(endPos - dstPos, dstPos - srcPos);
            _hist.AsSpan(srcPos, c).CopyTo(_hist.AsSpan(dstPos));
            dstPos += c;
        }
        _wrPos = dstPos;
        return dstPos - dstBase;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private int TryWriteCopy(int dist, int length)
    {
        int dstPos = _wrPos;
        int endPos = dstPos + length;
        if (dstPos < dist || endPos > _hist.Length)
        {
            return 0;
        }
        int dstBase = dstPos;
        int srcPos = dstPos - dist;
        byte[] h = _hist;
        if (dist >= length)
        {
            h.AsSpan(srcPos, length).CopyTo(h.AsSpan(dstPos));
            dstPos = endPos;
        }
        else
        {
            while (dstPos < endPos)
            {
                int c = Math.Min(endPos - dstPos, dstPos - srcPos);
                h.AsSpan(srcPos, c).CopyTo(h.AsSpan(dstPos));
                dstPos += c;
            }
        }
        _wrPos = dstPos;
        return dstPos - dstBase;
    }

    private void DataBlock()
    {
        _nb = 0;
        _b = 0;
        Span<byte> buf = stackalloc byte[4];
        int nr = GoIO.ReadFull(_r, buf, out Exception? err);
        _roffset += nr;
        if (err is not null)
        {
            _err = GoIO.NoEOF(err);
            return;
        }
        int n = buf[0] | buf[1] << 8;
        int nn = buf[2] | buf[3] << 8;
        if ((ushort)nn != (ushort)~n)
        {
            _err = Corrupt();
            return;
        }
        if (n == 0)
        {
            ReadFlush();
            FinishBlock();
            return;
        }
        _copyLen = n;
        CopyData();
    }

    private void CopyData()
    {
        Span<byte> buf = _hist.AsSpan(_wrPos);
        if (buf.Length > _copyLen)
        {
            buf = buf[.._copyLen];
        }
        int cnt = GoIO.ReadFull(_r, buf, out Exception? err);
        _roffset += cnt;
        _copyLen -= cnt;
        _wrPos += cnt;
        if (err is not null)
        {
            _err = GoIO.NoEOF(err);
            return;
        }
        if (_wrPos == _hist.Length || _copyLen > 0)
        {
            ReadFlush();
            _step = Step.CopyData;
            return;
        }
        FinishBlock();
    }

    private void FinishBlock()
    {
        if (_final)
        {
            if (_wrPos - _rdPos > 0)
            {
                ReadFlush();
            }
            _err = GoIO.EOF;
        }
        _step = Step.NextBlock;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private int HuffSym(HuffmanDecoder h, out Exception? err)
    {
        int n = h.Min;
        int nb = _nb;
        uint b = _b;
        uint[] chunks = h.Chunks;
        while (true)
        {
            while (nb < n)
            {
                int c = _r.ReadByte(out err);
                if (err is not null)
                {
                    _b = b;
                    _nb = nb;
                    err = GoIO.NoEOF(err);
                    return 0;
                }
                _roffset++;
                b |= (uint)c << (nb & 31);
                nb += 8;
            }
            uint chunk = chunks[b & (HuffmanDecoder.NumChunks - 1)];
            n = (int)(chunk & HuffmanDecoder.CountMask);
            if (n > HuffmanDecoder.ChunkBits)
            {
                chunk = h.Links[(int)(chunk >> HuffmanDecoder.ValueShift) * h.NumLinks + (int)((b >> HuffmanDecoder.ChunkBits) & h.LinkMask)];
                n = (int)(chunk & HuffmanDecoder.CountMask);
            }
            if (n <= nb)
            {
                if (n == 0)
                {
                    _b = b;
                    _nb = nb;
                    _err = Corrupt();
                    err = _err;
                    return 0;
                }
                _b = b >> (n & 31);
                _nb = nb - n;
                err = null;
                return (int)(chunk >> HuffmanDecoder.ValueShift);
            }
        }
    }
}
