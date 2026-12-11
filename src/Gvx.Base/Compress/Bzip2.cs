// Port of Go's compress/bzip2 (bzip2.go, bit_reader.go, huffman.go,
// move_to_front.go): a bzip2 decompressor. runsc install uses it to unpack
// the release tarball of the sidecar binaries. .NET has no bzip2 codec.

using Gvx.Errors;

namespace Gvx.Compress;

/// <summary>A bzip2 stream that is not valid (Go: bzip2.StructuralError).</summary>
public sealed class Bzip2StructuralError(string s) : GoError("bzip2 data invalid: " + s);

/// <summary>Decompresses a bzip2 stream, as Go's bzip2.NewReader does.</summary>
public sealed class Bzip2Reader : Stream
{
    private const int FileMagic = 0x425a;
    private const ulong BlockMagic = 0x314159265359;
    private const ulong FinalMagic = 0x177245385090;
    private const ushort InvalidNodeValue = 0xffff;

    private static readonly uint[] s_crctab = MakeCrcTable();

    // Go: bitReader.
    private readonly Stream _r;
    private ulong _n;
    private int _bits;
    private GoError? _err;

    private uint _fileCRC;
    private uint _blockCRC;
    private uint _wantBlockCRC;
    private bool _setupDone;
    private bool _eof;
    private int _blockSize;
    private readonly uint[] _c = new uint[256];
    private uint[] _tt = [];
    private uint _tPos;
    private int _preRLELen;
    private int _preRLEUsed;
    private int _lastByte;
    private uint _byteRepeats;
    private uint _repeats;

    /// <summary>A reader that decompresses r; r is read a byte at a time through a buffer.</summary>
    public Bzip2Reader(Stream r) => _r = r is BufferedStream or MemoryStream ? r : new BufferedStream(r, 4096);

    /// <summary>The error that ended the stream, if any (Go returns it from Read).</summary>
    public GoError? Error { get; private set; }

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    /// <summary>Reads decompressed bytes; 0 at the end. A corrupt stream throws InvalidDataException with Go's text.</summary>
    public override int Read(Span<byte> buffer)
    {
        GoError? err = ReadGo(buffer, out int n);
        if (err is not null && !ReferenceEquals(err, GoError.EOF))
        {
            Error = err;
            throw new InvalidDataException(err.Message);
        }
        return n;
    }

    /// <summary>Go's Read: returns GoError.EOF at the end, or the stream's error.</summary>
    public GoError? ReadGo(Span<byte> buf, out int n)
    {
        n = 0;
        if (_eof)
        {
            return GoError.EOF;
        }
        GoError? err;
        if (!_setupDone)
        {
            err = Setup(true);
            if (_err is not null)
            {
                err = _err;
            }
            if (err is not null)
            {
                return err;
            }
            _setupDone = true;
        }
        err = ReadInner(buf, out n);
        if (_err is not null)
        {
            err = _err;
        }
        return err;
    }

    private bool ReadByteRaw(out byte b)
    {
        int v = _r.ReadByte();
        b = (byte)v;
        return v >= 0;
    }

    private ulong ReadBits64(int bits)
    {
        while (bits > _bits)
        {
            if (!ReadByteRaw(out byte b))
            {
                _err = GoError.ErrUnexpectedEOF;
                return 0;
            }
            _n <<= 8;
            _n |= b;
            _bits += 8;
        }
        ulong n = (_n >> (_bits - bits)) & (bits >= 64 ? ulong.MaxValue : (1UL << bits) - 1);
        _bits -= bits;
        return n;
    }

    private int ReadBits(int bits) => (int)ReadBits64(bits);

    private bool ReadBit() => ReadBits(1) != 0;

    private GoError? Setup(bool needMagic)
    {
        if (needMagic && ReadBits(16) != FileMagic)
        {
            return new Bzip2StructuralError("bad magic value");
        }
        if (ReadBits(8) != 'h')
        {
            return new Bzip2StructuralError("non-Huffman entropy encoding");
        }
        int level = ReadBits(8);
        if (level < '1' || level > '9')
        {
            return new Bzip2StructuralError("invalid compression level");
        }
        _fileCRC = 0;
        _blockSize = 100 * 1000 * (level - '0');
        if (_blockSize > _tt.Length)
        {
            _tt = new uint[_blockSize];
        }
        return null;
    }

    private int ReadFromBlock(Span<byte> buf)
    {
        int n = 0;
        while ((_repeats > 0 || _preRLEUsed < _preRLELen) && n < buf.Length)
        {
            if (_repeats > 0)
            {
                buf[n++] = (byte)_lastByte;
                _repeats--;
                if (_repeats == 0)
                {
                    _lastByte = -1;
                }
                continue;
            }
            _tPos = _tt[_tPos];
            byte b = (byte)_tPos;
            _tPos >>= 8;
            _preRLEUsed++;
            if (_byteRepeats == 3)
            {
                _repeats = b;
                _byteRepeats = 0;
                continue;
            }
            if (_lastByte == b)
            {
                _byteRepeats++;
            }
            else
            {
                _byteRepeats = 0;
            }
            _lastByte = b;
            buf[n++] = b;
        }
        return n;
    }

    private GoError? ReadInner(Span<byte> buf, out int n)
    {
        while (true)
        {
            n = ReadFromBlock(buf);
            if (n > 0 || buf.Length == 0)
            {
                _blockCRC = UpdateCRC(_blockCRC, buf[..n]);
                return null;
            }
            if (_blockCRC != _wantBlockCRC)
            {
                _err = new Bzip2StructuralError("block checksum mismatch");
                return _err;
            }
            ulong magic = ReadBits64(48);
            if (magic == BlockMagic)
            {
                if (ReadBlock() is { } err)
                {
                    return err;
                }
            }
            else if (magic == FinalMagic)
            {
                uint wantFileCRC = (uint)ReadBits64(32);
                if (_err is not null)
                {
                    return _err;
                }
                if (_fileCRC != wantFileCRC)
                {
                    _err = new Bzip2StructuralError("file checksum mismatch");
                    return _err;
                }
                // Skip ahead to byte alignment for a concatenated stream.
                if (_bits % 8 != 0)
                {
                    ReadBits(_bits % 8);
                }
                if (!ReadByteRaw(out byte b))
                {
                    _err = GoError.EOF;
                    _eof = true;
                    return GoError.EOF;
                }
                if (!ReadByteRaw(out byte z))
                {
                    _err = GoError.ErrUnexpectedEOF;
                    return _err;
                }
                if (b != 'B' || z != 'Z')
                {
                    return new Bzip2StructuralError("bad magic value in continuation file");
                }
                if (Setup(false) is { } serr)
                {
                    return serr;
                }
            }
            else
            {
                return new Bzip2StructuralError("bad magic value found");
            }
        }
    }

    private GoError? ReadBlock()
    {
        _wantBlockCRC = (uint)ReadBits64(32);
        _blockCRC = 0;
        _fileCRC = ((_fileCRC << 1) | (_fileCRC >> 31)) ^ _wantBlockCRC;
        if (ReadBits(1) != 0)
        {
            return new Bzip2StructuralError("deprecated randomized files");
        }
        uint origPtr = (uint)ReadBits(24);
        int symbolRangeUsedBitmap = ReadBits(16);
        bool[] symbolPresent = new bool[256];
        int numSymbols = 0;
        for (int symRange = 0; symRange < 16; symRange++)
        {
            if ((symbolRangeUsedBitmap & (1 << (15 - symRange))) != 0)
            {
                int bits = ReadBits(16);
                for (int symbol = 0; symbol < 16; symbol++)
                {
                    if ((bits & (1 << (15 - symbol))) != 0)
                    {
                        symbolPresent[16 * symRange + symbol] = true;
                        numSymbols++;
                    }
                }
            }
        }
        if (numSymbols == 0)
        {
            return new Bzip2StructuralError("no symbols in input");
        }
        int numHuffmanTrees = ReadBits(3);
        if (numHuffmanTrees < 2 || numHuffmanTrees > 6)
        {
            return new Bzip2StructuralError("invalid number of Huffman trees");
        }
        int numSelectors = ReadBits(15);
        byte[] treeIndexes = new byte[numSelectors];
        byte[] mtfTree = new byte[numHuffmanTrees];
        for (int i = 0; i < numHuffmanTrees; i++)
        {
            mtfTree[i] = (byte)i;
        }
        for (int i = 0; i < treeIndexes.Length; i++)
        {
            int c = 0;
            while (ReadBits(1) != 0)
            {
                c++;
            }
            if (c >= numHuffmanTrees)
            {
                return new Bzip2StructuralError("tree index too large");
            }
            treeIndexes[i] = MtfDecode(mtfTree, c);
        }
        byte[] symbols = new byte[numSymbols];
        int nextSymbol = 0;
        for (int i = 0; i < 256; i++)
        {
            if (symbolPresent[i])
            {
                symbols[nextSymbol++] = (byte)i;
            }
        }
        numSymbols += 2; // RUNA and RUNB
        var trees = new HuffmanTree[numHuffmanTrees];
        byte[] lengths = new byte[numSymbols];
        for (int i = 0; i < trees.Length; i++)
        {
            int length = ReadBits(5);
            for (int j = 0; j < lengths.Length; j++)
            {
                while (true)
                {
                    if (length < 1 || length > 20)
                    {
                        return new Bzip2StructuralError("Huffman length out of range");
                    }
                    if (!ReadBit())
                    {
                        break;
                    }
                    if (ReadBit())
                    {
                        length--;
                    }
                    else
                    {
                        length++;
                    }
                }
                lengths[j] = (byte)length;
            }
            GoError? herr = HuffmanTree.New(lengths, out trees[i]);
            if (herr is not null)
            {
                return herr;
            }
        }
        int selectorIndex = 1;
        if (treeIndexes.Length == 0)
        {
            return new Bzip2StructuralError("no tree selectors given");
        }
        if (treeIndexes[0] >= trees.Length)
        {
            return new Bzip2StructuralError("tree selector out of range");
        }
        HuffmanTree current = trees[treeIndexes[0]];
        int bufIndex = 0;
        int repeat = 0;
        int repeatPower = 0;
        Array.Clear(_c);
        int decoded = 0;
        while (true)
        {
            if (decoded == 50)
            {
                if (selectorIndex >= numSelectors)
                {
                    return new Bzip2StructuralError("insufficient selector indices for number of symbols");
                }
                if (treeIndexes[selectorIndex] >= trees.Length)
                {
                    return new Bzip2StructuralError("tree selector out of range");
                }
                current = trees[treeIndexes[selectorIndex]];
                selectorIndex++;
                decoded = 0;
            }
            ushort v = Decode(current);
            decoded++;
            if (v < 2)
            {
                // Run-length symbols RUNA and RUNB.
                if (repeat == 0)
                {
                    repeatPower = 1;
                }
                repeat += repeatPower << v;
                repeatPower <<= 1;
                if (repeat > 2 * 1024 * 1024)
                {
                    return new Bzip2StructuralError("repeat count too large");
                }
                continue;
            }
            if (repeat > 0)
            {
                if (repeat > _blockSize - bufIndex)
                {
                    return new Bzip2StructuralError("repeats past end of block");
                }
                for (int i = 0; i < repeat; i++)
                {
                    byte b0 = symbols[0];
                    _tt[bufIndex] = b0;
                    _c[b0]++;
                    bufIndex++;
                }
                repeat = 0;
            }
            if (v == numSymbols - 1)
            {
                // End of block.
                break;
            }
            byte b = MtfDecode(symbols, v - 1);
            if (bufIndex >= _blockSize)
            {
                return new Bzip2StructuralError("data exceeds block size");
            }
            _tt[bufIndex] = b;
            _c[b]++;
            bufIndex++;
        }
        if (origPtr >= (uint)bufIndex)
        {
            return new Bzip2StructuralError("origPtr out of bounds");
        }
        _preRLELen = bufIndex;
        _preRLEUsed = 0;
        _tPos = InverseBWT(_tt.AsSpan(0, bufIndex), origPtr, _c);
        _lastByte = -1;
        _byteRepeats = 0;
        _repeats = 0;
        return null;
    }

    // Go: moveToFrontDecoder.Decode.
    private static byte MtfDecode(byte[] m, int n)
    {
        byte b = m[n];
        Array.Copy(m, 0, m, 1, n);
        m[0] = b;
        return b;
    }

    private static uint InverseBWT(Span<uint> tt, uint origPtr, uint[] c)
    {
        uint sum = 0;
        for (int i = 0; i < 256; i++)
        {
            sum += c[i];
            c[i] = sum - c[i];
        }
        for (int i = 0; i < tt.Length; i++)
        {
            uint b = tt[i] & 0xff;
            tt[(int)c[b]] |= (uint)i << 8;
            c[b]++;
        }
        return tt[(int)origPtr] >> 8;
    }

    private static uint[] MakeCrcTable()
    {
        const uint poly = 0x04C11DB7;
        uint[] t = new uint[256];
        for (uint i = 0; i < 256; i++)
        {
            uint crc = i << 24;
            for (int j = 0; j < 8; j++)
            {
                crc = (crc & 0x80000000) != 0 ? (crc << 1) ^ poly : crc << 1;
            }
            t[i] = crc;
        }
        return t;
    }

    private static uint UpdateCRC(uint val, ReadOnlySpan<byte> b)
    {
        uint crc = ~val;
        foreach (byte v in b)
        {
            crc = s_crctab[(byte)(crc >> 24) ^ v] ^ (crc << 8);
        }
        return ~crc;
    }

    // Go: huffmanTree.Decode.
    private ushort Decode(HuffmanTree t)
    {
        ushort nodeIndex = 0;
        while (true)
        {
            ref HuffmanNode node = ref t.Nodes[nodeIndex];
            ushort bit;
            if (_bits > 0)
            {
                _bits--;
                bit = (ushort)((_n >> (_bits & 63)) & 1);
            }
            else
            {
                bit = (ushort)ReadBits(1);
            }
            nodeIndex = bit == 1 ? node.Left : node.Right;
            if (nodeIndex == InvalidNodeValue)
            {
                return bit == 1 ? node.LeftValue : node.RightValue;
            }
        }
    }

    private struct HuffmanNode
    {
        public ushort Left;
        public ushort Right;
        public ushort LeftValue;
        public ushort RightValue;
    }

    private sealed class HuffmanTree
    {
        public HuffmanNode[] Nodes = [];
        private int _nextNode;

        private readonly record struct Code(uint Value, byte Len, ushort Symbol);

        public static GoError? New(byte[] lengths, out HuffmanTree t)
        {
            t = new HuffmanTree();
            if (lengths.Length < 2)
            {
                throw new InvalidOperationException("newHuffmanTree: too few symbols");
            }
            var pairs = new (ushort Value, byte Length)[lengths.Length];
            for (int i = 0; i < lengths.Length; i++)
            {
                pairs[i] = ((ushort)i, lengths[i]);
            }
            // Sorted by length, then by value: a total order, so no ties.
            Array.Sort(pairs, static (a, b) => a.Length != b.Length ? a.Length.CompareTo(b.Length) : a.Value.CompareTo(b.Value));
            uint code = 0;
            byte length = 32;
            var codes = new Code[lengths.Length];
            for (int i = pairs.Length - 1; i >= 0; i--)
            {
                if (length > pairs[i].Length)
                {
                    length = pairs[i].Length;
                }
                codes[i] = new Code(code, length, pairs[i].Value);
                code += length >= 32 ? 0 : 1u << (32 - length);
            }
            // Codes are distinct unless the lengths are invalid, in which case
            // Go's unstable sort may order equal codes either way; the build
            // below then fails the same way.
            Array.Sort(codes, static (a, b) => a.Value.CompareTo(b.Value));
            t.Nodes = new HuffmanNode[codes.Length];
            return Build(t, codes, 0, out _);
        }

        private static GoError? Build(HuffmanTree t, ReadOnlySpan<Code> codes, uint level, out ushort nodeIndex)
        {
            nodeIndex = 0;
            uint test = 1u << (int)(31 - level);
            int firstRightIndex = codes.Length;
            for (int i = 0; i < codes.Length; i++)
            {
                if ((codes[i].Value & test) != 0)
                {
                    firstRightIndex = i;
                    break;
                }
            }
            ReadOnlySpan<Code> left = codes[..firstRightIndex];
            ReadOnlySpan<Code> right = codes[firstRightIndex..];
            if (left.Length == 0 || right.Length == 0)
            {
                if (codes.Length < 2)
                {
                    return new Bzip2StructuralError("empty Huffman tree");
                }
                if (level == 31)
                {
                    return new Bzip2StructuralError("equal symbols in Huffman tree");
                }
                return left.Length == 0 ? Build(t, right, level + 1, out nodeIndex) : Build(t, left, level + 1, out nodeIndex);
            }
            nodeIndex = (ushort)t._nextNode;
            int self = t._nextNode++;
            GoError? err = null;
            if (left.Length == 1)
            {
                t.Nodes[self].Left = InvalidNodeValue;
                t.Nodes[self].LeftValue = left[0].Symbol;
            }
            else
            {
                err = Build(t, left, level + 1, out ushort l);
                t.Nodes[self].Left = l;
            }
            if (err is not null)
            {
                return err;
            }
            if (right.Length == 1)
            {
                t.Nodes[self].Right = InvalidNodeValue;
                t.Nodes[self].RightValue = right[0].Symbol;
            }
            else
            {
                err = Build(t, right, level + 1, out ushort r);
                t.Nodes[self].Right = r;
            }
            return err;
        }
    }
}
