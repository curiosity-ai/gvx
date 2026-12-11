// Zstandard stream decoding for compress.go.
//
// Go decodes zstd with github.com/klauspost/compress/zstd. The port decodes
// with System.IO.Compression.ZstandardDecoder (libzstd) and applies the frame
// header checks of klauspost itself, so the window budget accepts and rejects
// the same frames. Messages for corrupt frame bodies differ; see
// docs/port/divergences.md.

using System.Buffers;
using System.Buffers.Binary;
using System.IO.Compression;

namespace Gvx.Oci;

/// <summary>Errors of klauspost/compress/zstd that the port reproduces.</summary>
internal static class ZstdErrors
{
    public static readonly GoError WindowSizeExceeded = new("window size exceeded");
    public static readonly GoError DecoderSizeExceeded = new("decompressed size exceeds configured limit");
    public static readonly GoError MagicMismatch = new("invalid input: magic number mismatch");
    public static readonly GoError ReservedBit = new("reserved bit set on frame header");
}

/// <summary>A zstd decoder that reads compressed bytes from a BufReader.</summary>
internal sealed class ZstdReader : IGoReader, IDisposable
{
    private const uint FrameMagic = 0xFD2FB528;
    private const int MaxFrameHeader = 18;

    private readonly BufReader _r;
    private readonly ZstandardDecoder _dec;
    private readonly ulong _maxWindow;
    private bool _atFrameStart = true;
    private bool _inFrame;
    private Exception? _err;

    public ZstdReader(BufReader r, ulong maxWindow)
    {
        _r = r;
        _maxWindow = maxWindow;
        // The header check below enforces the exact budget. libzstd only needs
        // a power of two at least as large.
        int log = 10;
        while (log < 31 && (1UL << log) < maxWindow)
        {
            log++;
        }
        _dec = new ZstandardDecoder(new ZstandardDecompressionOptions { MaxWindowLog2 = log });
    }

    public void Dispose() => _dec.Dispose();

    /// <summary>
    /// Applies the frame header checks of klauspost frameDec.reset and
    /// nextBlockSync. Returns null when the header is acceptable or too short
    /// to judge; libzstd then reports the truncation.
    /// </summary>
    private Exception? CheckFrameHeader(ReadOnlySpan<byte> h)
    {
        if (h.Length < 4)
        {
            return null;
        }
        uint magic = BinaryPrimitives.ReadUInt32LittleEndian(h);
        if ((magic & 0xFFFFFFF0) == 0x184D2A50)
        {
            return null; // Skippable frame.
        }
        if (magic != FrameMagic)
        {
            return ZstdErrors.MagicMismatch;
        }
        if (h.Length < 5)
        {
            return null;
        }
        byte fhd = h[4];
        bool single = (fhd & (1 << 5)) != 0;
        if ((fhd & (1 << 3)) != 0)
        {
            return ZstdErrors.ReservedBit;
        }
        int pos = 5;
        ulong window = 0;
        if (!single)
        {
            if (h.Length <= pos)
            {
                return null;
            }
            byte wd = h[pos++];
            int windowLog = 10 + (wd >> 3);
            ulong windowBase = 1UL << windowLog;
            window = windowBase + windowBase / 8 * (ulong)(wd & 7);
        }
        int dictSize = fhd & 3;
        if (dictSize == 3)
        {
            dictSize = 4;
        }
        pos += dictSize;
        int fcsSize = (fhd >> 6) switch
        {
            0 => single ? 1 : 0,
            int v => 1 << v,
        };
        ulong fcs = ulong.MaxValue;
        if (fcsSize > 0)
        {
            if (h.Length < pos + fcsSize)
            {
                return null;
            }
            ReadOnlySpan<byte> b = h.Slice(pos, fcsSize);
            fcs = fcsSize switch
            {
                1 => b[0],
                2 => (ulong)BinaryPrimitives.ReadUInt16LittleEndian(b) + 256,
                4 => BinaryPrimitives.ReadUInt32LittleEndian(b),
                _ => BinaryPrimitives.ReadUInt64LittleEndian(b),
            };
        }
        // WithDecoderMaxMemory and WithDecoderMaxWindow both carry the budget,
        // so the maximum window equals the maximum decoded size.
        if (window > _maxWindow)
        {
            return ZstdErrors.WindowSizeExceeded;
        }
        if (window == 0 && single)
        {
            window = Math.Max(fcs, 1024);
            if (window > _maxWindow)
            {
                return ZstdErrors.DecoderSizeExceeded;
            }
        }
        return null;
    }

    public int Read(Span<byte> p, out Exception? err)
    {
        if (_err is not null)
        {
            err = _err;
            return 0;
        }
        if (p.IsEmpty)
        {
            err = null;
            return 0;
        }
        while (true)
        {
            if (_atFrameStart)
            {
                ReadOnlySpan<byte> head = _r.Peek(MaxFrameHeader, out Exception? perr);
                if (head.IsEmpty)
                {
                    _err = perr ?? GoIO.EOF;
                    err = _err;
                    return 0;
                }
                if ((_err = CheckFrameHeader(head)) is not null)
                {
                    err = _err;
                    return 0;
                }
                _atFrameStart = false;
                _inFrame = true;
            }
            ReadOnlySpan<byte> src = _r.BufferedSpan;
            OperationStatus st;
            int consumed, written;
            try
            {
                st = _dec.Decompress(src, p, out consumed, out written);
            }
            catch (Exception e) when (e is IOException or InvalidDataException)
            {
                _err = new GoError("zstd: " + e.Message);
                err = _err;
                return 0;
            }
            _r.Consume(consumed);
            if (st == OperationStatus.InvalidData)
            {
                _err = new GoError("zstd: corrupt input");
                err = _err;
                return written;
            }
            if (st == OperationStatus.Done)
            {
                _dec.Reset();
                _atFrameStart = true;
                _inFrame = false;
            }
            if (written > 0)
            {
                err = null;
                return written;
            }
            if (st == OperationStatus.Done)
            {
                continue;
            }
            if (consumed == 0 || _r.Buffered == 0)
            {
                Exception? ferr = _r.FillMore();
                if (ferr is not null)
                {
                    _err = _inFrame && ReferenceEquals(ferr, GoIO.EOF) ? GoIO.UnexpectedEOF : ferr;
                    err = _err;
                    return 0;
                }
            }
        }
    }
}
