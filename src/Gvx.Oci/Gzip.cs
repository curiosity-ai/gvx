// Port of the Go compress/gzip reader (gunzip.go) in multistream mode.

using System.Buffers.Binary;

namespace Gvx.Oci;

/// <summary>Sentinel errors of compress/gzip.</summary>
internal static class GzipErrors
{
    public static readonly GoError Checksum = new("gzip: invalid checksum");
    public static readonly GoError Header = new("gzip: invalid header");
}

/// <summary>gzip.Reader over a BufReader, which is the flate.Reader Go uses directly.</summary>
internal sealed class GzipReader : IGoReader
{
    private const byte FlagHdrCrc = 1 << 1;
    private const byte FlagExtra = 1 << 2;
    private const byte FlagName = 1 << 3;
    private const byte FlagComment = 1 << 4;

    private readonly BufReader _r;
    private readonly Inflater _decompressor = new();
    private readonly byte[] _buf = new byte[512];
    private uint _digest;
    private uint _size;
    private Exception? _err;

    private GzipReader(BufReader r) => _r = r;

    /// <summary>gzip.NewReader: reads the first member header.</summary>
    public static GzipReader Open(BufReader r, out Exception? err)
    {
        var z = new GzipReader(r);
        z._err = z.ReadHeader();
        err = z._err;
        return z;
    }

    private Exception? ReadString()
    {
        for (int i = 0; ; i++)
        {
            if (i >= _buf.Length)
            {
                return GzipErrors.Header;
            }
            int c = _r.ReadByte(out Exception? err);
            if (err is not null)
            {
                return err;
            }
            _buf[i] = (byte)c;
            if (c == 0)
            {
                _digest = Crc32Ieee.Update(_digest, _buf.AsSpan(0, i + 1));
                return null;
            }
        }
    }

    private Exception? ReadHeader()
    {
        GoIO.ReadFull(_r, _buf.AsSpan(0, 10), out Exception? err);
        if (err is not null)
        {
            return err;
        }
        if (_buf[0] != 0x1f || _buf[1] != 0x8b || _buf[2] != 8)
        {
            return GzipErrors.Header;
        }
        byte flg = _buf[3];
        _digest = Crc32Ieee.Update(0, _buf.AsSpan(0, 10));
        if ((flg & FlagExtra) != 0)
        {
            GoIO.ReadFull(_r, _buf.AsSpan(0, 2), out err);
            if (err is not null)
            {
                return GoIO.NoEOF(err);
            }
            _digest = Crc32Ieee.Update(_digest, _buf.AsSpan(0, 2));
            var data = new byte[BinaryPrimitives.ReadUInt16LittleEndian(_buf)];
            GoIO.ReadFull(_r, data, out err);
            if (err is not null)
            {
                return GoIO.NoEOF(err);
            }
            _digest = Crc32Ieee.Update(_digest, data);
        }
        if ((flg & FlagName) != 0 && (err = ReadString()) is not null)
        {
            return GoIO.NoEOF(err);
        }
        if ((flg & FlagComment) != 0 && (err = ReadString()) is not null)
        {
            return GoIO.NoEOF(err);
        }
        if ((flg & FlagHdrCrc) != 0)
        {
            GoIO.ReadFull(_r, _buf.AsSpan(0, 2), out err);
            if (err is not null)
            {
                return GoIO.NoEOF(err);
            }
            if (BinaryPrimitives.ReadUInt16LittleEndian(_buf) != (ushort)_digest)
            {
                return GzipErrors.Header;
            }
        }
        _digest = 0;
        _decompressor.Reset(_r);
        return null;
    }

    public int Read(Span<byte> p, out Exception? err)
    {
        if (_err is not null)
        {
            err = _err;
            return 0;
        }
        int n = 0;
        while (n == 0)
        {
            n = _decompressor.Read(p, out _err);
            _digest = Crc32Ieee.Update(_digest, p[..n]);
            _size += (uint)n;
            if (!ReferenceEquals(_err, GoIO.EOF))
            {
                err = _err;
                return n;
            }
            GoIO.ReadFull(_r, _buf.AsSpan(0, 8), out Exception? e);
            if (e is not null)
            {
                _err = GoIO.NoEOF(e);
                err = _err;
                return n;
            }
            uint digest = BinaryPrimitives.ReadUInt32LittleEndian(_buf);
            uint size = BinaryPrimitives.ReadUInt32LittleEndian(_buf.AsSpan(4));
            if (digest != _digest || size != _size)
            {
                _err = GzipErrors.Checksum;
                err = _err;
                return n;
            }
            _digest = 0;
            _size = 0;
            _err = ReadHeader();
            if (_err is not null)
            {
                err = _err;
                return n;
            }
        }
        err = null;
        return n;
    }
}

/// <summary>CRC-32 with the IEEE polynomial (hash/crc32 Update), slicing by 8.</summary>
internal static class Crc32Ieee
{
    private static readonly uint[] s_table = Build();

    private static uint[] Build()
    {
        var t = new uint[8 * 256];
        for (uint i = 0; i < 256; i++)
        {
            uint c = i;
            for (int k = 0; k < 8; k++)
            {
                c = (c & 1) != 0 ? 0xedb88320 ^ (c >> 1) : c >> 1;
            }
            t[i] = c;
        }
        for (int i = 0; i < 256; i++)
        {
            for (int s = 1; s < 8; s++)
            {
                uint prev = t[(s - 1) * 256 + i];
                t[s * 256 + i] = t[prev & 0xff] ^ (prev >> 8);
            }
        }
        return t;
    }

    /// <summary>crc32.Update(crc, IEEETable, p).</summary>
    public static uint Update(uint crc, ReadOnlySpan<byte> p)
    {
        uint[] t = s_table;
        crc = ~crc;
        while (p.Length >= 8)
        {
            uint a = BinaryPrimitives.ReadUInt32LittleEndian(p) ^ crc;
            uint b = BinaryPrimitives.ReadUInt32LittleEndian(p[4..]);
            crc = t[7 * 256 + (a & 0xff)] ^ t[6 * 256 + ((a >> 8) & 0xff)] ^ t[5 * 256 + ((a >> 16) & 0xff)] ^ t[4 * 256 + (a >> 24)]
                ^ t[3 * 256 + (b & 0xff)] ^ t[2 * 256 + ((b >> 8) & 0xff)] ^ t[256 + ((b >> 16) & 0xff)] ^ t[b >> 24];
            p = p[8..];
        }
        foreach (byte x in p)
        {
            crc = t[(byte)crc ^ x] ^ (crc >> 8);
        }
        return ~crc;
    }
}
