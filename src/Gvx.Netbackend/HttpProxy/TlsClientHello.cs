// HTTP egress proxy: a bounded TLS ClientHello reader that extracts the
// server name and the ALPN list before the proxy picks a certificate. This
// is a C#-only feature with no Go source; see docs/port/http-proxy.md.

using System.Buffers.Binary;
using System.Text;

namespace Gvx.Netbackend.HttpProxy;

/// <summary>The parts of a ClientHello that the proxy uses.</summary>
internal sealed class TlsClientHello
{
    /// <summary>The largest ClientHello the proxy accepts.</summary>
    public const int MaxHelloBytes = 64 << 10;

    /// <summary>The host_name server name, or null.</summary>
    public string? ServerName;

    /// <summary>The offered ALPN protocols.</summary>
    public List<string> Alpn = [];

    /// <summary>
    /// Reads TLS records from r until one ClientHello is complete, without
    /// consuming them. Returns null with a reason when the stream is not a
    /// well-formed TLS ClientHello.
    /// </summary>
    public static TlsClientHello? Read(HttpReader r, out string reason)
    {
        r.Compact();
        var msg = new byte[MaxHelloBytes];
        int msgLen = 0;
        int needed = -1;
        int pos = 0;
        while (true)
        {
            while (r.End - pos < 5)
            {
                if (!r.Fill())
                {
                    reason = "truncated TLS record";
                    return null;
                }
            }
            byte[] buf = r.Buffer;
            if (buf[pos] != 22 || buf[pos + 1] != 3)
            {
                reason = "not a TLS handshake";
                return null;
            }
            int recLen = BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(pos + 3));
            if (recLen == 0 || recLen > (16 << 10) + 256)
            {
                reason = "invalid TLS record length";
                return null;
            }
            while (r.End - pos < 5 + recLen)
            {
                if (!r.Fill())
                {
                    reason = "truncated TLS record";
                    return null;
                }
            }
            buf = r.Buffer;
            if (msgLen + recLen > msg.Length)
            {
                reason = "ClientHello too large";
                return null;
            }
            buf.AsSpan(pos + 5, recLen).CopyTo(msg.AsSpan(msgLen));
            msgLen += recLen;
            pos += 5 + recLen;
            if (needed < 0 && msgLen >= 4)
            {
                if (msg[0] != 1)
                {
                    reason = "first handshake message is not a ClientHello";
                    return null;
                }
                needed = 4 + ((msg[1] << 16) | (msg[2] << 8) | msg[3]);
                if (needed > MaxHelloBytes)
                {
                    reason = "ClientHello too large";
                    return null;
                }
            }
            if (needed >= 0 && msgLen >= needed)
            {
                return Parse(msg.AsSpan(4, needed - 4), out reason);
            }
        }
    }

    /// <summary>Parses the body of a ClientHello message.</summary>
    internal static TlsClientHello? Parse(ReadOnlySpan<byte> b, out string reason)
    {
        reason = "malformed ClientHello";
        var h = new TlsClientHello();
        // legacy_version, random
        if (b.Length < 34)
        {
            return null;
        }
        b = b[34..];
        if (!Skip8(ref b) || !Skip16(ref b) || !Skip8(ref b))
        {
            return null;
        }
        if (b.Length == 0)
        {
            reason = "";
            return h;
        }
        if (b.Length < 2)
        {
            return null;
        }
        int extLen = BinaryPrimitives.ReadUInt16BigEndian(b);
        b = b[2..];
        if (extLen != b.Length)
        {
            return null;
        }
        bool sawSni = false, sawAlpn = false;
        while (b.Length > 0)
        {
            if (b.Length < 4)
            {
                return null;
            }
            int type = BinaryPrimitives.ReadUInt16BigEndian(b);
            int len = BinaryPrimitives.ReadUInt16BigEndian(b[2..]);
            if (b.Length < 4 + len)
            {
                return null;
            }
            ReadOnlySpan<byte> ext = b.Slice(4, len);
            b = b[(4 + len)..];
            if (type == 0)
            {
                if (sawSni)
                {
                    reason = "repeated server_name extension";
                    return null;
                }
                sawSni = true;
                if (ext.Length < 2 || BinaryPrimitives.ReadUInt16BigEndian(ext) != ext.Length - 2)
                {
                    return null;
                }
                ext = ext[2..];
                while (ext.Length > 0)
                {
                    if (ext.Length < 3)
                    {
                        return null;
                    }
                    int nt = ext[0];
                    int nl = BinaryPrimitives.ReadUInt16BigEndian(ext[1..]);
                    if (ext.Length < 3 + nl)
                    {
                        return null;
                    }
                    if (nt == 0)
                    {
                        if (h.ServerName is not null)
                        {
                            reason = "two host names in server_name";
                            return null;
                        }
                        ReadOnlySpan<byte> name = ext.Slice(3, nl);
                        if (name.Length == 0 || name.Length > 253 || !HttpSyntax.IsHostBytes(name) || name.IndexOfAny((byte)':', (byte)'[') >= 0)
                        {
                            reason = "invalid server name";
                            return null;
                        }
                        h.ServerName = Encoding.ASCII.GetString(name);
                    }
                    ext = ext[(3 + nl)..];
                }
            }
            else if (type == 16)
            {
                if (sawAlpn)
                {
                    reason = "repeated ALPN extension";
                    return null;
                }
                sawAlpn = true;
                if (ext.Length < 2 || BinaryPrimitives.ReadUInt16BigEndian(ext) != ext.Length - 2)
                {
                    return null;
                }
                ext = ext[2..];
                while (ext.Length > 0)
                {
                    int pl = ext[0];
                    if (pl == 0 || ext.Length < 1 + pl || h.Alpn.Count == 32)
                    {
                        return null;
                    }
                    h.Alpn.Add(Encoding.Latin1.GetString(ext.Slice(1, pl)));
                    ext = ext[(1 + pl)..];
                }
            }
        }
        reason = "";
        return h;
    }

    private static bool Skip8(ref ReadOnlySpan<byte> b)
    {
        if (b.Length < 1 || b.Length < 1 + b[0])
        {
            return false;
        }
        b = b[(1 + b[0])..];
        return true;
    }

    private static bool Skip16(ref ReadOnlySpan<byte> b)
    {
        if (b.Length < 2)
        {
            return false;
        }
        int n = BinaryPrimitives.ReadUInt16BigEndian(b);
        if (b.Length < 2 + n)
        {
            return false;
        }
        b = b[(2 + n)..];
        return true;
    }
}

/// <summary>A stream that first returns saved bytes, then reads from inner; writes go to inner.</summary>
internal sealed class ReplayStream(byte[] saved, Stream inner) : Stream
{
    private int _pos;

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override void Flush() => inner.Flush();

    public override int Read(byte[] buffer, int offset, int count)
    {
        if (_pos < saved.Length)
        {
            int n = Math.Min(count, saved.Length - _pos);
            saved.AsSpan(_pos, n).CopyTo(buffer.AsSpan(offset));
            _pos += n;
            return n;
        }
        return inner.Read(buffer, offset, count);
    }

    public override int Read(Span<byte> buffer)
    {
        if (_pos < saved.Length)
        {
            int n = Math.Min(buffer.Length, saved.Length - _pos);
            saved.AsSpan(_pos, n).CopyTo(buffer);
            _pos += n;
            return n;
        }
        return inner.Read(buffer);
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        Task.FromResult(Read(buffer, offset, count));

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (_pos < saved.Length)
        {
            return new ValueTask<int>(Read(buffer.Span));
        }
        return inner.ReadAsync(buffer, cancellationToken);
    }

    public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);

    public override void Write(ReadOnlySpan<byte> buffer) => inner.Write(buffer);

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            inner.Dispose();
        }
        base.Dispose(disposing);
    }
}
