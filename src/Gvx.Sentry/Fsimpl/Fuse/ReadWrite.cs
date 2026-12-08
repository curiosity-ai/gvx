// Port of pkg/sentry/fsimpl/fuse/read_write.go.

using System.Buffers;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Usermem;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;

namespace Gvx.Sentry.Fsimpl.Fuse;

/// <summary>
/// The payloads of the FUSE_READ replies of one read (Go [][]byte). Each
/// entry is a response buffer; its payload follows the header. Usually
/// there is one.
/// </summary>
internal struct ReadPages
{
    private byte[]? _first;
    private List<byte[]>? _more;

    /// <summary>The number of payloads.</summary>
    public int Count;

    /// <summary>The payload of entry i.</summary>
    public readonly ReadOnlySpan<byte> this[int i] =>
        (i == 0 ? _first! : _more![i - 1]).AsSpan((int)Linux.SizeOfFUSEHeaderOut);

    public void Add(byte[] data)
    {
        if (Count == 0)
        {
            _first = data;
        }
        else
        {
            (_more ??= []).Add(data);
        }
        Count++;
    }

    /// <summary>Drops the payloads.</summary>
    public void Clear()
    {
        _first = null;
        _more = null;
        Count = 0;
    }
}

internal sealed partial class FuseFilesystem
{
    /// <summary>
    /// Reads size bytes at off with FUSE_READ requests of whole pages, as
    /// many as maxRead and maxPages allow (Go ReadInPages). Returns EOF if
    /// nothing was read.
    /// </summary>
    internal Errno ReadInPages(IContext ctx, RegularFileFD fd, ulong off, uint size, out ReadPages outs, out uint sizeRead)
    {
        outs = default;
        sizeRead = 0;
        ulong attributeVersion = Conn.AttributeVersion.Load();

        // Round up to a multiple of the page size.
        ulong readSize = HostArch.PageRoundUp((ulong)size, out _);

        // One request is bounded by maxRead and maxPages.
        uint maxPages = Conn.MaxRead >> HostArch.PageShift;
        if (maxPages > Conn.MaxPages)
        {
            maxPages = Conn.MaxPages;
        }

        // Always request whole pages.
        uint pagesRead = 0;
        uint pagesToRead = (uint)(readSize >> HostArch.PageShift);

        var @in = new FUSEReadIn
        {
            Fh = fd.Fh,
            LockOwner = 0,
            ReadFlags = 0,
            Flags = fd.StatusFlags(),
        };

        FuseInode inode = fd.Inode();
        // The loop runs more than once only for reads larger than maxPages or maxRead.
        while (pagesRead < pagesToRead)
        {
            uint pagesCanRead = pagesToRead - pagesRead;
            if (pagesCanRead > maxPages)
            {
                pagesCanRead = maxPages;
            }

            @in.Offset = off + ((ulong)pagesRead << HostArch.PageShift);
            @in.Size = pagesCanRead << HostArch.PageShift;

            Request req = Conn.NewRequest(AuthPkg.CredentialsFromContext(ctx), FuseInode.PidFromContext(ctx), inode.NodeID, Linux.FUSE_READ, in @in);
            Errno err = Conn.Call(ctx, req, out Response? res);
            if (err != Errno.NOERRNO)
            {
                outs.Clear();
                sizeRead = 0;
                return err;
            }
            err = res!.Error();
            if (err != Errno.NOERRNO)
            {
                outs.Clear();
                sizeRead = 0;
                return err;
            }

            // A reply without payload is EOF; one too short for the header
            // cannot be told apart, so it is EOF too.
            if (!res.HasPayload())
            {
                break;
            }

            // Keep the reply buffer to avoid a copy.
            outs.Add(res.Data!);
            sizeRead += (uint)(res.Data!.Length - (int)Linux.SizeOfFUSEHeaderOut);
            pagesRead += pagesCanRead;
        }

        ReadCallback(inode, off, size, sizeRead, attributeVersion);

        // Nothing returned: off is at or past EOF.
        if (outs.Count == 0)
        {
            return GoErr.EOF;
        }
        return Errno.NOERRNO;
    }

    /// <summary>Updates atime, and the size after a short read (Go ReadCallback). The inode's AttrMu is held.</summary>
    internal void ReadCallback(FuseInode i, ulong off, uint size, uint sizeRead, ulong attributeVersion)
    {
        i.TouchAtime();
        // Reached EOF.
        if (sizeRead < size)
        {
            ulong newSize = off + sizeRead;
            lock (Conn.Mu)
            {
                if (attributeVersion == i.AttrVersion.Load() && newSize < i.Size.Load())
                {
                    i.AttrVersion.Store(i.Fs.Conn.AttributeVersion.Add(1));
                    i.Size.Store(newSize);
                }
            }
        }
    }

    /// <summary>
    /// Writes src at offset with FUSE_WRITE requests bounded by maxWrite,
    /// maxPages, and, without big writes, one page (Go Write). Returns the
    /// bytes written and the new offset.
    /// </summary>
    internal Errno Write(IContext ctx, RegularFileFD fd, long offset, IOSequence src, out long n, out long newOffset)
    {
        n = 0;
        newOffset = offset;
        uint maxWrite = (uint)Conn.MaxPages << HostArch.PageShift;
        if (maxWrite > Conn.MaxWrite)
        {
            maxWrite = Conn.MaxWrite;
        }
        uint pageSize = (uint)HostArch.PageSize;
        if (!Conn.BigWrites && maxWrite > pageSize)
        {
            maxWrite = pageSize;
        }

        var hdr = new FUSEWriteIn
        {
            Fh = fd.Fh,
            LockOwner = 0,
            WriteFlags = 0,
            Flags = fd.StatusFlags(),
        };

        long toWrite = src.NumBytes;
        FuseInode inode = fd.Inode();

        // One buffer serves every request: the request copies the payload
        // when it is marshalled, and the call is synchronous.
        int bufLen = (int)Math.Min(maxWrite, toWrite);
        byte[] buf = ArrayPool<byte>.Shared.Rent(bufLen);
        try
        {
            while (n < toWrite)
            {
                uint writeSize = (uint)Math.Min(toWrite - n, maxWrite);
                Span<byte> data = buf.AsSpan(0, (int)writeSize);
                // Write the bytes that CopyIn moved: a partial copy reports
                // the count, not the fault.
                Errno cpErr = src.CopyIn(ctx, data, out int cp);
                if (cp == 0)
                {
                    if (n == 0)
                    {
                        return cpErr;
                    }
                    break;
                }

                hdr.Offset = (ulong)newOffset;
                hdr.Size = (uint)cp;
                Request req = Conn.NewWriteRequest(AuthPkg.CredentialsFromContext(ctx), FuseInode.PidFromContext(ctx), inode.NodeID, in hdr, data[..cp]);
                Errno err = Conn.Call(ctx, req, out Response? res);
                if (err == Errno.NOERRNO)
                {
                    err = res!.Error();
                }
                FUSEWriteOut @out = default;
                if (err == Errno.NOERRNO)
                {
                    err = res!.UnmarshalPayload(out @out);
                }
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                // Writing more than requested is EIO.
                if (@out.Size > (uint)cp)
                {
                    return Errno.EIO;
                }

                n += @out.Size;
                newOffset += @out.Size;
                src = src.DropFirst(@out.Size);

                // Stop after a fault or a short write; neither is an error here.
                if (cpErr != Errno.NOERRNO || @out.Size != writeSize)
                {
                    break;
                }
            }
            return Errno.NOERRNO;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }
}

internal sealed partial class Connection
{
    /// <summary>Creates a FUSE_WRITE request: the FUSEWriteIn header, then data (Go NewRequest of FUSEWritePayloadIn).</summary>
    internal Request NewWriteRequest(Kernel.Auth.Credentials creds, uint pid, ulong ino, in FUSEWriteIn hdr, ReadOnlySpan<byte> data)
    {
        int hsize = Marshalling.Marshaller.SizeBytes<FUSEWriteIn>();
        Request r = NewRequestHeader(creds, pid, ino, Linux.FUSE_WRITE, (uint)(hsize + data.Length));
        Span<byte> dst = r.Data.AsSpan((int)Linux.SizeOfFUSEHeaderIn);
        Marshalling.Marshaller.MarshalBytes(in hdr, dst);
        data.CopyTo(dst[hsize..]);
        return r;
    }
}
