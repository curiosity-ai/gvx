// Port of pkg/sentry/socket/unix/io.go: safemem readers and writers over a
// transport endpoint, with the vectored-buffer conversion of
// safemem.FromVecReaderFunc and FromVecWriterFunc.
//
// Array-backed blocks become Memory slices directly; pointer blocks, which
// Go copies with safecopy, go through pooled scratch arrays.

using System.Buffers;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Socket.Unix.Transport;
using SysErr = Gvx.Syserr.Error;
using UnixControlMessages = Gvx.Sentry.Socket.Unix.Transport.ControlMessages;

namespace Gvx.Sentry.Socket.Unix;

/// <summary>Converts block sequences to vectors of managed buffers.</summary>
internal static class VecBlocks
{
    [ThreadStatic]
    private static Memory<byte>[]? t_vec;

    [ThreadStatic]
    private static byte[]?[]? t_scratch;

    [ThreadStatic]
    private static ReadOnlyMemory<byte>[]? t_rovec;

    /// <summary>A thread-local vector of n read-only buffers.</summary>
    public static Span<ReadOnlyMemory<byte>> ReadOnly(int n)
    {
        ReadOnlyMemory<byte>[] v = t_rovec is { } r && r.Length >= n ? r : (t_rovec = new ReadOnlyMemory<byte>[Math.Max(n, 4)]);
        return v.AsSpan(0, n);
    }

    /// <summary>
    /// Fills a thread-local vector with buffers for blocks. Pointer blocks
    /// get pooled scratch arrays, which Return releases.
    /// </summary>
    public static Span<Memory<byte>> Rent(BlockSeq blocks, bool copyIn, out byte[]?[] scratch)
    {
        int n = blocks.NumBlocks();
        Memory<byte>[] vec = t_vec is { } v && v.Length >= n ? v : (t_vec = new Memory<byte>[Math.Max(n, 4)]);
        scratch = t_scratch is { } s && s.Length >= n ? s : (t_scratch = new byte[]?[Math.Max(n, 4)]);
        int i = 0;
        foreach (Block b in blocks)
        {
            if (b.Array is { } arr && !b.NeedSafecopy)
            {
                vec[i] = arr.AsMemory((int)b.Start, b.Len);
                scratch[i] = null;
            }
            else
            {
                byte[] tmp = ArrayPool<byte>.Shared.Rent(b.Len);
                if (copyIn)
                {
                    Block.Copy(Block.FromSafeSlice(tmp, 0, b.Len), b, out _);
                }
                vec[i] = tmp.AsMemory(0, b.Len);
                scratch[i] = tmp;
            }
            i++;
        }
        return vec.AsSpan(0, n);
    }

    /// <summary>Copies the first n bytes received into the pointer blocks, then returns the scratch arrays.</summary>
    public static Errno CopyBackAndReturn(BlockSeq blocks, Span<Memory<byte>> vec, byte[]?[] scratch, long n)
    {
        Errno err = Errno.NOERRNO;
        int i = 0;
        foreach (Block b in blocks)
        {
            if (scratch[i] is { } tmp)
            {
                if (n > 0 && err == Errno.NOERRNO)
                {
                    int c = (int)Math.Min(n, b.Len);
                    err = Block.Copy(b, Block.FromSafeSlice(tmp, 0, c), out _);
                }
                ArrayPool<byte>.Shared.Return(tmp);
                scratch[i] = null;
            }
            n -= b.Len;
            vec[i] = default;
            i++;
        }
        return err;
    }

    /// <summary>Returns the scratch arrays without copying.</summary>
    public static void Return(Span<Memory<byte>> vec, byte[]?[] scratch)
    {
        for (int i = 0; i < vec.Length; i++)
        {
            if (scratch[i] is { } tmp)
            {
                ArrayPool<byte>.Shared.Return(tmp);
                scratch[i] = null;
            }
            vec[i] = default;
        }
    }
}

/// <summary>A safemem writer to a transport endpoint (Go: EndpointWriter). Not thread-safe.</summary>
public sealed class EndpointWriter : IWriter
{
    public IContext Ctx = null!;

    /// <summary>The endpoint to write to.</summary>
    public IEndpoint Endpoint = null!;

    /// <summary>The control messages to send.</summary>
    public UnixControlMessages Control;

    /// <summary>The endpoint to send to, or null.</summary>
    public IBoundEndpoint? To;

    /// <summary>
    /// The NotifyDataReady callback WriteFromBlocks sets; call it after the
    /// copy completes, without memory manager locks.
    /// </summary>
    public Action? Notify;

    public Errno WriteFromBlocks(BlockSeq srcs, out ulong n)
    {
        n = 0;
        if (srcs.IsEmpty)
        {
            return Errno.NOERRNO;
        }
        Span<Memory<byte>> vec = VecBlocks.Rent(srcs, true, out byte[]?[] scratch);
        try
        {
            Span<ReadOnlyMemory<byte>> bufs = VecBlocks.ReadOnly(vec.Length);
            for (int i = 0; i < vec.Length; i++)
            {
                bufs[i] = vec[i];
            }
            SysErr? err = Endpoint.SendMsg(Ctx, bufs, Control, To, out long wn, out Action? notify);
            Notify = notify;
            n = (ulong)wn;
            return err.ToError();
        }
        finally
        {
            VecBlocks.ReadOnly(vec.Length).Clear();
            VecBlocks.Return(vec, scratch);
        }
    }
}

/// <summary>A safemem reader from a transport endpoint (Go: EndpointReader). Not thread-safe.</summary>
public sealed class EndpointReader : IReader
{
    public IContext Ctx = null!;

    /// <summary>The endpoint to read from.</summary>
    public IEndpoint Endpoint = null!;

    /// <summary>Whether credential control messages are requested.</summary>
    public bool Creds;

    /// <summary>The number of SCM_RIGHTS FDs requested.</summary>
    public long NumRights;

    /// <summary>Whether the data stays queued.</summary>
    public bool Peek;

    /// <summary>The size of the message read; for streams, the amount read.</summary>
    public long MsgSize;

    /// <summary>The address read from.</summary>
    public Address From;

    /// <summary>The received control messages.</summary>
    public UnixControlMessages Control;

    /// <summary>Unused rights messages, which must be released before the reader is dropped.</summary>
    public List<IRightsControlMessage>? UnusedRights;

    /// <summary>Whether SCM_RIGHTS FDs were dropped because of NumRights.</summary>
    public bool ControlTrunc;

    /// <summary>The NotifyWriteSpace callback ReadToBlocks sets; call it after the copy completes.</summary>
    public Action? Notify;

    /// <summary>Resets the reader for a new receive.</summary>
    public void Reset(IContext ctx, IEndpoint ep, bool creds, long numRights, bool peek)
    {
        Ctx = ctx;
        Endpoint = ep;
        Creds = creds;
        NumRights = numRights;
        Peek = peek;
        MsgSize = 0;
        From = default;
        Control = default;
        UnusedRights = null;
        ControlTrunc = false;
        Notify = null;
    }

    private void Take(in RecvOutput o)
    {
        MsgSize = o.MsgLen;
        Control = o.Control;
        ControlTrunc = o.ControlTrunc;
        UnusedRights = o.UnusedRights;
        From = o.Source;
    }

    /// <summary>Receives without a destination (Go: Truncate).</summary>
    public Errno Truncate()
    {
        var args = new RecvArgs { Creds = Creds, NumRights = NumRights, Peek = Peek };
        SysErr? err = Endpoint.RecvMsg(Ctx, [], args, out RecvOutput o, out Action? notify);
        Take(o);
        notify?.Invoke();
        return err.ToError();
    }

    public Errno ReadToBlocks(BlockSeq dsts, out ulong n)
    {
        n = 0;
        if (dsts.IsEmpty)
        {
            return Errno.NOERRNO;
        }
        Span<Memory<byte>> vec = VecBlocks.Rent(dsts, false, out byte[]?[] scratch);
        var args = new RecvArgs { Creds = Creds, NumRights = NumRights, Peek = Peek };
        SysErr? err = Endpoint.RecvMsg(Ctx, vec, args, out RecvOutput o, out Action? notify);
        Take(o);
        Notify = notify;
        Errno cerr = VecBlocks.CopyBackAndReturn(dsts, vec, scratch, o.RecvLen);
        n = (ulong)o.RecvLen;
        if (err is not null)
        {
            return err.ToError();
        }
        return cerr;
    }
}
