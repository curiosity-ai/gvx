// Port of pkg/sentry/fsimpl/fuse/request_response.go and request_list.go.

using System.Buffers.Binary;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Kernel.Auth;

namespace Gvx.Sentry.Fsimpl.Fuse;

/// <summary>
/// A variable-length wrapper of FUSEInitOut (Go fuseInitRes). An older
/// server sends a shorter FUSEInitOut.
/// </summary>
internal struct FuseInitRes : IMarshallable
{
    /// <summary>The reply of the FUSE server.</summary>
    public FUSEInitOut InitOut;

    /// <summary>The total length of the reply payload.</summary>
    public uint InitLen;

    /// <summary>Throws: Go panics, fuseInitRes is never marshalled.</summary>
    public readonly Span<byte> MarshalBytes(Span<byte> dst) =>
        throw new NotSupportedException("Unimplemented, fuseInitRes should never be marshalled");

    /// <summary>Reads the fields present in src into InitOut.</summary>
    public ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src)
    {
        // Introduced before FUSE kernel version 7.13.
        InitOut.Major = BinaryPrimitives.ReadUInt32LittleEndian(src);
        src = src[4..];
        InitOut.Minor = BinaryPrimitives.ReadUInt32LittleEndian(src);
        src = src[4..];
        InitOut.MaxReadahead = BinaryPrimitives.ReadUInt32LittleEndian(src);
        src = src[4..];
        InitOut.Flags = BinaryPrimitives.ReadUInt32LittleEndian(src);
        src = src[4..];
        InitOut.MaxBackground = BinaryPrimitives.ReadUInt16LittleEndian(src);
        src = src[2..];
        InitOut.CongestionThreshold = BinaryPrimitives.ReadUInt16LittleEndian(src);
        src = src[2..];
        InitOut.MaxWrite = BinaryPrimitives.ReadUInt32LittleEndian(src);
        src = src[4..];

        // Introduced in FUSE kernel version 7.23.
        if (src.Length >= 4)
        {
            InitOut.TimeGran = BinaryPrimitives.ReadUInt32LittleEndian(src);
            src = src[4..];
        }
        // Introduced in FUSE kernel version 7.28.
        if (src.Length >= 2)
        {
            InitOut.MaxPages = BinaryPrimitives.ReadUInt16LittleEndian(src);
            src = src[2..];
        }
        return src;
    }

    /// <summary>The payload size of the FUSE_INIT reply.</summary>
    public readonly int SizeBytes() => (int)InitLen;
}

/// <summary>A FUSE request that has not been sent to the server yet (Go Request).</summary>
public sealed class Request
{
    // requestEntry: the links of RequestList.
    internal Request? Next;
    internal Request? Prev;

    internal ulong Id;
    internal FUSEHeaderIn Hdr;
    internal byte[] Data = [];

    /// <summary>Whether the request is async.</summary>
    internal bool Async;

    /// <summary>Whether the caller ignores the response.</summary>
    internal bool NoReply;

    /// <summary>
    /// Whether the request reaches the server even if the calling task is
    /// killed before the server read it (Linux FR_FORCE).
    /// </summary>
    internal bool Force;

    // Ordinary requests have even IDs; interrupt IDs are odd.
    internal const ulong ReqIDStep = 2;

    /// <summary>
    /// Creates a FUSE_INTERRUPT request for the request with ID unique (Go
    /// newInterruptRequest). As in Linux, credentials and node ID are zero.
    /// </summary>
    internal static Request NewInterruptRequest(ulong unique)
    {
        var @in = new FUSEInterruptIn { Unique = unique };
        var hdr = new FUSEHeaderIn
        {
            Len = Linux.SizeOfFUSEHeaderIn + (uint)Marshaller.SizeBytes<FUSEInterruptIn>(),
            Opcode = Linux.FUSE_INTERRUPT,
            Unique = unique | Linux.FUSE_INT_REQ_BIT,
        };
        var buf = new byte[hdr.Len];
        Marshaller.MarshalBytes(in @in, Marshaller.MarshalBytes(in hdr, buf));
        return new Request { Id = hdr.Unique, Hdr = hdr, Data = buf };
    }
}

/// <summary>
/// An in-flight request that may not have completed yet (Go
/// futureResponse). The waiter blocks on Ch.
/// </summary>
internal sealed class FutureResponse
{
    public uint Opcode;
    public FuseChan Ch;

    // Hdr is valid when HasHdr is set (Go hdr != nil).
    public FUSEHeaderOut Hdr;
    public bool HasHdr;
    public byte[]? Data;

    /// <summary>The unique ID of the request.</summary>
    public ulong Unique;

    /// <summary>Whether the request is async.</summary>
    public bool Async;

    // The interrupt fields follow Linux's Documentation/filesystems/fuse.rst
    // ("Interrupting filesystem operations"). Connection.Mu protects them.

    /// <summary>Whether the request was transferred to the server.</summary>
    public bool Sent;

    /// <summary>Whether the waiter was interrupted by a signal.</summary>
    public bool Interrupted;

    /// <summary>The queued FUSE_INTERRUPT request, if the server has not read it.</summary>
    public Request? IntrReq;

    /// <summary>Creates a future response to req (Go newFutureResponse).</summary>
    public FutureResponse(Request req)
    {
        Opcode = req.Hdr.Opcode;
        Ch = new FuseChan();
        Unique = req.Id;
        Async = req.Async;
    }

    /// <summary>Creates a Response from the received data (Go getResponse).</summary>
    public Response GetResponse() => new(Opcode, Hdr, Data);
}

/// <summary>A response from the server with its payload (Go Response).</summary>
public sealed class Response
{
    internal readonly uint Opcode;
    internal readonly FUSEHeaderOut Hdr;
    internal readonly byte[]? Data;

    internal Response(uint opcode, FUSEHeaderOut hdr, byte[]? data)
    {
        Opcode = opcode;
        Hdr = hdr;
        Data = data;
    }

    /// <summary>
    /// Returns the error of the call (Go Error). An error that is not a
    /// Linux errno becomes EINVAL.
    /// </summary>
    public Errno Error()
    {
        int errno = Hdr.Error;
        if (errno >= 0)
        {
            return Errno.NOERRNO;
        }
        int sysErrNo = -errno;
        if (!Syserr.IsValid(sysErrNo))
        {
            WarnInvalid(sysErrNo);
            sysErrNo = (int)Errno.EINVAL;
        }
        return (Errno)sysErrNo;
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static void WarnInvalid(int e) =>
        Log.Warningf($"fusefs: invalid response error {e} does not correspond to a Linux error");

    /// <summary>The size of the response without the header (Go DataLen).</summary>
    public uint DataLen() => Hdr.Len - Linux.SizeOfFUSEHeaderOut;

    /// <summary>Unmarshals the payload into a fixed-size struct (Go UnmarshalPayload).</summary>
    internal Errno UnmarshalPayload<T>(out T m) where T : unmanaged
    {
        m = default;
        if (!PayloadFits((uint)Marshaller.SizeBytes<T>()))
        {
            return Errno.EINVAL;
        }
        // The data is empty unless there is a payload.
        if (Data is null)
        {
            return Errno.NOERRNO;
        }
        Marshaller.UnmarshalBytes(out m, Data.AsSpan((int)Linux.SizeOfFUSEHeaderOut));
        return Errno.NOERRNO;
    }

    /// <summary>Unmarshals the payload into a dynamic type (Go UnmarshalPayload).</summary>
    internal Errno UnmarshalPayloadM<T>(ref T m) where T : IMarshallable
    {
        if (!PayloadFits((uint)m.SizeBytes()))
        {
            return Errno.EINVAL;
        }
        if (Data is null)
        {
            return Errno.NOERRNO;
        }
        m.UnmarshalBytes(Data.AsSpan((int)Linux.SizeOfFUSEHeaderOut));
        return Errno.NOERRNO;
    }

    private bool PayloadFits(uint wantDataLen)
    {
        uint haveDataLen = Hdr.Len - Linux.SizeOfFUSEHeaderOut;
        if (haveDataLen < wantDataLen)
        {
            WarnSmall(wantDataLen, haveDataLen);
            return false;
        }
        return true;
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static void WarnSmall(uint want, uint have) =>
        Log.Warningf($"fusefs: Payload too small. Minimum data length required: {want}, but got data length {have}");

    /// <summary>The payload after the header, or empty if there is none.</summary>
    internal ReadOnlySpan<byte> Payload() =>
        Data is null || Data.Length <= (int)Linux.SizeOfFUSEHeaderOut ? default : Data.AsSpan((int)Linux.SizeOfFUSEHeaderOut);

    /// <summary>Whether the data holds more than the header (Go len(res.data) > res.hdr.SizeBytes()).</summary>
    internal bool HasPayload() => Data is not null && Data.Length > (int)Linux.SizeOfFUSEHeaderOut;
}

/// <summary>An intrusive list of requests (Go requestList).</summary>
internal struct RequestList
{
    private Request? _head;
    private Request? _tail;

    public readonly bool Empty() => _head is null;

    public readonly Request? Front() => _head;

    public readonly Request? Back() => _tail;

    public void PushBack(Request e)
    {
        e.Next = null;
        e.Prev = _tail;
        if (_tail is not null)
        {
            _tail.Next = e;
        }
        else
        {
            _head = e;
        }
        _tail = e;
    }

    public void Remove(Request e)
    {
        Request? prev = e.Prev;
        Request? next = e.Next;
        if (prev is not null)
        {
            prev.Next = next;
        }
        else if (ReferenceEquals(_head, e))
        {
            _head = next;
        }
        if (next is not null)
        {
            next.Prev = prev;
        }
        else if (ReferenceEquals(_tail, e))
        {
            _tail = prev;
        }
        e.Next = null;
        e.Prev = null;
    }
}

internal sealed partial class Connection
{
    /// <summary>Creates a request with a fixed-size payload (Go NewRequest).</summary>
    internal Request NewRequest<T>(Credentials creds, uint pid, ulong ino, uint opcode, in T payload) where T : unmanaged
    {
        uint size = (uint)Marshaller.SizeBytes<T>();
        Request r = NewRequestHeader(creds, pid, ino, opcode, size);
        Marshaller.MarshalBytes(in payload, r.Data.AsSpan((int)Linux.SizeOfFUSEHeaderIn));
        return r;
    }

    /// <summary>Creates a request with a variable-size payload (Go NewRequest).</summary>
    internal Request NewRequestM<T>(Credentials creds, uint pid, ulong ino, uint opcode, in T payload) where T : struct, IMarshallable
    {
        uint size = (uint)payload.SizeBytes();
        Request r = NewRequestHeader(creds, pid, ino, opcode, size);
        payload.MarshalBytes(r.Data.AsSpan((int)Linux.SizeOfFUSEHeaderIn));
        return r;
    }

    private Request NewRequestHeader(Credentials creds, uint pid, ulong ino, uint opcode, uint payloadSize)
    {
        ulong id;
        lock (Mu)
        {
            NextOpID += Request.ReqIDStep;
            id = NextOpID;
        }
        var hdr = new FUSEHeaderIn
        {
            Len = Linux.SizeOfFUSEHeaderIn + payloadSize,
            Opcode = opcode,
            Unique = id,
            NodeID = ino,
            UID = creds.FilesystemKUID.Value,
            GID = creds.FilesystemKGID.Value,
            PID = pid,
        };
        var buf = new byte[hdr.Len];
        Marshaller.MarshalBytes(in hdr, buf);
        return new Request { Id = id, Hdr = hdr, Data = buf };
    }
}
