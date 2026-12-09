// Port of pkg/sentry/socket/control/control.go: internal representations of
// socket control messages (SCM_RIGHTS, SCM_CREDENTIALS, and IP messages).
//
// Go appends to a slice with spare capacity. The port passes the whole
// buffer (its length is Go's cap) and the used length, and returns the new
// length.

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.Vfs;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using KTask = Gvx.Sentry.Kernel.Task;
using SocketControlMessages = Gvx.Sentry.Socket.ControlMessages;
using UnixControlMessages = Gvx.Sentry.Socket.Unix.Transport.ControlMessages;

namespace Gvx.Sentry.Socket.Control;

/// <summary>An SCM_CREDENTIALS control message (Go: SCMCredentials).</summary>
public interface ISCMCredentials : ICredentialsControlMessage
{
    /// <summary>The sender's pid, uid, and gid as seen from t's namespaces.</summary>
    (ThreadID Pid, UID Uid, GID Gid) Credentials(KTask t);
}

/// <summary>An SCM_RIGHTS control message (Go: SCMRights).</summary>
public interface ISCMRights : IRightsControlMessage
{
    /// <summary>
    /// Returns up to max files and consumes them; the caller owns their
    /// references. Later calls return the next files.
    /// </summary>
    FileDescription[] Files(IContext ctx, long max, out bool truncated);
}

/// <summary>An SCM_CREDENTIALS control message (Go: scmCredentials).</summary>
internal sealed partial class ScmCredentials(Dictionary<PIDNamespace, ThreadID> pids, KUID kuid, KGID kgid) : ISCMCredentials
{
    // The peer's PID in every PID namespace in which it is visible.
    private readonly Dictionary<PIDNamespace, ThreadID> _pids = pids;
    private readonly KUID _kuid = kuid;
    private readonly KGID _kgid = kgid;

    public bool Equals(ICredentialsControlMessage other)
    {
        if (other is not ScmCredentials oc || _kuid != oc._kuid || _kgid != oc._kgid || _pids.Count != oc._pids.Count)
        {
            return false;
        }
        foreach (var (ns, id) in _pids)
        {
            if (!oc._pids.TryGetValue(ns, out ThreadID oid) || oid != id)
            {
                return false;
            }
        }
        return true;
    }

    public (ThreadID Pid, UID Uid, GID Gid) Credentials(KTask t)
    {
        // The peer's IDs are translated into the receiver's namespaces; a
        // peer invisible in the receiver's PID namespace has pid 0.
        _pids.TryGetValue(t.PIDNamespace(), out ThreadID pid);
        UID uid = _kuid.In(t.UserNamespace()).OrOverflow();
        GID gid = _kgid.In(t.UserNamespace()).OrOverflow();
        return (pid, uid, gid);
    }
}

/// <summary>
/// The files of an SCM_RIGHTS message (Go: RightsFiles). Each holds a
/// reference, released when an FD is made or by Release.
/// </summary>
public sealed partial class RightsFiles(List<FileDescription> files) : ISCMRights
{
    private List<FileDescription> _files = files;

    // The capacity of Go's slice: the length of the backing array that the
    // slice reaches. Checkpoints save it.
    private int _cap = files.Count;

    /// <summary>The files still held.</summary>
    public int Count => _files.Count;

    public FileDescription[] Files(IContext ctx, long max, out bool truncated)
    {
        int l = _files.Count;
        long n = max;
        truncated = false;
        if (n > l)
        {
            n = l;
        }
        else if (n < l)
        {
            truncated = true;
        }
        FileDescription[] rf = [.. _files.GetRange(0, (int)n)];
        _files.RemoveRange(0, (int)n);
        _cap -= (int)n;
        return rf;
    }

    public IRightsControlMessage Clone()
    {
        var nfs = new List<FileDescription>(_files);
        foreach (FileDescription nf in nfs)
        {
            nf.IncRef();
        }
        // Go: append(RightsFiles(nil), *fs...), which rounds the capacity
        // up to a malloc size class.
        return new RightsFiles(nfs) { _cap = GoAppendCap(nfs.Count) };
    }

    // Go's malloc size classes (runtime/sizeclasses.go).
    private static readonly int[] s_sizeClasses =
    [
        8, 16, 24, 32, 48, 64, 80, 96, 112, 128, 144, 160, 176, 192, 208, 224, 240, 256, 288, 320, 352, 384, 416, 448, 480, 512,
        576, 640, 704, 768, 896, 1024, 1152, 1280, 1408, 1536, 1792, 2048, 2304, 2688, 3072, 3200, 3456, 4096, 4864, 5376, 6144,
        6528, 6784, 6912, 8192, 9472, 9728, 10240, 10880, 12288, 13568, 14336, 16384, 18432, 19072, 20480, 21760, 24576, 27264,
        28672, 32768,
    ];

    // The capacity of append(nil, n pointers...): runtime.growslice rounds
    // the size up with roundupsize, which adds a malloc header to pointer
    // objects above 512 bytes.
    private static int GoAppendCap(int n)
    {
        if (n == 0)
        {
            return 0;
        }
        int size = n * 8;
        int req = size > 512 ? size + 8 : size;
        if (req <= 32768)
        {
            foreach (int c in s_sizeClasses)
            {
                if (c >= req)
                {
                    return (c - (req - size)) / 8;
                }
            }
        }
        return ((size + 8191) & ~8191) / 8;
    }

    public IRightsControlMessage TransferRights()
    {
        var nfs = _files;
        int cap = _cap;
        _files = [];
        _cap = 0;
        return new RightsFiles(nfs) { _cap = cap };
    }

    public void Release(IContext ctx)
    {
        foreach (FileDescription f in _files)
        {
            f.DecRef(ctx);
        }
        _files = [];
        _cap = 0;
    }
}

/// <summary>Package-level functions of pkg/sentry/socket/control.</summary>
public static class Control
{
    /// <summary>Creates an SCM_CREDENTIALS message from cred (Go: NewSCMCredentials).</summary>
    public static Errno NewSCMCredentials(KTask t, ControlMessageCredentials cred, out ISCMCredentials? creds)
    {
        creds = null;
        Credentials tcred = t.Credentials();
        Errno err = tcred.UseUID(new UID(cred.UID), out KUID kuid);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = tcred.UseGID(new GID(cred.GID), out KGID kgid);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (new ThreadID(cred.PID) != t.ThreadGroup().ID() && !t.HasCapabilityIn(Linux.CAP_SYS_ADMIN, t.PIDNamespace().UserNamespace()))
        {
            return Errno.EPERM;
        }
        var namespacedIDs = t.PIDNamespace().PIDNamespacedIDs(new ThreadID(cred.PID));
        if (namespacedIDs is null)
        {
            return Errno.ESRCH;
        }
        creds = new ScmCredentials(namespacedIDs, kuid, kgid);
        return Errno.NOERRNO;
    }

    private static int PutUint64(Span<byte> buf, int len, ulong n)
    {
        BinaryPrimitives.WriteUInt64LittleEndian(buf.Slice(len, 8), n);
        return len + 8;
    }

    private static int PutUint32(Span<byte> buf, int len, uint n)
    {
        BinaryPrimitives.WriteUInt32LittleEndian(buf.Slice(len, 4), n);
        return len + 4;
    }

    private static int AlignDown(int v, int a) => v - v % a;

    private static int AlignUp(int v, ulong a) => (int)(((ulong)v + a - 1) & ~(a - 1));

    /// <summary>
    /// Writes a control message header and as much data as fits into the
    /// unused capacity of buf (Go: putCmsg).
    /// </summary>
    private static int PutCmsg(Span<byte> buf, int len, ref long flags, uint msgType, ulong align, ReadOnlySpan<int> data)
    {
        int cap = buf.Length;
        int space = AlignDown(cap - len, 4);
        // align is at least 4 and each datum is 4 bytes, so writing only
        // whole data words within the aligned-down space is correct.
        if (space < Linux.SizeOfControlMessageHeader)
        {
            flags |= Linux.MSG_CTRUNC;
            return len;
        }
        int length = 4 * data.Length + Linux.SizeOfControlMessageHeader;
        if (length > space)
        {
            length = space;
        }
        len = PutUint64(buf, len, (ulong)length);
        len = PutUint32(buf, len, Linux.SOL_SOCKET);
        len = PutUint32(buf, len, msgType);
        foreach (int d in data)
        {
            if (len + 4 > cap)
            {
                flags |= Linux.MSG_CTRUNC;
                break;
            }
            len = PutUint32(buf, len, (uint)d);
        }
        return AlignSlice(buf, len, align);
    }

    private static int PutCmsgStruct(Span<byte> buf, int len, uint msgLevel, uint msgType, ulong align, IMarshallable data)
    {
        int cap = buf.Length;
        if (cap - len < Linux.SizeOfControlMessageHeader)
        {
            return len;
        }
        int ob = len;
        len = PutUint64(buf, len, (ulong)Linux.SizeOfControlMessageHeader);
        len = PutUint32(buf, len, msgLevel);
        len = PutUint32(buf, len, msgType);
        int hdrLen = len;
        int size = data.SizeBytes();
        // If the data does not fit, Go's append grows the slice and the
        // header alone is returned.
        if (len + size > cap)
        {
            return hdrLen;
        }
        data.MarshalBytes(buf.Slice(len, size));
        len += size;
        // Update the control message length to include the data.
        PutUint64(buf, ob, (ulong)(len - ob));
        return AlignSlice(buf, len, align);
    }

    private sealed class Fixed<T>(T v) : IMarshallable where T : unmanaged
    {
        private T _v = v;

        public int SizeBytes() => Marshaller.SizeBytes<T>();

        public Span<byte> MarshalBytes(Span<byte> dst) => Marshaller.MarshalBytes(_v, dst);

        public ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src) => Marshaller.UnmarshalBytes(out _v, src);
    }

    /// <summary>Extends len up to cap to align it; leaves it when there is no room (Go: alignSlice).</summary>
    private static int AlignSlice(Span<byte> buf, int len, ulong align)
    {
        int aligned = AlignUp(len, align);
        if (aligned > buf.Length)
        {
            // Linux allows unaligned data if there is no room for alignment.
            return len;
        }
        return aligned;
    }

    /// <summary>Packs the credentials of creds (or defaults) into buf (Go: PackCredentials).</summary>
    public static int PackCredentials(KTask t, ISCMCredentials? creds, Span<byte> buf, int len, ref long flags)
    {
        ulong align = t.Arch().Width();
        ThreadID pid = 0;
        UID uid = new(AuthPkg.NobodyKUID.Value);
        GID gid = new(AuthPkg.NobodyKGID.Value);
        if (creds is not null)
        {
            (pid, uid, gid) = creds.Credentials(t);
        }
        ReadOnlySpan<int> c = [pid.Value, (int)uid.Value, (int)gid.Value];
        return PutCmsg(buf, len, ref flags, Linux.SCM_CREDENTIALS, align, c);
    }

    /// <summary>Packs an SO_TIMESTAMP control message.</summary>
    public static int PackTimestamp(KTask t, DateTime timestamp, Span<byte> buf, int len)
    {
        long ns = (timestamp - DateTime.UnixEpoch).Ticks * 100;
        Timeval tv = Linux.NsecToTimeval(ns);
        return PutCmsgStruct(buf, len, Linux.SOL_SOCKET, Linux.SO_TIMESTAMP, t.Arch().Width(), new Fixed<Timeval>(tv));
    }

    /// <summary>Packs a TCP_INQ control message.</summary>
    public static int PackInq(KTask t, int inq, Span<byte> buf, int len) =>
        PutCmsgStruct(buf, len, Linux.SOL_TCP, Linux.TCP_INQ, t.Arch().Width(), new Fixed<int>(inq));

    /// <summary>Packs an IP_TOS control message.</summary>
    public static int PackTOS(KTask t, byte tos, Span<byte> buf, int len) =>
        PutCmsgStruct(buf, len, Linux.SOL_IP, Linux.IP_TOS, t.Arch().Width(), new Fixed<byte>(tos));

    /// <summary>Packs an IPV6_TCLASS control message.</summary>
    public static int PackTClass(KTask t, uint tClass, Span<byte> buf, int len) =>
        PutCmsgStruct(buf, len, Linux.SOL_IPV6, Linux.IPV6_TCLASS, t.Arch().Width(), new Fixed<uint>(tClass));

    /// <summary>Packs an IP_TTL control message.</summary>
    public static int PackTTL(KTask t, uint ttl, Span<byte> buf, int len) =>
        PutCmsgStruct(buf, len, Linux.SOL_IP, Linux.IP_TTL, t.Arch().Width(), new Fixed<uint>(ttl));

    /// <summary>Packs an IPV6_HOPLIMIT control message.</summary>
    public static int PackHopLimit(KTask t, uint hoplimit, Span<byte> buf, int len) =>
        PutCmsgStruct(buf, len, Linux.SOL_IPV6, Linux.IPV6_HOPLIMIT, t.Arch().Width(), new Fixed<uint>(hoplimit));

    /// <summary>Packs an IP_PKTINFO control message.</summary>
    public static int PackIPPacketInfo(KTask t, in ControlMessageIPPacketInfo packetInfo, Span<byte> buf, int len) =>
        PutCmsgStruct(buf, len, Linux.SOL_IP, Linux.IP_PKTINFO, t.Arch().Width(), new Fixed<ControlMessageIPPacketInfo>(packetInfo));

    /// <summary>Packs an IPV6_PKTINFO control message.</summary>
    public static int PackIPv6PacketInfo(KTask t, in ControlMessageIPv6PacketInfo packetInfo, Span<byte> buf, int len) =>
        PutCmsgStruct(buf, len, Linux.SOL_IPV6, Linux.IPV6_PKTINFO, t.Arch().Width(), new Fixed<ControlMessageIPv6PacketInfo>(packetInfo));

    /// <summary>Packs an IP_RECVORIGDSTADDR or IPV6_RECVORIGDSTADDR control message.</summary>
    public static int PackOriginalDstAddress(KTask t, ISockAddr originalDstAddress, Span<byte> buf, int len)
    {
        (uint level, uint optType) = originalDstAddress switch
        {
            SockAddrInet => ((uint)Linux.SOL_IP, (uint)Linux.IP_RECVORIGDSTADDR),
            SockAddrInet6 => ((uint)Linux.SOL_IPV6, (uint)Linux.IPV6_RECVORIGDSTADDR),
            _ => throw new InvalidOperationException("invalid address type, must be an IP address for IP_RECVORIGINALDSTADDR cmsg"),
        };
        return PutCmsgStruct(buf, len, level, optType, t.Arch().Width(), originalDstAddress);
    }

    /// <summary>Packs an IP*_RECVERR control message.</summary>
    public static int PackSockExtendedErr(KTask t, ISockErrCMsg sockErr, Span<byte> buf, int len) =>
        PutCmsgStruct(buf, len, sockErr.Level(), sockErr.Type(), t.Arch().Width(), sockErr);

    /// <summary>
    /// Packs the IP control messages into buf, skipping Unix ones. Messages
    /// that do not fit are truncated.
    /// </summary>
    public static int PackControlMessages(KTask t, in SocketControlMessages cmsgs, Span<byte> buf, int len)
    {
        ref readonly IPControlMessages ip = ref cmsgs.IP;
        if (ip.HasTimestamp)
        {
            len = PackTimestamp(t, ip.Timestamp, buf, len);
        }
        if (ip.HasInq)
        {
            // In Linux, TCP_CM_INQ is added after SO_TIMESTAMP.
            len = PackInq(t, ip.Inq, buf, len);
        }
        if (ip.HasTOS)
        {
            len = PackTOS(t, ip.TOS, buf, len);
        }
        if (ip.HasTTL)
        {
            len = PackTTL(t, ip.TTL, buf, len);
        }
        if (ip.HasTClass)
        {
            len = PackTClass(t, ip.TClass, buf, len);
        }
        if (ip.HasHopLimit)
        {
            len = PackHopLimit(t, ip.HopLimit, buf, len);
        }
        if (ip.HasIPPacketInfo)
        {
            len = PackIPPacketInfo(t, ip.PacketInfo, buf, len);
        }
        if (ip.HasIPv6PacketInfo)
        {
            len = PackIPv6PacketInfo(t, ip.IPv6PacketInfo, buf, len);
        }
        if (ip.OriginalDstAddress is not null)
        {
            len = PackOriginalDstAddress(t, ip.OriginalDstAddress, buf, len);
        }
        if (ip.SockErr is not null)
        {
            len = PackSockExtendedErr(t, ip.SockErr, buf, len);
        }
        return len;
    }

    // CMSG_SPACE in Linux.
    private static int CmsgSpace(KTask t, int dataLen) => Linux.SizeOfControlMessageHeader + AlignUp(dataLen, t.Arch().Width());

    /// <summary>Returns the bytes needed for the control messages in cmsgs.</summary>
    public static int CmsgsSpace(KTask t, in SocketControlMessages cmsgs)
    {
        int space = 0;
        ref readonly IPControlMessages ip = ref cmsgs.IP;
        if (ip.HasTimestamp)
        {
            space += CmsgSpace(t, Linux.SizeOfTimeval);
        }
        if (ip.HasInq)
        {
            space += CmsgSpace(t, Linux.SizeOfControlMessageInq);
        }
        if (ip.HasTOS)
        {
            space += CmsgSpace(t, Linux.SizeOfControlMessageTOS);
        }
        if (ip.HasTTL)
        {
            space += CmsgSpace(t, Linux.SizeOfControlMessageTTL);
        }
        if (ip.HasTClass)
        {
            space += CmsgSpace(t, Linux.SizeOfControlMessageTClass);
        }
        if (ip.HasHopLimit)
        {
            space += CmsgSpace(t, Linux.SizeOfControlMessageHopLimit);
        }
        if (ip.HasIPPacketInfo)
        {
            space += CmsgSpace(t, Linux.SizeOfControlMessageIPPacketInfo);
        }
        if (ip.HasIPv6PacketInfo)
        {
            space += CmsgSpace(t, Linux.SizeOfControlMessageIPv6PacketInfo);
        }
        if (ip.OriginalDstAddress is not null)
        {
            space += CmsgSpace(t, ip.OriginalDstAddress.SizeBytes());
        }
        if (ip.SockErr is not null)
        {
            space += CmsgSpace(t, ip.SockErr.SizeBytes());
        }
        return space;
    }

    /// <summary>
    /// Parses raw control messages for sending into portable objects (Go:
    /// Parse). socketOrEndpoint decides whether default credentials apply.
    /// </summary>
    public static Errno Parse(KTask t, object? socketOrEndpoint, ReadOnlySpan<byte> buf, ulong width, out SocketControlMessages cmsgs)
    {
        cmsgs = default;
        List<int>? fds = null;
        while (buf.Length > 0)
        {
            if (Linux.SizeOfControlMessageHeader > buf.Length)
            {
                return Errno.EINVAL;
            }
            var h = MemoryMarshal.Read<ControlMessageHeader>(buf);
            buf = buf[Linux.SizeOfControlMessageHeader..];
            if (h.Length < (ulong)Linux.SizeOfControlMessageHeader)
            {
                cmsgs = default;
                return Errno.EINVAL;
            }
            long length = (long)h.Length - Linux.SizeOfControlMessageHeader;
            if (length < 0 || length > buf.Length)
            {
                cmsgs = default;
                return Errno.EINVAL;
            }
            int ilen = (int)length;
            Errno err = ParseOne(t, h, buf, ilen, ref cmsgs, ref fds);
            if (err != Errno.NOERRNO)
            {
                cmsgs = default;
                return err;
            }
            int shift = AlignUp(ilen, width);
            buf = shift > buf.Length ? [] : buf[shift..];
        }
        cmsgs.Unix.Credentials ??= MakeCreds(t, socketOrEndpoint);
        if (fds is { Count: > 0 })
        {
            Errno err = NewSCMRights(t, fds, out ISCMRights? rights);
            if (err != Errno.NOERRNO)
            {
                cmsgs = default;
                return err;
            }
            cmsgs.Unix.Rights = rights;
        }
        return Errno.NOERRNO;
    }

    private static Errno ParseOne(KTask t, in ControlMessageHeader h, ReadOnlySpan<byte> buf, int length, ref SocketControlMessages cmsgs, ref List<int>? fds)
    {
        switch (h.Level)
        {
            case Linux.SOL_SOCKET:
                switch (h.Type)
                {
                    case Linux.SCM_RIGHTS:
                    {
                        int rightsSize = AlignDown(length, Linux.SizeOfControlMessageRight);
                        int numRights = rightsSize / Linux.SizeOfControlMessageRight;
                        fds ??= [];
                        if (fds.Count + numRights > Linux.SCM_MAX_FD)
                        {
                            return Errno.EINVAL;
                        }
                        for (int i = 0; i < numRights; i++)
                        {
                            fds.Add(BinaryPrimitives.ReadInt32LittleEndian(buf[(4 * i)..]));
                        }
                        return Errno.NOERRNO;
                    }
                    case Linux.SCM_CREDENTIALS:
                    {
                        if (length < Linux.SizeOfControlMessageCredentials)
                        {
                            return Errno.EINVAL;
                        }
                        var creds = MemoryMarshal.Read<ControlMessageCredentials>(buf);
                        Errno err = NewSCMCredentials(t, creds, out ISCMCredentials? scmCreds);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        cmsgs.Unix.Credentials = scmCreds;
                        return Errno.NOERRNO;
                    }
                    case Linux.SO_TIMESTAMP:
                    {
                        if (length < Linux.SizeOfTimeval)
                        {
                            return Errno.EINVAL;
                        }
                        var ts = MemoryMarshal.Read<Timeval>(buf);
                        cmsgs.IP.Timestamp = DateTime.UnixEpoch.AddTicks((ts.Sec * 1_000_000_000L + ts.Usec * 1000) / 100);
                        cmsgs.IP.HasTimestamp = true;
                        return Errno.NOERRNO;
                    }
                    default:
                        // Unknown message type.
                        return Errno.EINVAL;
                }
            case Linux.SOL_IP:
                switch (h.Type)
                {
                    case Linux.IP_TOS:
                        if (length < Linux.SizeOfControlMessageTOS)
                        {
                            return Errno.EINVAL;
                        }
                        cmsgs.IP.HasTOS = true;
                        cmsgs.IP.TOS = buf[0];
                        return Errno.NOERRNO;
                    case Linux.IP_TTL:
                    {
                        if (length < Linux.SizeOfControlMessageTTL)
                        {
                            return Errno.EINVAL;
                        }
                        uint ttl = BinaryPrimitives.ReadUInt32LittleEndian(buf);
                        if (ttl == 0 || ttl > byte.MaxValue)
                        {
                            return Errno.EINVAL;
                        }
                        cmsgs.IP.TTL = ttl;
                        cmsgs.IP.HasTTL = true;
                        return Errno.NOERRNO;
                    }
                    case Linux.IP_PKTINFO:
                        if (length < Linux.SizeOfControlMessageIPPacketInfo)
                        {
                            return Errno.EINVAL;
                        }
                        cmsgs.IP.HasIPPacketInfo = true;
                        cmsgs.IP.PacketInfo = MemoryMarshal.Read<ControlMessageIPPacketInfo>(buf);
                        return Errno.NOERRNO;
                    case Linux.IP_RECVORIGDSTADDR:
                        if (length < Socket.SockAddrInetSize)
                        {
                            return Errno.EINVAL;
                        }
                        cmsgs.IP.OriginalDstAddress = MemoryMarshal.Read<SockAddrInet>(buf);
                        return Errno.NOERRNO;
                    case Linux.IP_RECVERR:
                        if (length < Marshaller.SizeBytes<SockErrCMsgIPv4>())
                        {
                            return Errno.EINVAL;
                        }
                        cmsgs.IP.SockErr = MemoryMarshal.Read<SockErrCMsgIPv4>(buf);
                        return Errno.NOERRNO;
                    default:
                        return Errno.EINVAL;
                }
            case Linux.SOL_IPV6:
                switch (h.Type)
                {
                    case Linux.IPV6_TCLASS:
                        if (length < Linux.SizeOfControlMessageTClass)
                        {
                            return Errno.EINVAL;
                        }
                        cmsgs.IP.HasTClass = true;
                        cmsgs.IP.TClass = BinaryPrimitives.ReadUInt32LittleEndian(buf);
                        return Errno.NOERRNO;
                    case Linux.IPV6_PKTINFO:
                        if (length < Linux.SizeOfControlMessageIPv6PacketInfo)
                        {
                            return Errno.EINVAL;
                        }
                        cmsgs.IP.HasIPv6PacketInfo = true;
                        cmsgs.IP.IPv6PacketInfo = MemoryMarshal.Read<ControlMessageIPv6PacketInfo>(buf);
                        return Errno.NOERRNO;
                    case Linux.IPV6_HOPLIMIT:
                    {
                        if (length < Linux.SizeOfControlMessageHopLimit)
                        {
                            return Errno.EINVAL;
                        }
                        uint hoplimit = BinaryPrimitives.ReadUInt32LittleEndian(buf);
                        if (hoplimit > byte.MaxValue)
                        {
                            return Errno.EINVAL;
                        }
                        cmsgs.IP.HasHopLimit = true;
                        cmsgs.IP.HopLimit = hoplimit;
                        return Errno.NOERRNO;
                    }
                    case Linux.IPV6_RECVORIGDSTADDR:
                        if (length < Socket.SockAddrInet6Size)
                        {
                            return Errno.EINVAL;
                        }
                        cmsgs.IP.OriginalDstAddress = MemoryMarshal.Read<SockAddrInet6>(buf);
                        return Errno.NOERRNO;
                    case Linux.IPV6_RECVERR:
                        if (length < Marshaller.SizeBytes<SockErrCMsgIPv6>())
                        {
                            return Errno.EINVAL;
                        }
                        cmsgs.IP.SockErr = MemoryMarshal.Read<SockErrCMsgIPv6>(buf);
                        return Errno.NOERRNO;
                    default:
                        return Errno.EINVAL;
                }
            default:
                return Errno.EINVAL;
        }
    }

    private static ISCMCredentials? MakeCreds(KTask? t, object? socketOrEndpoint)
    {
        if (t is null || socketOrEndpoint is null)
        {
            return null;
        }
        if (socketOrEndpoint is ICredentialer cr && (cr.Passcred() || cr.ConnectedPasscred()))
        {
            return MakeCreds(t);
        }
        return null;
    }

    /// <summary>Creates default SCMCredentials for t (Go: MakeCreds).</summary>
    public static ISCMCredentials? MakeCreds(KTask? t)
    {
        if (t is null)
        {
            return null;
        }
        Credentials tcred = t.Credentials();
        return new ScmCredentials(t.PIDNamespacedIDs(), tcred.EffectiveKUID, tcred.EffectiveKGID);
    }

    /// <summary>Creates default control messages if needed (Go: New).</summary>
    public static UnixControlMessages New(KTask? t, object? socketOrEndpoint) =>
        new() { Credentials = MakeCreds(t, socketOrEndpoint) };

    /// <summary>Creates an SCM_RIGHTS message from t's FDs (Go: NewSCMRights).</summary>
    public static Errno NewSCMRights(KTask t, List<int> fds, out ISCMRights? rights)
    {
        rights = null;
        var files = new List<FileDescription>(fds.Count);
        foreach (int fd in fds)
        {
            FileDescription? file = t.GetFile(fd);
            if (file is null)
            {
                new RightsFiles(files).Release(t);
                return Errno.EBADF;
            }
            files.Add(file);
        }
        rights = new RightsFiles(files);
        return Errno.NOERRNO;
    }

    // Gets up to max FDs.
    private static List<int> RightsFDs(KTask t, ISCMRights rights, bool cloexec, int max, out bool trunc)
    {
        FileDescription[] files = rights.Files(t, max, out trunc);
        var fds = new List<int>(files.Length);
        int i = 0;
        for (; i < max && i < files.Length; i++)
        {
            Errno err = t.NewFDFrom(0, files[i], new FDFlags { CloseOnExec = cloexec }, out int fd);
            files[i].DecRef(t);
            if (err != Errno.NOERRNO)
            {
                Log.Warningf($"Error inserting FD: {err}");
                // This is what Linux does.
                break;
            }
            fds.Add(fd);
        }
        // Go leaves files that the loop did not reach referenced; the port
        // matches that.
        return fds;
    }

    /// <summary>Packs as many FDs as fit into the unused capacity of buf (Go: PackRights).</summary>
    public static int PackRights(KTask t, ISCMRights rights, bool cloexec, Span<byte> buf, int len, ref long flags)
    {
        int maxFDs = (buf.Length - len - Linux.SizeOfControlMessageHeader) / 4;
        // Linux does not return any FDs if none fit.
        if (maxFDs <= 0)
        {
            flags |= Linux.MSG_CTRUNC;
            return len;
        }
        List<int> fds = RightsFDs(t, rights, cloexec, maxFDs, out bool trunc);
        if (trunc)
        {
            flags |= Linux.MSG_CTRUNC;
        }
        return PutCmsg(buf, len, ref flags, Linux.SCM_RIGHTS, t.Arch().Width(), System.Runtime.InteropServices.CollectionsMarshal.AsSpan(fds));
    }
}
