// Port of runsc/gofer/net/passt.go: netgofer's passt mode. netgofer copies
// raw IP packets between the sandbox's SOCK_SEQPACKET socket and a
// SOCK_STREAM socket to passt, which carries Ethernet frames, each with a
// 4-byte big-endian length prefix (passt's qemu protocol). passt opens the
// host sockets. Packets from the sandbox pass the egress filter first.

using System.Buffers.Binary;
using Gvx.Errors;
using Gvx.Interop;
using EgressFilterT = Gvx.Runsc.Gofer.Net.EgressFilter.Filter;
using EgressOptions = Gvx.Runsc.Gofer.Net.EgressFilter.Options;
using Gvx.Runsc.Gofer.Net.EgressFilter;
using Gvx.Runsc.Subcommands;
using Gvx.Tcpip;
using Gvx.Tcpip.Header;
using H = Gvx.Tcpip.Header.Header;
using NetFilter = Gvx.Runsc.Gofer.Net.Filter.Filter;
using NetFilterMode = Gvx.Runsc.Gofer.Net.Filter.Config.Mode;
using NetFilterOptions = Gvx.Runsc.Gofer.Net.Filter.Config.Options;

namespace Gvx.Runsc.Gofer.Net;

/// <summary>A failed host read or write on a passt-mode socket: a Go syscall.Errno.</summary>
public sealed class HostErrnoError(Errno errno, string op) : GoError($"{op}: {errno.HostMessage()}")
{
    /// <summary>The host errno.</summary>
    public Errno Errno { get; } = errno;
}

/// <summary>Reads one packet or a stream chunk (Go io.Reader).</summary>
public interface IPasstReader
{
    /// <summary>Reads into b; returns GoError.EOF at the end.</summary>
    GoError? Read(Span<byte> b, out int n);
}

/// <summary>Writes one packet or a stream chunk (Go io.Writer).</summary>
public interface IPasstWriter
{
    /// <summary>Writes all of b.</summary>
    GoError? Write(ReadOnlySpan<byte> b, out int n);
}

/// <summary>A host socket descriptor as a reader and a writer (Go: the *os.File of passt mode).</summary>
internal sealed class PasstFile(int fd, string name) : IPasstReader, IPasstWriter
{
    private int _closed;

    public GoError? Read(Span<byte> b, out int n)
    {
        while (true)
        {
            long r = Posix.Read(fd, b);
            if (r > 0)
            {
                n = (int)r;
                return null;
            }
            n = 0;
            if (r == 0)
            {
                return b.Length == 0 ? null : GoError.EOF;
            }
            Errno e = Gvx.Host.HostErrno.FromResult(r);
            if (e == Errno.EINTR)
            {
                continue;
            }
            return new HostErrnoError(e, $"read {name}");
        }
    }

    public GoError? Write(ReadOnlySpan<byte> b, out int n)
    {
        n = 0;
        while (n < b.Length)
        {
            long r = Posix.Write(fd, b[n..]);
            if (r < 0)
            {
                Errno e = Gvx.Host.HostErrno.FromResult(r);
                if (e == Errno.EINTR)
                {
                    continue;
                }
                return new HostErrnoError(e, $"write {name}");
            }
            n += (int)r;
        }
        return null;
    }

    /// <summary>Shuts the socket down, which wakes a reader blocked in the other copy loop.</summary>
    public void Shutdown() => Posix.Shutdown(fd, 2 /* SHUT_RDWR */);

    public void Close()
    {
        if (Interlocked.Exchange(ref _closed, 1) == 0)
        {
            Posix.Close(fd);
        }
    }
}

/// <summary>The result of one passt-mode copy loop (Go: passtCopyResult).</summary>
public readonly record struct PasstCopyResult(bool FromSentry, GoError? Err)
{
    /// <summary>
    /// Whether the loop ended because the sandbox went away: it closed its
    /// socket while netgofer wrote to it, or its socket reached EOF or was
    /// reset (Go: sandboxExited).
    /// </summary>
    public bool SandboxExited()
    {
        if (Err is not null && Err.Is(Passt.ErrSentryClosed))
        {
            return true;
        }
        return FromSentry && Err is not null && (Err.Is(GoError.EOF) || Passt.IsErrno(Err, Errno.ECONNRESET));
    }
}

/// <summary>Package-level declarations of passt.go.</summary>
public static class Passt
{
    /// <summary>The size of the frame length prefix on the passt socket.</summary>
    internal const int LenSize = 4;

    /// <summary>The size of the length prefix plus the Ethernet header.</summary>
    internal const int HeaderSize = LenSize + H.EthernetMinimumSize;

    /// <summary>The largest Ethernet frame, without the length prefix, that netgofer sends to or accepts from passt.</summary>
    internal const int MaxFrameSize = 65535;

    /// <summary>The largest IP packet that fits in one frame.</summary>
    internal const int MaxPacketSize = MaxFrameSize - H.EthernetMinimumSize;

    /// <summary>The source MAC address of frames netgofer sends to passt for the sandbox (Go: PasstGuestMAC).</summary>
    public static readonly LinkAddress PasstGuestMAC = new([2, 2, 2, 2, 2, 2]);

    /// <summary>
    /// The destination MAC address of frames netgofer sends to passt (Go:
    /// PasstMAC). runsc must start passt with the same address.
    /// </summary>
    public static readonly LinkAddress PasstMAC = new([2, 2, 2, 2, 2, 3]);

    /// <summary>Go: errSentryClosed.</summary>
    public static readonly GoError ErrSentryClosed = new("sandbox socket closed");

    internal static bool IsErrno(GoError err, Errno errno)
    {
        for (GoError? e = err; e is not null; e = e.Wrapped)
        {
            if (e is HostErrnoError h && h.Errno == errno)
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>
    /// Writes the length prefix and the Ethernet header in front of the
    /// pktLen-byte IP packet at buf[HeaderSize..] and returns the whole
    /// frame. It reports false for a packet that is empty, too large, not
    /// in buf, or not IPv4 or IPv6 (Go: encodePasstFrame).
    /// </summary>
    internal static bool EncodeFrame(Span<byte> buf, int pktLen, out Span<byte> frame)
    {
        frame = default;
        if (pktLen <= 0 || pktLen > MaxPacketSize || HeaderSize + pktLen > buf.Length)
        {
            return false;
        }
        Span<byte> pkt = buf.Slice(HeaderSize, pktLen);
        NetworkProtocolNumber proto;
        switch (H.IPVersion(pkt))
        {
            case H.IPv4Version:
                proto = H.IPv4ProtocolNumber;
                break;
            case H.IPv6Version:
                proto = H.IPv6ProtocolNumber;
                break;
            default:
                return false;
        }
        BinaryPrimitives.WriteUInt32BigEndian(buf, (uint)(H.EthernetMinimumSize + pktLen));
        new Ethernet(buf[LenSize..]).Encode(new EthernetFields { SrcAddr = PasstGuestMAC, DstAddr = PasstMAC, Type = proto });
        frame = buf[..(HeaderSize + pktLen)];
        return true;
    }

    /// <summary>Reads one length-prefixed frame from r into buf (Go: readPasstFrame).</summary>
    internal static GoError? ReadFrame(IPasstReader r, Span<byte> buf, out Span<byte> frame)
    {
        frame = default;
        Span<byte> lenBuf = stackalloc byte[LenSize];
        GoError? err = ReadFull(r, lenBuf);
        if (err is not null)
        {
            return err;
        }
        uint frameLen = BinaryPrimitives.ReadUInt32BigEndian(lenBuf);
        if (frameLen > (uint)buf.Length)
        {
            return new GoError($"passt frame length {frameLen} exceeds maximum {buf.Length}");
        }
        Span<byte> f = buf[..(int)frameLen];
        err = ReadFull(r, f);
        if (err is not null)
        {
            return err.Is(GoError.EOF) ? GoError.ErrUnexpectedEOF : err;
        }
        frame = f;
        return null;
    }

    // io.ReadFull.
    private static GoError? ReadFull(IPasstReader r, Span<byte> b)
    {
        int n = 0;
        while (n < b.Length)
        {
            GoError? err = r.Read(b[n..], out int m);
            n += m;
            if (err is not null)
            {
                if (n >= b.Length)
                {
                    return null;
                }
                return n > 0 && err.Is(GoError.EOF) ? GoError.ErrUnexpectedEOF : err;
            }
        }
        return null;
    }

    /// <summary>The IP packet of an IPv4 or IPv6 frame (Go: passtFramePayload).</summary>
    internal static bool FramePayload(Span<byte> frame, out Span<byte> payload)
    {
        payload = default;
        if (frame.Length <= H.EthernetMinimumSize)
        {
            return false;
        }
        NetworkProtocolNumber t = new Ethernet(frame).Type();
        if (t != H.IPv4ProtocolNumber && t != H.IPv6ProtocolNumber)
        {
            return false;
        }
        payload = frame[H.EthernetMinimumSize..];
        return true;
    }

    /// <summary>
    /// Whether f allows a packet from the sandbox. The first TCP or UDP
    /// fragment is checked by address and port, and every other packet by
    /// address (Go: passtPacketAllowed).
    /// </summary>
    internal static bool PacketAllowed(EgressFilterT? f, Span<byte> pkt)
    {
        Address dst;
        TransportProtocolNumber proto;
        Span<byte> payload;
        bool hasPorts;
        switch (H.IPVersion(pkt))
        {
            case H.IPv4Version:
            {
                var ip = new IPv4(pkt);
                if (!ip.IsValid(pkt.Length))
                {
                    return false;
                }
                dst = ip.DestinationAddress();
                proto = ip.TransportProtocol();
                payload = ip.Payload();
                hasPorts = ip.FragmentOffset() == 0;
                break;
            }
            case H.IPv6Version:
            {
                var ip = new IPv6(pkt);
                if (!ip.IsValid(pkt.Length))
                {
                    return false;
                }
                dst = ip.DestinationAddress();
                // Extension headers are not parsed. If the next header is not
                // TCP or UDP, the packet gets the address-only check below.
                proto = (TransportProtocolNumber)ip.NextHeader();
                payload = ip.Payload();
                hasPorts = true;
                break;
            }
            default:
                return false;
        }
        if (hasPorts)
        {
            if (proto == H.TCPProtocolNumber)
            {
                return payload.Length >= H.TCPMinimumSize && f.Allows(dst, new TCP(payload).DestinationPort());
            }
            if (proto == H.UDPProtocolNumber)
            {
                return payload.Length >= H.UDPMinimumSize && f.Allows(dst, new UDP(payload).DestinationPort());
            }
        }
        return f.AllowsAddr(dst);
    }

    /// <summary>The destination address of a packet, for logs (Go: packetDestination).</summary>
    internal static string PacketDestination(Span<byte> pkt)
    {
        switch (H.IPVersion(pkt))
        {
            case H.IPv4Version:
                if (pkt.Length >= H.IPv4MinimumSize)
                {
                    return new IPv4(pkt).DestinationAddress().ToString();
                }
                break;
            case H.IPv6Version:
                if (pkt.Length >= H.IPv6MinimumSize)
                {
                    return new IPv6(pkt).DestinationAddress().ToString();
                }
                break;
        }
        return "unknown";
    }

    /// <summary>
    /// Copies packets from the sandbox to passt until a read or a write
    /// fails, dropping packets that f rejects (Go: copySentryToPasst).
    /// </summary>
    internal static GoError CopySentryToPasst(IPasstWriter passt, IPasstReader sentry, EgressFilterT? f)
    {
        // The sandbox controls how many packets are dropped, so rate limit the
        // warnings, as proxy mode does for rejected flows.
        ILogger dropLog = Log.BasicRateLimitedLogger(Gvx.Time.Duration.MinuteNs);
        byte[] buf = new byte[HeaderSize + MaxPacketSize];
        while (true)
        {
            GoError? err = sentry.Read(buf.AsSpan(HeaderSize), out int n);
            if (err is not null)
            {
                return err;
            }
            Span<byte> pkt = buf.AsSpan(HeaderSize, n);
            if (!PacketAllowed(f, pkt))
            {
                dropLog.Warningf($"Dropping {n}-byte packet from the sandbox to disallowed destination {PacketDestination(pkt)}");
                continue;
            }
            if (!EncodeFrame(buf, n, out Span<byte> frame))
            {
                Log.Debugf($"Dropping {n}-byte non-IP packet from the sandbox");
                continue;
            }
            err = passt.Write(frame, out _);
            if (err is not null)
            {
                return err;
            }
        }
    }

    /// <summary>
    /// Copies packets from passt to the sandbox until a read or a write
    /// fails. Frames that are not IP are skipped (Go: copyPasstToSentry).
    /// </summary>
    internal static GoError CopyPasstToSentry(IPasstWriter sentry, IPasstReader passt)
    {
        var r = new BufferedReader(passt, LenSize + MaxFrameSize);
        byte[] buf = new byte[MaxFrameSize];
        while (true)
        {
            GoError? err = ReadFrame(r, buf, out Span<byte> frame);
            if (err is not null)
            {
                return err;
            }
            if (!FramePayload(frame, out Span<byte> pkt))
            {
                continue;
            }
            err = sentry.Write(pkt, out _);
            if (err is not null)
            {
                if (IsErrno(err, Errno.EMSGSIZE) || IsErrno(err, Errno.ENOBUFS))
                {
                    Log.Debugf($"Dropping {pkt.Length}-byte packet to the sandbox: {err.Message}");
                    continue;
                }
                if (IsErrno(err, Errno.EPIPE) || IsErrno(err, Errno.ECONNRESET))
                {
                    // The sentry closed its socket while passt still had
                    // packets for it. This is the normal shutdown order.
                    return ErrSentryClosed;
                }
                return err;
            }
        }
    }

    /// <summary>
    /// Runs both copy loops until one stops, closes both sockets, waits for
    /// the other, and returns the first result (Go: forwardPasst).
    /// </summary>
    internal static PasstCopyResult Forward(PasstFile sentry, PasstFile passt, EgressFilterT? f)
    {
        var results = new System.Collections.Concurrent.BlockingCollection<PasstCopyResult>(2);
        var t1 = new Thread(() => results.Add(new PasstCopyResult(true, CopySentryToPasst(passt, sentry, f)))) { IsBackground = true, Name = "passt-from-sentry" };
        var t2 = new Thread(() => results.Add(new PasstCopyResult(false, CopyPasstToSentry(sentry, passt)))) { IsBackground = true, Name = "passt-to-sentry" };
        t1.Start();
        t2.Start();
        PasstCopyResult first = results.Take();
        // Go closes both files, which wakes the other loop through the
        // runtime poller; shutdown(2) wakes a blocked read here.
        sentry.Shutdown();
        passt.Shutdown();
        _ = results.Take();
        sentry.Close();
        passt.Close();
        return first;
    }

    /// <summary>bufio.Reader over a passt reader: fills from the source in chunks of up to size bytes.</summary>
    private sealed class BufferedReader(IPasstReader src, int size) : IPasstReader
    {
        private readonly byte[] _buf = new byte[size];
        private int _r;
        private int _w;
        private GoError? _err;

        public GoError? Read(Span<byte> b, out int n)
        {
            n = 0;
            if (b.Length == 0)
            {
                return null;
            }
            if (_r == _w)
            {
                if (_err is not null)
                {
                    GoError e = _err;
                    _err = null;
                    return e;
                }
                if (b.Length >= _buf.Length)
                {
                    // Large read: read directly into b.
                    return src.Read(b, out n);
                }
                _r = _w = 0;
                _err = src.Read(_buf, out int m);
                _w = m;
                if (m == 0)
                {
                    GoError? e = _err;
                    _err = null;
                    return e;
                }
            }
            n = Math.Min(b.Length, _w - _r);
            _buf.AsSpan(_r, n).CopyTo(b);
            _r += n;
            return null;
        }
    }
}

/// <summary>Passt mode of the netgofer command.</summary>
public sealed partial class Netgofer
{
    // Go: runPasstMode.
    private ExitStatus RunPasstMode(Config conf)
    {
        Log.Infof($"Running in passt mode");
        // Go sets O_NONBLOCK for its runtime poller; the port reads on
        // dedicated threads with blocking descriptors.
        var sentry = new PasstFile((int)_udsFD.Value, "uds");
        var passt = new PasstFile((int)_passtFD.Value, "passt");
        try
        {
            // The filter reads the host interface addresses over netlink,
            // which the seccomp filters do not allow, so create it first.
            if (EgressFilterOverride is null)
            {
                try
                {
                    EgressFilterOverride = EgressFilterT.New(new EgressOptions());
                }
                catch (InvalidOperationException e)
                {
                    Log.Warningf($"Failed to initialize egress filter: {e.Message}");
                    return ExitStatus.ExitFailure;
                }
            }
            if (!DisableSeccomp)
            {
                try
                {
                    NetFilter.Install(new NetFilterOptions { ProfileEnabled = conf.ProfileEnable || _profileEnabled, CgoEnabled = false, Mode = NetFilterMode.Passt });
                }
                catch (Exception e) when (e is Gvx.Seccomp.SeccompException or InvalidOperationException)
                {
                    Log.Warningf($"Failed to install seccomp filters: {e.Message}");
                    return ExitStatus.ExitFailure;
                }
            }
            Log.Infof($"Passt forwarding started");
            Ready?.Set();
            PasstCopyResult res = Passt.Forward(sentry, passt, EgressFilterOverride);
            if (res.SandboxExited())
            {
                Log.Infof($"UDS socket peer closed (Sandbox exited). Proxy exiting...");
                return ExitStatus.ExitSuccess;
            }
            if (res.FromSentry)
            {
                Log.Warningf($"Reading from the sandbox socket failed: {res.Err?.Message}");
            }
            else
            {
                Log.Warningf($"passt connection stopped: {res.Err?.Message}");
            }
            return ExitStatus.ExitFailure;
        }
        finally
        {
            sentry.Close();
            passt.Close();
        }
    }
}
