// Port of the socket tables of pkg/sentry/fsimpl/proc/task_net.go:
// /proc/net/unix (netUnixData), /proc/net/tcp and tcp6 (netTCPData,
// netTCP6Data, commonGenerateTCP), /proc/net/udp (netUDPData), and
// writeInetAddr. Rows follow Kernel.ListSockets, whose order Go leaves to map
// iteration.

using System.Buffers;
using System.Buffers.Binary;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Socket;
using Gvx.Sentry.Vfs;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using UnixSocket = Gvx.Sentry.Socket.Unix.Socket;
using UnixTransport = Gvx.Sentry.Socket.Unix.Transport;

namespace Gvx.Sentry.Fsimpl.Proc;

/// <summary>/proc/net/unix (Go netUnixData).</summary>
internal sealed class NetUnixData(KernelT k) : DynamicInode
{
    internal KernelT SavedKernel => k;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        ProcText.WriteString(buf, TaskNet.NetUnixHeader);
        foreach (var se in k.ListSockets())
        {
            FileDescription s = se.Sock;
            if (!s.TryIncRef())
            {
                // Racing with socket destruction, this is ok.
                continue;
            }
            try
            {
                if (s.Impl() is not ISocket sock || sock.Type().Family != Linux.AF_UNIX)
                {
                    // Not a unix socket.
                    continue;
                }
                var sops = (UnixSocket)s.Impl();
                if (sops.Endpoint().GetLocalAddress(out UnixTransport.Address addr) is { } err)
                {
                    Log.Warningf($"Failed to retrieve socket name from {s}: {err}");
                    addr = new UnixTransport.Address(new ByteString("<unknown>"u8));
                }
                long sockFlags = 0;
                if (sops.Endpoint() is UnixTransport.IConnectingEndpoint ce)
                {
                    ce.Lock();
                    try
                    {
                        if (ce.ListeningLocked())
                        {
                            // Linux reports __SO_ACCEPTCON for a listening
                            // unix domain socket.
                            sockFlags = Linux.SO_ACCEPTCON;
                        }
                    }
                    finally
                    {
                        ce.Unlock();
                    }
                }
                ulong ino = 0;
                Errno statErr = s.Stat(ctx, new StatOptions { Mask = Linux.STATX_INO }, out Statx stat);
                if (statErr != Errno.NOERRNO || (stat.Mask & Linux.STATX_INO) == 0)
                {
                    Log.Warningf($"Failed to retrieve ino for socket file: {statErr}");
                }
                else
                {
                    ino = stat.Ino;
                }
                // Go prints a redacted nil pointer for Num (%#016p).
                ProcText.WriteString(buf, "0000000000000000: ");
                ProcText.WriteHex(buf, (ulong)(s.ReadRefs() - 1), 8, upper: true);
                ProcText.WriteString(buf, " 00000000 ");
                ProcText.WriteHex(buf, (ulong)sockFlags, 8, upper: true);
                ProcText.WriteByte(buf, (byte)' ');
                ProcText.WriteHex(buf, (ulong)sops.Endpoint().Type().Value, 4, upper: true);
                ProcText.WriteByte(buf, (byte)' ');
                ProcText.WriteHex(buf, sops.State(), 2, upper: true);
                ProcText.WriteByte(buf, (byte)' ');
                ProcText.WriteUintPadded(buf, ino, 8);
                ReadOnlySpan<byte> path = addr.Addr.Span;
                if (path.Length != 0)
                {
                    if (path[0] == 0)
                    {
                        // Abstract path.
                        ProcText.Write(buf, " @"u8);
                        ProcText.Write(buf, path[1..]);
                    }
                    else
                    {
                        ProcText.WriteByte(buf, (byte)' ');
                        ProcText.Write(buf, path);
                    }
                }
                ProcText.WriteByte(buf, (byte)'\n');
            }
            finally
            {
                s.DecRef(ctx);
            }
        }
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/net/tcp and /proc/net/tcp6 (Go netTCPData, netTCP6Data).</summary>
internal sealed class NetTCPData(KernelT k, long family) : DynamicInode
{
    internal KernelT SavedKernel => k;

    // Go has two types: netTCPData (AF_INET) and netTCP6Data.
    internal long SavedFamily => family;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        ProcText.WriteString(buf, family == Linux.AF_INET ? TaskNet.NetTCPHeader : TaskNet.NetTCP6Header);
        NetSockets.CommonGenerateTCP(ctx, buf, k, family);
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/net/udp (Go netUDPData).</summary>
internal sealed class NetUDPData(KernelT k) : DynamicInode
{
    internal KernelT SavedKernel => k;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        // t is null outside a task goroutine (for example "sentryctl cat");
        // then the addresses stay zero.
        KTask? t = KernelT.TaskFromContext(ctx);
        ProcText.WriteString(buf, TaskNet.NetUDPHeader);
        foreach (var se in k.ListSockets())
        {
            FileDescription s = se.Sock;
            if (!s.TryIncRef())
            {
                continue;
            }
            try
            {
                if (s.Impl() is not ISocket sops)
                {
                    throw new InvalidOperationException($"Found non-socket file in socket table: {s}");
                }
                var (fam, stype, _) = sops.Type();
                if (fam != Linux.AF_INET || stype.Value != Linux.SOCK_DGRAM)
                {
                    // Not a udp4 socket.
                    continue;
                }
                // See net/ipv4/udp.c:udp4_format_sock() in Linux.
                ProcText.WriteUintPadded(buf, se.ID, 5);
                ProcText.Write(buf, ": "u8);
                var localAddr = default(SockAddrInet);
                if (t is not null && sops.GetSockName(t, out ISockAddr? local, out _) is null)
                {
                    localAddr = (SockAddrInet)local!;
                }
                NetSockets.WriteInetAddr(buf, Linux.AF_INET, localAddr);
                var remoteAddr = default(SockAddrInet);
                if (t is not null && sops.GetPeerName(t, out ISockAddr? remote, out _) is null)
                {
                    remoteAddr = (SockAddrInet)remote!;
                }
                NetSockets.WriteInetAddr(buf, Linux.AF_INET, remoteAddr);
                ProcText.WriteHex(buf, sops.State(), 2, upper: true);
                // tx_queue:rx_queue, tr:tm->when, retrnsmt.
                ProcText.Write(buf, " 00000000:00000000 00:00000000 00000000 "u8);
                NetSockets.WriteUIDAndInode(ctx, buf, s, out _);
                // ref, redacted pointer, and drops.
                ProcText.WriteInt(buf, s.ReadRefs() - 1);
                ProcText.Write(buf, " 0000000000000000 0\n"u8);
            }
            finally
            {
                s.DecRef(ctx);
            }
        }
        return Errno.NOERRNO;
    }
}

/// <summary>Helpers of the socket tables.</summary>
internal static class NetSockets
{
    // Go: commonGenerateTCP.
    internal static void CommonGenerateTCP(IContext ctx, ArrayBufferWriter<byte> buf, KernelT k, long family)
    {
        KTask? t = KernelT.TaskFromContext(ctx);
        foreach (var se in k.ListSockets())
        {
            FileDescription s = se.Sock;
            if (!s.TryIncRef())
            {
                continue;
            }
            try
            {
                if (s.Impl() is not ISocket sops)
                {
                    throw new InvalidOperationException($"Found non-socket file in socket table: {s}");
                }
                var (fa, stype, _) = sops.Type();
                if (!(family == fa && stype.Value == Linux.SOCK_STREAM))
                {
                    continue;
                }
                // See net/ipv4/tcp_ipv4.c:get_tcp4_sock() in Linux.
                ProcText.WriteUintPadded(buf, se.ID, 4);
                ProcText.Write(buf, ": "u8);
                ISockAddr? localAddr = null;
                if (t is not null && sops.GetSockName(t, out ISockAddr? local, out _) is null)
                {
                    localAddr = local;
                }
                WriteInetAddr(buf, family, localAddr);
                ISockAddr? remoteAddr = null;
                if (t is not null && sops.GetPeerName(t, out ISockAddr? remote, out _) is null)
                {
                    remoteAddr = remote;
                }
                WriteInetAddr(buf, family, remoteAddr);
                ProcText.WriteHex(buf, sops.State(), 2, upper: true);
                // tx_queue:rx_queue, tr:tm->when, retrnsmt.
                ProcText.Write(buf, " 00000000:00000000 00:00000000 00000000 "u8);
                NetSockets.WriteUIDAndInode(ctx, buf, s, out _);
                ProcText.WriteInt(buf, s.ReadRefs() - 1);
                // Redacted pointer, retransmit timeout, delayed ACK tick,
                // ack.quick, congestion window, and slow start threshold.
                ProcText.Write(buf, " 0000000000000000 0 0 0 0 -1\n"u8);
            }
            finally
            {
                s.DecRef(ctx);
            }
        }
    }

    // Writes the uid ("%5d ") and timeout and inode ("%8d %8d ") fields.
    internal static void WriteUIDAndInode(IContext ctx, ArrayBufferWriter<byte> buf, FileDescription s, out bool ok)
    {
        Errno statErr = s.Stat(ctx, new StatOptions { Mask = Linux.STATX_UID | Linux.STATX_INO }, out Statx stat);
        ok = statErr == Errno.NOERRNO;
        if (statErr != Errno.NOERRNO || (stat.Mask & Linux.STATX_UID) == 0)
        {
            Log.Warningf($"Failed to retrieve uid for socket file: {statErr}");
            ProcText.WriteUintPadded(buf, 0, 5);
        }
        else
        {
            Credentials creds = Auth.CredentialsFromContext(ctx);
            ProcText.WriteUintPadded(buf, new KUID(stat.UID).In(creds.UserNamespace).OrOverflow().Value, 5);
        }
        // The space after uid, then timeout ("%8d ").
        ProcText.Write(buf, "        0 "u8);
        if (statErr != Errno.NOERRNO || (stat.Mask & Linux.STATX_INO) == 0)
        {
            Log.Warningf($"Failed to retrieve inode for socket file: {statErr}");
            ProcText.WriteUintPadded(buf, 0, 8);
        }
        else
        {
            ProcText.WriteUintPadded(buf, stat.Ino, 8);
        }
        ProcText.WriteByte(buf, (byte)' ');
    }

    // Go: writeInetAddr. Linux prints the big-endian address as a host-order
    // word with %X, so the least significant byte comes first on
    // little-endian hosts.
    internal static void WriteInetAddr(ArrayBufferWriter<byte> buf, long family, ISockAddr? i)
    {
        if (family == Linux.AF_INET)
        {
            SockAddrInet a = i is null ? default : (SockAddrInet)i;
            ReadOnlySpan<byte> addr = a.Addr;
            ProcText.WriteHex(buf, BinaryPrimitives.ReadUInt32LittleEndian(addr), 8, upper: true);
            ProcText.WriteByte(buf, (byte)':');
            ProcText.WriteHex(buf, NetworkToHost16(a.Port), 4, upper: true);
            ProcText.WriteByte(buf, (byte)' ');
        }
        else if (family == Linux.AF_INET6)
        {
            SockAddrInet6 a = i is null ? default : (SockAddrInet6)i;
            ReadOnlySpan<byte> addr = a.Addr;
            for (int j = 0; j < 16; j += 4)
            {
                ProcText.WriteHex(buf, BinaryPrimitives.ReadUInt32LittleEndian(addr[j..]), 8, upper: true);
            }
            ProcText.WriteByte(buf, (byte)':');
            ProcText.WriteHex(buf, NetworkToHost16(a.Port), 4, upper: true);
            ProcText.WriteByte(buf, (byte)' ');
        }
    }

    // Go: networkToHost16 on a little-endian host.
    private static ushort NetworkToHost16(ushort n) => BinaryPrimitives.ReverseEndianness(n);
}
