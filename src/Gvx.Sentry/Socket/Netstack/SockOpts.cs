// Port of the parts of pkg/sentry/socket/netstack/netstack.go that Unix
// sockets share: GetSockOptSocket, SetSockOptSocket, ConvertShutdown,
// clampBufSize, and the bad socket option metrics. Also the Metrics stats,
// whose custom metric table is Generated/NetstackMetrics.g.cs.

using System.Buffers.Binary;
using Gvx.Abi;
using Gvx.Marshalling;
using Gvx.Metric;
using Gvx.Tcpip;
using Gvx.Time;
using KTask = Gvx.Sentry.Kernel.Task;
using SysErr = Gvx.Syserr.Error;
using TcpipStats = Gvx.Tcpip.Stats;

namespace Gvx.Sentry.Socket.Netstack;

/// <summary>The stats netstack exports (Go: netstack.Metrics).</summary>
public static class NetstackMetrics
{
    /// <summary>
    /// The stack stats that runsc passes to new stacks. Register makes each
    /// counter of the netstack.Metrics table a custom metric, as Go does in
    /// init.
    /// </summary>
    public static readonly TcpipStats Metrics = NewMetrics();

    private static int s_statsRegistered;

    // The counters of the table, then FillIn for the stats Go leaves nil.
    internal static TcpipStats NewMetrics()
    {
        var m = default(TcpipStats);
        var v = default(CreateVisitor);
        NetstackMetricsTable.Visit(ref m, ref v);
        return m.FillIn();
    }

    /// <summary>Registers the counters of stats as custom metrics in set (Go: mustCreateMetric and mustCreateGauge).</summary>
    internal static void RegisterStats(MetricSet set, TcpipStats stats)
    {
        var v = new RegisterVisitor(set);
        NetstackMetricsTable.Visit(ref stats, ref v);
    }

    private struct CreateVisitor : INetstackMetricVisitor
    {
        public readonly void Visit(ref StatCounter c, string name, string description, bool cumulative) => c = new StatCounter();
    }

    private readonly struct RegisterVisitor(MetricSet set) : INetstackMetricVisitor
    {
        public void Visit(ref StatCounter c, string name, string description, bool cumulative)
        {
            StatCounter cm = c;
            if (set.RegisterCustomUint64Metric(name, new Uint64Metadata { Cumulative = cumulative, Description = description }, _ => cm.Value()) is { } err)
            {
                throw new InvalidOperationException($"Unable to register metric {GoText.Quote(name)}: {err.Message}");
            }
        }
    }

    private const int MaxSocketOptionNameValue = 100;

    private sealed class SocketMetrics
    {
        public readonly Uint64Metric Unimplemented;
        public readonly Uint64Metric Unknown;
        public readonly Dictionary<string, FieldValue> Levels = [];
        public readonly FieldValue[] Names = new FieldValue[MaxSocketOptionNameValue + 1];

        public SocketMetrics(MetricSet set)
        {
            for (int i = 0; i <= MaxSocketOptionNameValue; i++)
            {
                Names[i] = new FieldValue(i.ToString(System.Globalization.CultureInfo.InvariantCulture));
            }
            foreach (string l in (ReadOnlySpan<string>)["SOCKET", "TCP", "ICMPV6", "IP", "IPV6", "PACKET"])
            {
                Levels[l] = new FieldValue(l);
            }
            FieldValue[] levels = [.. Levels.Values];
            Unimplemented = Create(set, "/netstack/socket/unimplemented_set_socket_option",
                "Number of times SetSocketOption was called with an unimplemented option.",
                [Field.New("level", levels), Field.New("name", Names)]);
            Unknown = Create(set, "/netstack/socket/unknown_set_socket_option",
                "Number of times SetSocketOption was called with an unknown option.",
                [Field.New("level", levels)]);
        }

        private static Uint64Metric Create(MetricSet set, string name, string description, Field[] fields)
        {
            if (set.NewUint64Metric(name, new Uint64Metadata { Cumulative = true, Sync = true, Description = description, Fields = fields }, out Uint64Metric? m) is { } err)
            {
                throw new InvalidOperationException($"Unable to create metric {GoText.Quote(name)}: {err.Message}");
            }
            return m!;
        }
    }

    private static readonly Lazy<SocketMetrics> s_socketMetrics = new(() => new SocketMetrics(MetricSet.Default));

    /// <summary>Registers the socket option metrics in set, for tests.</summary>
    internal static void RegisterSocketMetrics(MetricSet set) => _ = new SocketMetrics(set);

    /// <summary>
    /// Registers the stats counters and the socket option metrics in the
    /// default set, as Go does in init. Idempotent.
    /// </summary>
    public static void Register()
    {
        if (Interlocked.Exchange(ref s_statsRegistered, 1) == 0)
        {
            RegisterStats(MetricSet.Default, Metrics);
        }
        _ = s_socketMetrics.Value;
    }

    /// <summary>Counts a set of an unimplemented or unknown socket option (Go: incrementBadSetSocketOptionMetric).</summary>
    internal static void IncrementBadSetSocketOption(KTask t, string level, long name)
    {
        if (!s_socketMetrics.IsValueCreated)
        {
            return;
        }
        SocketMetrics m = s_socketMetrics.Value;
        if (name >= 0 && name <= MaxSocketOptionNameValue)
        {
            m.Unimplemented.Increment(m.Levels[level], m.Names[name]);
        }
        else
        {
            m.Unknown.Increment(m.Levels["SOCKET"]);
        }
        // Go also emits an unimplemented syscall event; the port has no
        // event channel consumer for it.
    }
}

/// <summary>Socket options shared by netstack and Unix sockets.</summary>
public static class SockOpts
{
    internal const int SizeOfInt32 = 4;

    private static OptBytes Int32(int v) => OptBytes.Int32(v);

    private static int BoolToInt32(bool v) => v ? 1 : 0;

    /// <summary>
    /// Truncates an int32 result to outLen bytes, as Linux's getsockopt does
    /// for short buffers (Go: truncateInt32Result).
    /// </summary>
    internal static SysErr? TruncateInt32Result(int v, long outLen, out IMarshallable? value)
    {
        value = null;
        if (outLen >= SizeOfInt32)
        {
            value = Int32(v);
            return null;
        }
        if (outLen < 0)
        {
            return Syserr.ErrInvalidArgument;
        }
        byte[] buf = new byte[SizeOfInt32];
        BinaryPrimitives.WriteUInt32LittleEndian(buf, (uint)v);
        value = new OptBytes(buf[..(int)outLen]);
        return null;
    }

    /// <summary>Converts Linux shutdown flags to tcpip shutdown flags.</summary>
    public static SysErr? ConvertShutdown(long how, out ShutdownFlags f)
    {
        switch (how)
        {
            case Linux.SHUT_RD:
                f = ShutdownFlags.ShutdownRead;
                return null;
            case Linux.SHUT_WR:
                f = ShutdownFlags.ShutdownWrite;
                return null;
            case Linux.SHUT_RDWR:
                f = ShutdownFlags.ShutdownRead | ShutdownFlags.ShutdownWrite;
                return null;
            default:
                f = 0;
                return Syserr.ErrInvalidArgument;
        }
    }

    /// <summary>getsockopt(2) at SOL_SOCKET (Go: GetSockOptSocket).</summary>
    public static SysErr? GetSockOptSocket(KTask t, ISocket s, ICommonEndpoint ep, long family, SockType skType, long name, long outLen, out IMarshallable? value)
    {
        value = null;
        // Go rejects short optLen values here, unlike Linux.
        switch (name)
        {
            case Linux.SO_ERROR:
            {
                if (outLen < SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                // Get the last error and convert it.
                Error? err = ep.SocketOptions().GetLastError();
                value = Int32(err is null ? 0 : (int)SyserrNetstack.TranslateNetstackError(err)!.ToLinux());
                return null;
            }
            case Linux.SO_PEERCRED:
                if (family != Linux.AF_UNIX || outLen < Linux.SizeOfControlMessageCredentials)
                {
                    return Syserr.ErrInvalidArgument;
                }
                return s.GetPeerCreds(t, out value);
            case Linux.SO_PASSCRED:
                if (outLen < SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                value = Int32(BoolToInt32(ep.SocketOptions().GetPassCred()));
                return null;
            case Linux.SO_SNDBUF:
                if (outLen < SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                value = Int32((int)Math.Min(ep.SocketOptions().GetSendBufferSize(), int.MaxValue));
                return null;
            case Linux.SO_RCVBUF:
                if (outLen < SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                value = Int32((int)Math.Min(ep.SocketOptions().GetReceiveBufferSize(), int.MaxValue));
                return null;
            case Linux.SO_REUSEADDR:
                if (outLen < SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                value = Int32(BoolToInt32(ep.SocketOptions().GetReuseAddress()));
                return null;
            case Linux.SO_REUSEPORT:
                if (outLen < SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                value = Int32(BoolToInt32(ep.SocketOptions().GetReusePort()));
                return null;
            case Linux.SO_BINDTODEVICE:
            {
                int v = ep.SocketOptions().GetBindToDevice();
                if (v == 0)
                {
                    value = new OptBytes([]);
                    return null;
                }
                if (outLen < Linux.IFNAMSIZ)
                {
                    return Syserr.ErrInvalidArgument;
                }
                Inet.IStack? stk = t.NetworkContext();
                if (stk is null)
                {
                    return Syserr.ErrNoDevice;
                }
                if (!stk.Interfaces().TryGetValue(v, out Inet.Interface nic))
                {
                    // The interface was probably removed.
                    return SyserrNetstack.ErrUnknownDevice;
                }
                byte[] nameBytes = System.Text.Encoding.UTF8.GetBytes(nic.Name);
                byte[] b = new byte[nameBytes.Length + 1];
                nameBytes.CopyTo(b, 0);
                value = new OptBytes(b);
                return null;
            }
            case Linux.SO_BROADCAST:
                if (outLen < SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                value = Int32(BoolToInt32(ep.SocketOptions().GetBroadcast()));
                return null;
            case Linux.SO_KEEPALIVE:
                if (outLen < SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                value = Int32(BoolToInt32(ep.SocketOptions().GetKeepAlive()));
                return null;
            case Linux.SO_LINGER:
            {
                if (outLen < Linux.SizeOfLinger)
                {
                    return Syserr.ErrInvalidArgument;
                }
                LingerOption v = ep.SocketOptions().GetLinger();
                var linger = new Linger
                {
                    OnOff = v.Enabled ? 1 : 0,
                    // Go: int32(v.Timeout.Seconds()) truncates the float.
                    Linger_ = (int)v.Timeout.Seconds(),
                };
                value = OptBytes.Of(linger);
                return null;
            }
            case Linux.SO_SNDTIMEO:
                // Linux allows shorter lengths for partial results.
                if (outLen < Linux.SizeOfTimeval)
                {
                    return Syserr.ErrInvalidArgument;
                }
                value = OptBytes.Of(Linux.NsecToTimeval(s.SendTimeout()));
                return null;
            case Linux.SO_RCVTIMEO:
                if (outLen < Linux.SizeOfTimeval)
                {
                    return Syserr.ErrInvalidArgument;
                }
                value = OptBytes.Of(Linux.NsecToTimeval(s.RecvTimeout()));
                return null;
            case Linux.SO_OOBINLINE:
                if (outLen < SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                value = Int32(BoolToInt32(ep.SocketOptions().GetOutOfBandInline()));
                return null;
            case Linux.SO_NO_CHECK:
                if (outLen < SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                value = Int32(BoolToInt32(ep.SocketOptions().GetNoChecksum()));
                return null;
            case Linux.SO_ACCEPTCONN:
                if (outLen < SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                value = Int32(BoolToInt32(ep.SocketOptions().GetAcceptConn()));
                return null;
            case Linux.SO_RCVLOWAT:
                if (outLen < SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                value = Int32(ep.SocketOptions().GetRcvlowat());
                return null;
            case Linux.SO_MARK:
                if (outLen < SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                value = OptBytes.Uint32(ep.SocketOptions().GetMark());
                return null;
            default:
                // Go's getSockOptSocketCustom handles nothing.
                return Syserr.ErrProtocolNotAvailable;
        }
    }

    /// <summary>
    /// Multiplies a requested buffer size by the packet overhead factor and
    /// clamps it (Go: clampBufSize).
    /// </summary>
    internal static long ClampBufSize(long newSz, long min, long max, bool ignoreMax)
    {
        // The value a setsockopt(2) gives is doubled for packet overhead.
        const long packetOverheadFactor = 2;
        if (!ignoreMax && newSz > max)
        {
            newSz = max;
        }
        if (newSz < int.MaxValue / packetOverheadFactor)
        {
            newSz *= packetOverheadFactor;
            if (newSz < min)
            {
                newSz = min;
            }
        }
        else
        {
            newSz = int.MaxValue;
        }
        return newSz;
    }

    /// <summary>setsockopt(2) at SOL_SOCKET (Go: SetSockOptSocket).</summary>
    public static SysErr? SetSockOptSocket(KTask t, ISocket s, ICommonEndpoint ep, long name, ReadOnlySpan<byte> optVal)
    {
        switch (name)
        {
            case Linux.SO_SNDBUF:
            {
                if (optVal.Length < SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                uint v = BinaryPrimitives.ReadUInt32LittleEndian(optVal);
                var (min, max) = ep.SocketOptions().SendBufferLimits();
                ep.SocketOptions().SetSendBufferSize(ClampBufSize(v, min, max, false), true);
                return null;
            }
            case Linux.SO_RCVBUF:
            {
                if (optVal.Length < SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                uint v = BinaryPrimitives.ReadUInt32LittleEndian(optVal);
                var (min, max) = ep.SocketOptions().ReceiveBufferLimits();
                ep.SocketOptions().SetReceiveBufferSize(ClampBufSize(v, min, max, false), true);
                return null;
            }
            case Linux.SO_RCVBUFFORCE:
            {
                if (optVal.Length < SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                if (!t.HasRootCapability(Linux.CAP_NET_ADMIN))
                {
                    return Syserr.ErrNotPermitted;
                }
                uint v = BinaryPrimitives.ReadUInt32LittleEndian(optVal);
                var (min, max) = ep.SocketOptions().ReceiveBufferLimits();
                ep.SocketOptions().SetReceiveBufferSize(ClampBufSize(v, min, max, true), true);
                return null;
            }
            case Linux.SO_REUSEADDR:
                if (optVal.Length < SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                ep.SocketOptions().SetReuseAddress(BinaryPrimitives.ReadUInt32LittleEndian(optVal) != 0);
                return null;
            case Linux.SO_REUSEPORT:
                if (optVal.Length < SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                ep.SocketOptions().SetReusePort(BinaryPrimitives.ReadUInt32LittleEndian(optVal) != 0);
                return null;
            case Linux.SO_BINDTODEVICE:
            {
                // Since Linux 5.7, CAP_NET_RAW is needed only to change an
                // existing binding.
                if (ep.SocketOptions().GetBindToDevice() != 0 &&
                    !t.HasCapabilityIn(Linux.CAP_NET_RAW, t.NetworkNamespace()!.UserNamespace()))
                {
                    return Syserr.ErrNotPermitted;
                }
                int n = optVal.IndexOf((byte)0);
                if (n == -1)
                {
                    n = optVal.Length;
                }
                string devName = System.Text.Encoding.UTF8.GetString(optVal[..n]);
                if (devName == "")
                {
                    return SyserrNetstack.TranslateNetstackError(ep.SocketOptions().SetBindToDevice(0));
                }
                Inet.IStack? stk = t.NetworkContext();
                if (stk is null)
                {
                    return Syserr.ErrNoDevice;
                }
                foreach (var (nicID, nic) in stk.Interfaces())
                {
                    if (nic.Name == devName)
                    {
                        return SyserrNetstack.TranslateNetstackError(ep.SocketOptions().SetBindToDevice(nicID));
                    }
                }
                return SyserrNetstack.ErrUnknownDevice;
            }
            case Linux.SO_BROADCAST:
                if (optVal.Length < SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                ep.SocketOptions().SetBroadcast(BinaryPrimitives.ReadUInt32LittleEndian(optVal) != 0);
                return null;
            case Linux.SO_PASSCRED:
                if (optVal.Length < SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                ep.SocketOptions().SetPassCred(BinaryPrimitives.ReadUInt32LittleEndian(optVal) != 0);
                return null;
            case Linux.SO_KEEPALIVE:
                if (optVal.Length < SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                ep.SocketOptions().SetKeepAlive(BinaryPrimitives.ReadUInt32LittleEndian(optVal) != 0);
                return null;
            case Linux.SO_SNDTIMEO:
            case Linux.SO_RCVTIMEO:
            {
                if (optVal.Length < Linux.SizeOfTimeval)
                {
                    return Syserr.ErrInvalidArgument;
                }
                Marshaller.UnmarshalBytes(out Timeval v, optVal);
                if (v.Usec < 0 || v.Usec >= Duration.SecondNs / Duration.MicrosecondNs)
                {
                    return Syserr.ErrDomain;
                }
                if (name == Linux.SO_SNDTIMEO)
                {
                    s.SetSendTimeout(v.ToNsecCapped());
                }
                else
                {
                    s.SetRecvTimeout(v.ToNsecCapped());
                }
                return null;
            }
            case Linux.SO_OOBINLINE:
                if (optVal.Length < SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                ep.SocketOptions().SetOutOfBandInline(BinaryPrimitives.ReadUInt32LittleEndian(optVal) != 0);
                return null;
            case Linux.SO_NO_CHECK:
                if (optVal.Length < SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                ep.SocketOptions().SetNoChecksum(BinaryPrimitives.ReadUInt32LittleEndian(optVal) != 0);
                return null;
            case Linux.SO_LINGER:
            {
                if (optVal.Length < Linux.SizeOfLinger)
                {
                    return Syserr.ErrInvalidArgument;
                }
                Marshaller.UnmarshalBytes(out Linger v, optVal);
                ep.SocketOptions().SetLinger(new LingerOption
                {
                    Enabled = v.OnOff != 0,
                    Timeout = new Duration(Duration.SecondNs * v.Linger_),
                });
                return null;
            }
            case Linux.SO_ATTACH_FILTER:
                // Seccomp-style socket filters are not supported for TCP
                // without CAP_NET_ADMIN.
                if (Socket.IsTCP(s) && !t.HasCapabilityIn(Linux.CAP_NET_ADMIN, t.NetworkNamespace()!.UserNamespace()))
                {
                    return Syserr.ErrNotPermitted;
                }
                NetstackMetrics.IncrementBadSetSocketOption(t, "SOCKET", name);
                return null;
            case Linux.SO_DETACH_FILTER:
                // optval is ignored.
                return SyserrNetstack.TranslateNetstackError(ep.SetSockOpt(new SocketDetachFilterOption()));
            case Linux.SO_RCVLOWAT:
                // SO_RCVLOWAT is stored but has no effect.
                if (optVal.Length < SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                ep.SocketOptions().SetRcvlowat((int)BinaryPrimitives.ReadUInt32LittleEndian(optVal));
                return null;
            case Linux.SO_MARK:
            {
                var ns = t.NetworkNamespace()!.UserNamespace();
                if (!t.HasCapabilityIn(Linux.CAP_NET_RAW, ns) && !t.HasCapabilityIn(Linux.CAP_NET_ADMIN, ns))
                {
                    return Syserr.ErrNotPermitted;
                }
                if (optVal.Length < SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                ep.SocketOptions().SetMark(BinaryPrimitives.ReadUInt32LittleEndian(optVal));
                return null;
            }
            default:
                // Known but unimplemented options and unknown options alike
                // count the metric and succeed; Go's setSockOptSocketCustom
                // handles nothing.
                NetstackMetrics.IncrementBadSetSocketOption(t, "SOCKET", name);
                return null;
        }
    }
}
