// Port of pkg/sentry/socket/netfilter/connmark_target_xplat.go,
// log_target_xplat.go, and nflog_target_xplat.go.
//
// Go keeps the LOG sink of each stack in a weak map; here a
// ConditionalWeakTable does the same. Checkpoint hooks are not ported.

using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using Gvx.Abi;
using Gvx.Marshalling;
using Gvx.Tcpip;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;
using SRoute = Gvx.Tcpip.Stack.Route;
using H = Gvx.Tcpip.Header.Header;
using SysErr = Gvx.Syserr.Error;
using TcpipStack = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Sentry.Socket.Netfilter;

/// <summary>Receives the lines of the LOG target of a stack (netfilter.LogFunc).</summary>
public delegate void LogFunc(int level, string line);

/// <summary>CONNMARK, revisions 1 and 2 (netfilter.connmarkTarget).</summary>
internal sealed record ConnmarkTarget(byte Rev, NetworkProtocolNumber NetworkProtocol, uint Ctmark, uint Ctmask, uint Nfmask, byte Mode, byte ShiftDir, byte ShiftBits) : INfTarget
{
    public TargetID Id => new(Netfilter.ConnmarkTargetName, NetworkProtocol, Rev);

    private uint Shift(uint mark) => ShiftDir == Netfilter.ConnmarkShiftRight ? mark >> ShiftBits : mark << ShiftBits;

    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, SRoute? r, IAddressableEndpoint? addressEP)
    {
        if (!pkt.IsConnTrackConfigured())
        {
            return (RuleVerdict.RuleContinue, 0);
        }
        switch (Mode)
        {
            case Netfilter.ConnmarkModeSet:
                pkt.UpdateConnMark(old => Shift((old & ~Ctmask) ^ Ctmark));
                break;
            case Netfilter.ConnmarkModeSave:
            {
                uint saved = Shift(pkt.Mark & Nfmask);
                pkt.UpdateConnMark(old => (old & ~Ctmask) ^ saved);
                break;
            }
            case Netfilter.ConnmarkModeRestore:
            {
                uint restored = Shift(pkt.ConnMark() & Ctmask);
                pkt.Mark = (pkt.Mark & ~Nfmask) ^ restored;
                break;
            }
        }
        return (RuleVerdict.RuleContinue, 0);
    }
}

/// <summary>LOG: writes a line about each packet to the stack's sink (netfilter.logTarget).</summary>
internal sealed class LogTarget(NetworkProtocolNumber networkProtocol, byte[] raw) : INfTarget, IInterfaceTarget, IStackBinder
{
    internal readonly NetworkProtocolNumber NetworkProtocol = networkProtocol;
    internal readonly byte[] Raw = raw;
    private TcpipStack? _stk;
    private LogFunc? _log;

    public TargetID Id => new(Netfilter.LogTargetName, NetworkProtocol, 0);

    SysErr? IStackBinder.BindStack(TcpipStack stk)
    {
        _stk = stk;
        _log = Netfilter.StackLog(stk);
        return null;
    }

    private int Level() => Raw[Netfilter.LogOffLevel];

    private string Prefix() => Netfilter.CString(Raw.AsSpan(Netfilter.LogOffPrefix, Netfilter.LogPrefixLen));

    /// <summary>The log line of a packet, as Linux's nf_log_ip_packet (line).</summary>
    internal string Line(PacketBuffer pkt, string inDev, string outDev)
    {
        var b = new StringBuilder();
        b.Append(Prefix()).Append("IN=").Append(inDev).Append(" OUT=").Append(outDev).Append(' ');
        if (inDev != "")
        {
            b.Append("MAC=");
            Span<byte> lh = pkt.LinkHeader().Slice();
            for (int i = 0; i < lh.Length; i++)
            {
                if (i > 0)
                {
                    b.Append(':');
                }
                b.Append(lh[i].ToString("x2", CultureInfo.InvariantCulture));
            }
            b.Append(' ');
        }
        switch (pkt.NetworkProtocolNumber)
        {
            case H.IPv4ProtocolNumber:
                DumpIPv4(b, pkt);
                break;
            case H.IPv6ProtocolNumber:
                DumpIPv6(b, pkt);
                break;
            default:
                b.Append("(packet without an IP header)");
                break;
        }
        return b.ToString();
    }

    private static void DumpIPv4(StringBuilder b, PacketBuffer pkt)
    {
        Span<byte> nh = pkt.NetworkHeader().Slice();
        if (nh.Length < H.IPv4MinimumSize)
        {
            b.Append("(truncated IPv4 header)");
            return;
        }
        var hdr = new IPv4(nh);
        byte tos = hdr.TOS().Tos;
        b.Append(CultureInfo.InvariantCulture, $"SRC={hdr.SourceAddress()} DST={hdr.DestinationAddress()} LEN={hdr.TotalLength()} TOS=0x{tos & 0x1e:X2} PREC=0x{tos & 0xe0:X2} TTL={hdr.TTL()} ID={hdr.ID()} ");
        if ((hdr.Flags() & H.IPv4FlagDontFragment) != 0)
        {
            b.Append("DF ");
        }
        if ((hdr.Flags() & H.IPv4FlagMoreFragments) != 0)
        {
            b.Append("MF ");
        }
        ushort frag = hdr.FragmentOffset();
        if (frag != 0)
        {
            b.Append(CultureInfo.InvariantCulture, $"FRAG:{frag / 8} ");
        }
        DumpTransport(b, pkt, hdr.TransportProtocol(), frag != 0, false);
    }

    private static void DumpIPv6(StringBuilder b, PacketBuffer pkt)
    {
        Span<byte> nh = pkt.NetworkHeader().Slice();
        if (nh.Length < H.IPv6MinimumSize)
        {
            b.Append("(truncated IPv6 header)");
            return;
        }
        var hdr = new IPv6(nh);
        (byte cls, uint label) = hdr.TOS();
        b.Append("SRC=");
        FullIPv6(b, nh.Slice(8, 16));
        b.Append(" DST=");
        FullIPv6(b, nh.Slice(24, 16));
        b.Append(CultureInfo.InvariantCulture, $" LEN={hdr.PayloadLength() + H.IPv6MinimumSize} TC={cls} HOPLIMIT={hdr.HopLimit()} FLOWLBL={label} ");
        TransportProtocolNumber proto = pkt.TransportProtocolNumber;
        if (proto == 0)
        {
            proto = hdr.TransportProtocol();
        }
        DumpTransport(b, pkt, proto, false, true);
    }

    private static void FullIPv6(StringBuilder b, ReadOnlySpan<byte> raw)
    {
        for (int i = 0; i + 1 < raw.Length; i += 2)
        {
            if (i > 0)
            {
                b.Append(':');
            }
            b.Append(raw[i].ToString("x2", CultureInfo.InvariantCulture)).Append(raw[i + 1].ToString("x2", CultureInfo.InvariantCulture));
        }
    }

    private static void DumpTransport(StringBuilder b, PacketBuffer pkt, TransportProtocolNumber proto, bool laterFragment, bool ipv6)
    {
        Span<byte> th = pkt.TransportHeader().Slice();
        switch (proto)
        {
            case H.TCPProtocolNumber:
            {
                b.Append("PROTO=TCP ");
                if (laterFragment || th.Length < H.TCPMinimumSize)
                {
                    return;
                }
                var tcp = new TCP(th);
                b.Append(CultureInfo.InvariantCulture, $"SPT={tcp.SourcePort()} DPT={tcp.DestinationPort()} WINDOW={tcp.WindowSize()} RES=0x{(byte)((th[12] & 0x0f) << 2):x2} ");
                byte flags = tcp.Flags().Value;
                ReadOnlySpan<byte> bits = [1 << 7, 1 << 6, 1 << 5, 1 << 4, 1 << 3, 1 << 2, 1 << 1, 1 << 0];
                string[] names = ["CWR ", "ECE ", "URG ", "ACK ", "PSH ", "RST ", "SYN ", "FIN "];
                for (int i = 0; i < bits.Length; i++)
                {
                    if ((flags & bits[i]) != 0)
                    {
                        b.Append(names[i]);
                    }
                }
                b.Append(CultureInfo.InvariantCulture, $"URGP={tcp.UrgentPointer()} ");
                break;
            }
            case H.UDPProtocolNumber:
            {
                b.Append("PROTO=UDP ");
                if (laterFragment || th.Length < H.UDPMinimumSize)
                {
                    return;
                }
                var udp = new UDP(th);
                b.Append(CultureInfo.InvariantCulture, $"SPT={udp.SourcePort()} DPT={udp.DestinationPort()} LEN={udp.Length()} ");
                break;
            }
            case H.ICMPv4ProtocolNumber:
            case H.ICMPv6ProtocolNumber:
            {
                string name = ipv6 ? "ICMPv6" : "ICMP";
                byte echoRequest = ipv6 ? (byte)ICMPv6Type.ICMPv6EchoRequest : (byte)ICMPv4Type.ICMPv4Echo;
                byte echoReply = ipv6 ? (byte)ICMPv6Type.ICMPv6EchoReply : (byte)ICMPv4Type.ICMPv4EchoReply;
                b.Append("PROTO=").Append(name).Append(' ');
                if (laterFragment || th.Length < 4)
                {
                    return;
                }
                b.Append(CultureInfo.InvariantCulture, $"TYPE={th[0]} CODE={th[1]} ");
                if ((th[0] == echoRequest || th[0] == echoReply) && th.Length >= 8)
                {
                    b.Append(CultureInfo.InvariantCulture, $"ID={BinaryPrimitives.ReadUInt16BigEndian(th[4..])} SEQ={BinaryPrimitives.ReadUInt16BigEndian(th[6..])} ");
                }
                break;
            }
            default:
                b.Append(CultureInfo.InvariantCulture, $"PROTO={(uint)proto} ");
                break;
        }
    }

    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, SRoute? r, IAddressableEndpoint? addressEP) =>
        ActionOnInterfaces(pkt, hook, r, addressEP, "", "");

    public (RuleVerdict Verdict, int JumpTo) ActionOnInterfaces(PacketBuffer pkt, Hook hook, SRoute? r, IAddressableEndpoint? addressEP, string inNicName, string outNicName)
    {
        LogFunc? logFn = _log;
        if (logFn is null && _stk is not null)
        {
            logFn = Netfilter.StackLog(_stk);
        }
        bool debug = Log.IsLogging(LogLevel.Debug);
        if (logFn is null && !debug)
        {
            return (RuleVerdict.RuleContinue, 0);
        }
        Emit(logFn, debug, pkt, inNicName, outNicName);
        return (RuleVerdict.RuleContinue, 0);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void Emit(LogFunc? logFn, bool debug, PacketBuffer pkt, string inNicName, string outNicName)
    {
        string line = Line(pkt, inNicName, outNicName);
        logFn?.Invoke(Level(), line);
        if (debug)
        {
            Log.Debugf($"netfilter LOG: {line}");
        }
    }
}

/// <summary>NFLOG: accepted and round-tripped, but sends nothing (netfilter.nflogTarget).</summary>
internal sealed class NflogTarget(NetworkProtocolNumber networkProtocol, byte[] raw) : INfTarget
{
    internal readonly byte[] Raw = raw;

    public TargetID Id => new(Netfilter.NFLogTargetName, networkProtocol, 0);

    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, SRoute? r, IAddressableEndpoint? addressEP) => (RuleVerdict.RuleContinue, 0);
}

public static partial class Netfilter
{
    /// <summary>The name of CONNMARK targets (ConnmarkTargetName).</summary>
    public const string ConnmarkTargetName = "CONNMARK";

    private const int ConnmarkOffCtmark = Linux.SizeOfXTEntryTarget, ConnmarkOffCtmask = ConnmarkOffCtmark + 4, ConnmarkOffNfmask = ConnmarkOffCtmask + 4;
    private const int ConnmarkV1OffMode = ConnmarkOffNfmask + 4, ConnmarkV2OffShiftDir = ConnmarkOffNfmask + 4;
    private const int ConnmarkV2OffShiftBits = ConnmarkV2OffShiftDir + 1, ConnmarkV2OffMode = ConnmarkV2OffShiftBits + 1;
    private const int ConnmarkTargetSize = Linux.SizeOfXTEntryTarget + 16;
    internal const byte ConnmarkModeSet = 0, ConnmarkModeSave = 1, ConnmarkModeRestore = 2;
    internal const byte ConnmarkShiftLeft = 0, ConnmarkShiftRight = 1;

    /// <summary>The name of LOG targets (LogTargetName).</summary>
    public const string LogTargetName = "LOG";

    private const int LogTargetSize = Linux.SizeOfXTEntryTarget + 32;
    internal const int LogOffLevel = Linux.SizeOfXTEntryTarget, LogOffPrefix = Linux.SizeOfXTEntryTarget + 2, LogPrefixLen = 30;

    /// <summary>The name of NFLOG targets (NFLogTargetName).</summary>
    public const string NFLogTargetName = "NFLOG";

    private const int NflogTargetSize = Linux.SizeOfXTEntryTarget + 80;
    private const ushort NflogFlagsMask = 1;
    private const int NflogOffFlags = Linux.SizeOfXTEntryTarget + 8, NflogOffPrefix = Linux.SizeOfXTEntryTarget + 12, NflogPrefixLen = 64;

    private static readonly ConditionalWeakTable<TcpipStack, LogFunc> s_stackLogs = [];

    /// <summary>Sets the sink of the LOG target for a stack; null removes it (SetStackLog).</summary>
    public static void SetStackLog(TcpipStack stk, LogFunc? fn)
    {
        if (fn is null)
        {
            s_stackLogs.Remove(stk);
            return;
        }
        s_stackLogs.AddOrUpdate(stk, fn);
    }

    internal static LogFunc? StackLog(TcpipStack stk) => s_stackLogs.TryGetValue(stk, out LogFunc? fn) ? fn : null;

    private static void RegisterXplatTargets()
    {
        foreach (NetworkProtocolNumber p in (ReadOnlySpan<NetworkProtocolNumber>)[H.IPv4ProtocolNumber, H.IPv6ProtocolNumber])
        {
            RegisterTargetMaker(new ConnmarkTargetMaker(p, 1));
            RegisterTargetMaker(new ConnmarkTargetMaker(p, 2));
        }
    }

    private static void RegisterLogTargets()
    {
        RegisterTargetMaker(new LogTargetMaker(H.IPv4ProtocolNumber));
        RegisterTargetMaker(new LogTargetMaker(H.IPv6ProtocolNumber));
    }

    private static void RegisterNflogTargets()
    {
        RegisterTargetMaker(new NflogTargetMaker(H.IPv4ProtocolNumber));
        RegisterTargetMaker(new NflogTargetMaker(H.IPv6ProtocolNumber));
    }

    private sealed class ConnmarkTargetMaker(NetworkProtocolNumber proto, byte rev) : ITargetMaker
    {
        public TargetID Id => new(ConnmarkTargetName, proto, rev);

        public byte[] Marshal(INfTarget tgt)
        {
            var ct = (ConnmarkTarget)tgt;
            var buf = new byte[ConnmarkTargetSize];
            var hdr = new XTEntryTarget { TargetSize = ConnmarkTargetSize, Revision = ct.Rev };
            CopyName(hdr.Name, ConnmarkTargetName);
            Marshaller.MarshalBytes(in hdr, buf);
            BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(ConnmarkOffCtmark), ct.Ctmark);
            BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(ConnmarkOffCtmask), ct.Ctmask);
            BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(ConnmarkOffNfmask), ct.Nfmask);
            if (ct.Rev == 1)
            {
                buf[ConnmarkV1OffMode] = ct.Mode;
                return buf;
            }
            buf[ConnmarkV2OffShiftDir] = ct.ShiftDir;
            buf[ConnmarkV2OffShiftBits] = ct.ShiftBits;
            buf[ConnmarkV2OffMode] = ct.Mode;
            return buf;
        }

        public INfTarget? Unmarshal(ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out SysErr? err)
        {
            if (buf.Length != ConnmarkTargetSize)
            {
                Log.Debugf($"netfilter: CONNMARK rev{rev}: buf has size {buf.Length}, want {ConnmarkTargetSize}");
                err = Syserr.ErrInvalidArgument;
                return null;
            }
            uint ctmark = BinaryPrimitives.ReadUInt32LittleEndian(buf[ConnmarkOffCtmark..]);
            uint ctmask = BinaryPrimitives.ReadUInt32LittleEndian(buf[ConnmarkOffCtmask..]);
            uint nfmask = BinaryPrimitives.ReadUInt32LittleEndian(buf[ConnmarkOffNfmask..]);
            err = null;
            if (rev == 1)
            {
                return new ConnmarkTarget(rev, proto, ctmark, ctmask, nfmask, buf[ConnmarkV1OffMode], 0, 0);
            }
            byte shiftDir = buf[ConnmarkV2OffShiftDir], shiftBits = buf[ConnmarkV2OffShiftBits];
            if (shiftDir > ConnmarkShiftRight || shiftBits >= 32)
            {
                Log.Debugf($"netfilter: CONNMARK rev2: shift direction {shiftDir}, bits {shiftBits}");
                err = Syserr.ErrInvalidArgument;
                return null;
            }
            return new ConnmarkTarget(rev, proto, ctmark, ctmask, nfmask, buf[ConnmarkV2OffMode], shiftDir, shiftBits);
        }
    }

    private sealed class LogTargetMaker(NetworkProtocolNumber proto) : ITargetMaker
    {
        public TargetID Id => new(LogTargetName, proto, 0);

        public byte[] Marshal(INfTarget tgt)
        {
            byte[] buf = (byte[])((LogTarget)tgt).Raw.Clone();
            var hdr = new XTEntryTarget { TargetSize = (ushort)buf.Length };
            CopyName(hdr.Name, LogTargetName);
            Marshaller.MarshalBytes(in hdr, buf);
            return buf;
        }

        public INfTarget? Unmarshal(ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out SysErr? err)
        {
            err = Syserr.ErrInvalidArgument;
            if (buf.Length != LogTargetSize)
            {
                Log.Debugf($"netfilter: LOG: buf has size {buf.Length}, want {LogTargetSize}");
                return null;
            }
            if (buf[LogOffLevel] >= 8)
            {
                Log.Debugf($"netfilter: LOG: invalid level {buf[LogOffLevel]}");
                return null;
            }
            if (buf[LogOffPrefix + LogPrefixLen - 1] != 0)
            {
                Log.Debugf($"netfilter: LOG: prefix has no terminating NUL byte");
                return null;
            }
            err = null;
            return new LogTarget(proto, buf.ToArray());
        }
    }

    private sealed class NflogTargetMaker(NetworkProtocolNumber proto) : ITargetMaker
    {
        public TargetID Id => new(NFLogTargetName, proto, 0);

        public byte[] Marshal(INfTarget tgt)
        {
            byte[] buf = (byte[])((NflogTarget)tgt).Raw.Clone();
            var hdr = new XTEntryTarget { TargetSize = (ushort)buf.Length };
            CopyName(hdr.Name, NFLogTargetName);
            Marshaller.MarshalBytes(in hdr, buf);
            return buf;
        }

        public INfTarget? Unmarshal(ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out SysErr? err)
        {
            err = Syserr.ErrInvalidArgument;
            if (buf.Length != NflogTargetSize)
            {
                Log.Debugf($"netfilter: NFLOG: buf has size {buf.Length}, want {NflogTargetSize}");
                return null;
            }
            ushort flags = BinaryPrimitives.ReadUInt16LittleEndian(buf[NflogOffFlags..]);
            if ((flags & ~NflogFlagsMask) != 0)
            {
                Log.Debugf($"netfilter: NFLOG: invalid flags 0x{flags:x}");
                return null;
            }
            if (buf[NflogOffPrefix + NflogPrefixLen - 1] != 0)
            {
                Log.Debugf($"netfilter: NFLOG: prefix has no terminating NUL byte");
                return null;
            }
            err = null;
            return new NflogTarget(proto, buf.ToArray());
        }
    }
}
