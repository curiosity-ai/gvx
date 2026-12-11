// Port of pkg/sentry/socket/netfilter/set_matcher_xplat.go,
// set_target_xplat.go, ipset_packet_xplat.go, and ipset_sockopt_xplat.go:
// the "set" match, the SET target, and the SO_IP_SET socket option.
//
// Checkpoint hooks are not ported.

using System.Buffers.Binary;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using SRoute = Gvx.Tcpip.Stack.Route;
using H = Gvx.Tcpip.Header.Header;
using IpsetAddr = Gvx.Ipset.Addr;
using IpsetKOpt = Gvx.Ipset.KOpt;
using IpsetPacket = Gvx.Ipset.Packet;
using IpsetPkg = Gvx.Ipset.Ipset;
using IpsetRegistry = Gvx.Ipset.Registry;
using KTask = Gvx.Sentry.Kernel.Task;
using SysErr = Gvx.Syserr.Error;
using TcpipStack = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Sentry.Socket.Netfilter;

/// <summary>A set reference of the set match and target: index, dimension, and flags (setInfo).</summary>
internal readonly record struct SetInfo(ushort Index, byte Dim, byte Flags)
{
    public static SetInfo Parse(ReadOnlySpan<byte> b) => new(BinaryPrimitives.ReadUInt16LittleEndian(b), b[2], b[3]);
}

/// <summary>The references a set match or target holds on its sets (setRefs).</summary>
internal sealed class SetRefs
{
    public IpsetRegistry? Reg;
    private ushort[] _ids = [];
    private int _released;

    public SysErr? Acquire(TcpipStack stk, ReadOnlySpan<SetInfo> infos, bool optional)
    {
        IpsetRegistry? reg = IpsetRegistry.ExistingForStack(stk);
        var taken = new List<ushort>();
        SysErr? Fail(SysErr err)
        {
            foreach (ushort id in taken)
            {
                reg!.PutRef(id);
            }
            return err;
        }
        foreach (SetInfo info in infos)
        {
            if (optional && info.Index == IpsetPkg.InvalidID)
            {
                continue;
            }
            if (reg is null || !reg.GetRef(info.Index))
            {
                Log.Debugf($"netfilter: set: cannot find the set with index {info.Index}");
                return Fail(Syserr.ErrNoFileOrDir);
            }
            taken.Add(info.Index);
        }
        foreach (SetInfo info in infos)
        {
            if (info.Dim > IpsetPkg.DimMax)
            {
                Log.Debugf($"netfilter: set: dimension {info.Dim} is over the limit");
                return Fail(Syserr.ErrRange);
            }
        }
        Reg = reg;
        _ids = [.. taken];
        return null;
    }

    public void Release()
    {
        if (Reg is null || Interlocked.CompareExchange(ref _released, 1, 0) != 0)
        {
            return;
        }
        foreach (ushort id in _ids)
        {
            Reg.PutRef(id);
        }
    }
}

/// <summary>The "set" match, revisions 1 to 4 (netfilter.SetMatcher).</summary>
public sealed class SetMatcher : INfMatcher, IStackBinder, IStackReleaser
{
    internal byte Rev;
    internal byte[] Raw = [];
    internal SetInfo Info;
    internal byte PacketsOp, BytesOp;
    internal ulong PacketsValue, BytesValue;
    internal uint CmdFlags;
    internal readonly SetRefs Refs = new();

    public string Name => "set";

    public byte Revision => Rev;

    SysErr? IStackBinder.BindStack(TcpipStack stk) => Refs.Acquire(stk, [Info], false);

    void IStackReleaser.ReleaseStack() => Refs.Release();

    public bool Match(Hook hook, PacketBuffer pkt, string inputInterfaceName, string outputInterfaceName, out bool hotdrop)
    {
        hotdrop = false;
        IpsetRegistry? reg = Refs.Reg;
        if (reg is null)
        {
            return false;
        }
        if (!Netfilter.IpsetPacketOf(pkt, out IpsetPacket p))
        {
            hotdrop = true;
            return false;
        }
        var opt = new IpsetKOpt { Dim = Info.Dim, Flags = Info.Flags, Timeout = IpsetPkg.NoTimeout };
        if (Rev is Netfilter.SetMatchRevision3 or Netfilter.SetMatchRevision4)
        {
            opt.CmdFlags = CmdFlags;
            (opt.PacketsOp, opt.PacketsValue) = (PacketsOp, PacketsValue);
            (opt.BytesOp, opt.BytesValue) = (BytesOp, BytesValue);
            if (PacketsOp != IpsetPkg.CounterNone || BytesOp != IpsetPkg.CounterNone)
            {
                opt.CmdFlags |= IpsetPkg.FlagMatchCounters;
            }
        }
        else if ((opt.Flags & IpsetPkg.KReturnNomatch) != 0)
        {
            opt.CmdFlags |= IpsetPkg.FlagReturnNomatch;
        }
        return Netfilter.SetTest(reg, Info, p, ref opt);
    }
}

/// <summary>The SET target, revisions 1 to 3 (netfilter.setTarget).</summary>
internal sealed class SetTarget : INfTarget, IStackBinder, IStackReleaser
{
    internal byte Rev;
    internal NetworkProtocolNumber NetworkProtocol;
    internal byte[] Raw = [];
    internal SetInfo Add, Del, MapSet;
    internal uint Flags, Timeout;
    internal readonly SetRefs Refs = new();

    public TargetID Id => new(Netfilter.SetTargetName, NetworkProtocol, Rev);

    SysErr? IStackBinder.BindStack(TcpipStack stk) => Refs.Acquire(stk, [Add, Del, MapSet], true);

    void IStackReleaser.ReleaseStack() => Refs.Release();

    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, SRoute? r, IAddressableEndpoint? addressEP)
    {
        IpsetRegistry? reg = Refs.Reg;
        if (reg is null || !Netfilter.IpsetPacketOf(pkt, out IpsetPacket p))
        {
            return (RuleVerdict.RuleContinue, 0);
        }
        if (Add.Index != IpsetPkg.InvalidID)
        {
            var opt = new IpsetKOpt { Dim = Add.Dim, Flags = Add.Flags, CmdFlags = Flags, Timeout = Timeout };
            if (opt.Timeout != IpsetPkg.NoTimeout)
            {
                opt.Timeout = Math.Min(opt.Timeout, Netfilter.IpsetMaxTimeout);
            }
            reg.Add(Add.Index, p, ref opt);
        }
        if (Del.Index != IpsetPkg.InvalidID)
        {
            var opt = new IpsetKOpt { Dim = Del.Dim, Flags = Del.Flags, Timeout = IpsetPkg.NoTimeout };
            reg.Del(Del.Index, p, ref opt);
        }
        if (Rev == Netfilter.SetTargetRevision3 && MapSet.Index != IpsetPkg.InvalidID)
        {
            const uint mapFlags = IpsetPkg.FlagMapSkbmark | IpsetPkg.FlagMapSkbprio | IpsetPkg.FlagMapSkbqueue;
            var opt = new IpsetKOpt { Dim = MapSet.Dim, Flags = MapSet.Flags, CmdFlags = Flags & mapFlags, Timeout = IpsetPkg.NoTimeout };
            if (Netfilter.SetTest(reg, MapSet, p, ref opt) && (opt.CmdFlags & IpsetPkg.FlagMapSkbmark) != 0)
            {
                pkt.Mark = (pkt.Mark & ~opt.SkbInfo.MarkMask) ^ opt.SkbInfo.Mark;
            }
        }
        return (RuleVerdict.RuleContinue, 0);
    }
}

public static partial class Netfilter
{
    internal const byte SetMatchRevision1 = 1, SetMatchRevision2 = 2, SetMatchRevision3 = 3, SetMatchRevision4 = 4;
    private const int SetInfoSize = 4;
    private const int SetMatchSizeV1 = SetInfoSize, SetMatchSizeV3 = 44, SetMatchSizeV4 = 44;
    private const int SetV3OffPacketsOp = 8, SetV3OffPacketsValue = 16, SetV3OffBytesOp = 24, SetV3OffBytesValue = 32;
    private const int SetOffFlags = 40;
    private const int SetV4OffPacketsValue = 8, SetV4OffPacketsOp = 16, SetV4OffBytesValue = 24, SetV4OffBytesOp = 32;

    /// <summary>The name of SET targets (SetTargetName).</summary>
    public const string SetTargetName = "SET";

    internal const byte SetTargetRevision1 = 1, SetTargetRevision2 = 2, SetTargetRevision3 = 3;
    private const int SetTargetOffAdd = Linux.SizeOfXTEntryTarget, SetTargetOffDel = SetTargetOffAdd + SetInfoSize;
    private const int SetTargetV2OffFlags = SetTargetOffDel + SetInfoSize, SetTargetV2OffTimeout = SetTargetV2OffFlags + 4;
    private const int SetTargetV3OffMap = SetTargetOffDel + SetInfoSize, SetTargetV3OffFlags = SetTargetV3OffMap + SetInfoSize;
    private const int SetTargetV3OffTimeout = SetTargetV3OffFlags + 4;
    private const int SetTargetSizeV1 = Linux.SizeOfXTEntryTarget + 8, SetTargetSizeV2 = Linux.SizeOfXTEntryTarget + 16, SetTargetSizeV3 = Linux.SizeOfXTEntryTarget + 24;
    internal const uint IpsetMaxTimeout = (uint.MaxValue >> 1) / 1000;

    /// <summary>The getsockopt option of the ipset kernel interface (SO_IP_SET).</summary>
    public const int SO_IP_SET = 83;

    private const uint IpSetOpGetByName = 0x00000006, IpSetOpGetByIndex = 0x00000007, IpSetOpGetFName = 0x00000008, IpSetOpVersion = 0x00000100;
    private const int IpSetReqOpSize = 4, IpSetReqVersionSize = 8, IpSetReqOffVersion = 4;
    private const int IpSetNameIndexSize = IpsetPkg.MaxNameLen;
    private const int IpSetReqGetSetSize = 8 + IpSetNameIndexSize, IpSetReqGetFamilySize = 12 + IpSetNameIndexSize;
    private const int IpSetReqOffFamily = 8, IpSetReqOffSet = 8, IpSetReqFamilyOffSet = 12;

    private const byte IpsetProtoICMP = 1, IpsetProtoTCP = 6, IpsetProtoUDP = 17, IpsetProtoICMPv6 = 58, IpsetProtoSCTP = 132, IpsetProtoUDPLite = 136;
    private const byte IpsetExtHopByHop = 0, IpsetExtRouting = 43, IpsetExtFragment = 44, IpsetExtAuth = 51, IpsetExtNone = 59, IpsetExtDestOpts = 60;
    private const int IpsetSCTPPortsSize = 12, IpsetICMPSize = 8, IpsetFragmentSize = 8;

    private static void RegisterSetMatchers()
    {
        foreach (byte rev in (ReadOnlySpan<byte>)[SetMatchRevision1, SetMatchRevision2, SetMatchRevision3, SetMatchRevision4])
        {
            RegisterMatchMaker(new SetMarshaler(rev));
        }
    }

    private static void RegisterSetTargets()
    {
        foreach (NetworkProtocolNumber p in (ReadOnlySpan<NetworkProtocolNumber>)[H.IPv4ProtocolNumber, H.IPv6ProtocolNumber])
        {
            foreach (byte rev in (ReadOnlySpan<byte>)[SetTargetRevision1, SetTargetRevision2, SetTargetRevision3])
            {
                RegisterTargetMaker(new SetTargetMaker(p, rev));
            }
        }
    }

    internal static bool SetTest(IpsetRegistry reg, SetInfo info, in IpsetPacket p, ref IpsetKOpt opt) =>
        (reg.Test(info.Index, p, ref opt) > 0) != ((info.Flags & IpsetPkg.KInvMatch) != 0);

    private static int SetMatchSize(byte rev) => rev switch
    {
        SetMatchRevision3 => SetMatchSizeV3,
        SetMatchRevision4 => SetMatchSizeV4,
        _ => SetMatchSizeV1,
    };

    private sealed class SetMarshaler(byte rev) : IMatchMaker
    {
        public string Name => "set";

        public byte Revision => rev;

        public byte[] Marshal(INfMatcher mr)
        {
            var sm = (SetMatcher)mr;
            byte[] buf = MarshalEntryMatch("set", sm.Raw);
            buf[RevisionOffset] = sm.Rev;
            return buf;
        }

        public IMatcher? Unmarshal(IIDMapper mapper, TcpipStack? stk, ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out string? err)
        {
            int want = AlignUp8(SetMatchSize(rev));
            if (buf.Length != want)
            {
                err = $"set rev{rev}: buf has size {buf.Length}, want {want}";
                return null;
            }
            var sm = new SetMatcher { Rev = rev, Raw = buf.ToArray(), Info = SetInfo.Parse(buf) };
            if (rev == SetMatchRevision3)
            {
                (sm.PacketsOp, sm.PacketsValue) = (buf[SetV3OffPacketsOp], BinaryPrimitives.ReadUInt64LittleEndian(buf[SetV3OffPacketsValue..]));
                (sm.BytesOp, sm.BytesValue) = (buf[SetV3OffBytesOp], BinaryPrimitives.ReadUInt64LittleEndian(buf[SetV3OffBytesValue..]));
                sm.CmdFlags = BinaryPrimitives.ReadUInt32LittleEndian(buf[SetOffFlags..]);
            }
            else if (rev == SetMatchRevision4)
            {
                (sm.PacketsOp, sm.PacketsValue) = (buf[SetV4OffPacketsOp], BinaryPrimitives.ReadUInt64LittleEndian(buf[SetV4OffPacketsValue..]));
                (sm.BytesOp, sm.BytesValue) = (buf[SetV4OffBytesOp], BinaryPrimitives.ReadUInt64LittleEndian(buf[SetV4OffBytesValue..]));
                sm.CmdFlags = BinaryPrimitives.ReadUInt32LittleEndian(buf[SetOffFlags..]);
            }
            err = null;
            return sm;
        }
    }

    private sealed class SetTargetMaker(NetworkProtocolNumber proto, byte rev) : ITargetMaker
    {
        public TargetID Id => new(SetTargetName, proto, rev);

        public byte[] Marshal(INfTarget tgt)
        {
            var st = (SetTarget)tgt;
            byte[] buf = (byte[])st.Raw.Clone();
            var hdr = new XTEntryTarget { TargetSize = (ushort)buf.Length, Revision = st.Rev };
            CopyName(hdr.Name, SetTargetName);
            Marshaller.MarshalBytes(in hdr, buf);
            return buf;
        }

        public INfTarget? Unmarshal(ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out SysErr? err)
        {
            int want = rev switch
            {
                SetTargetRevision1 => SetTargetSizeV1,
                SetTargetRevision2 => SetTargetSizeV2,
                _ => SetTargetSizeV3,
            };
            if (buf.Length != want)
            {
                Log.Debugf($"netfilter: SET rev{rev}: buf has size {buf.Length}, want {want}");
                err = Syserr.ErrInvalidArgument;
                return null;
            }
            var st = new SetTarget
            {
                Rev = rev,
                NetworkProtocol = proto,
                Raw = buf.ToArray(),
                Timeout = IpsetPkg.NoTimeout,
                Add = SetInfo.Parse(buf[SetTargetOffAdd..]),
                Del = SetInfo.Parse(buf[SetTargetOffDel..]),
                MapSet = new SetInfo(IpsetPkg.InvalidID, 0, 0),
            };
            if (rev == SetTargetRevision2)
            {
                st.Flags = BinaryPrimitives.ReadUInt32LittleEndian(buf[SetTargetV2OffFlags..]);
                st.Timeout = BinaryPrimitives.ReadUInt32LittleEndian(buf[SetTargetV2OffTimeout..]);
            }
            else if (rev == SetTargetRevision3)
            {
                st.MapSet = SetInfo.Parse(buf[SetTargetV3OffMap..]);
                st.Flags = BinaryPrimitives.ReadUInt32LittleEndian(buf[SetTargetV3OffFlags..]);
                st.Timeout = BinaryPrimitives.ReadUInt32LittleEndian(buf[SetTargetV3OffTimeout..]);
            }
            err = null;
            return st;
        }
    }

    /// <summary>The packet fields the ipset types read (ipsetPacket).</summary>
    internal static bool IpsetPacketOf(PacketBuffer pkt, out IpsetPacket p)
    {
        p = new IpsetPacket { Len = (uint)Math.Max(pkt.Size() - pkt.LinkHeader().Slice().Length, 0) };
        Span<byte> nh = pkt.NetworkHeader().Slice();
        switch (pkt.NetworkProtocolNumber)
        {
            case H.IPv4ProtocolNumber:
            {
                if (nh.Length < H.IPv4MinimumSize)
                {
                    p = default;
                    return false;
                }
                p.Family = IpsetPkg.FamilyIPv4;
                p.Src = IpsetAddr.FromBytes(nh.Slice(12, 4));
                p.Dst = IpsetAddr.FromBytes(nh.Slice(16, 4));
                byte proto = nh[9];
                if (proto == 0)
                {
                    return true;
                }
                ushort fragOff = (ushort)(BinaryPrimitives.ReadUInt16BigEndian(nh[6..]) << 3);
                if (fragOff != 0)
                {
                    switch (proto)
                    {
                        case IpsetProtoTCP:
                        case IpsetProtoSCTP:
                        case IpsetProtoUDP:
                        case IpsetProtoUDPLite:
                        case IpsetProtoICMP:
                            return true;
                    }
                    (p.Proto, p.PortsOK) = (proto, true);
                    return true;
                }
                IpsetFillPorts(pkt, 0, proto, ref p);
                return true;
            }
            case H.IPv6ProtocolNumber:
                if (nh.Length < H.IPv6MinimumSize)
                {
                    p = default;
                    return false;
                }
                p.Family = IpsetPkg.FamilyIPv6;
                p.Src = IpsetAddr.FromBytes(nh.Slice(8, 16));
                p.Dst = IpsetAddr.FromBytes(nh.Slice(24, 16));
                IpsetPorts6(pkt, nh, ref p);
                return true;
            default:
                p = default;
                return false;
        }
    }

    private static void IpsetPorts6(PacketBuffer pkt, Span<byte> netHdr, ref IpsetPacket p)
    {
        byte next = netHdr[6];
        int off = H.IPv6MinimumSize;
        int skip = 0;
        while (true)
        {
            switch (next)
            {
                case IpsetExtHopByHop:
                case IpsetExtRouting:
                case IpsetExtDestOpts:
                case IpsetExtAuth:
                {
                    if (off + 2 > netHdr.Length)
                    {
                        return;
                    }
                    int length = (netHdr[off + 1] + 1) * 8;
                    if (next == IpsetExtAuth)
                    {
                        length = (netHdr[off + 1] + 2) * 4;
                    }
                    next = netHdr[off];
                    off += length;
                    if (off > netHdr.Length)
                    {
                        return;
                    }
                    continue;
                }
                case IpsetExtFragment:
                {
                    Span<byte> frag;
                    if (off + IpsetFragmentSize <= netHdr.Length)
                    {
                        frag = netHdr.Slice(off, IpsetFragmentSize);
                        off += IpsetFragmentSize;
                    }
                    else if (off == netHdr.Length)
                    {
                        if (!pkt.Data().PullUp(IpsetFragmentSize, out Span<byte> b))
                        {
                            return;
                        }
                        frag = b[..IpsetFragmentSize];
                        skip = IpsetFragmentSize;
                    }
                    else
                    {
                        return;
                    }
                    if ((BinaryPrimitives.ReadUInt16BigEndian(frag[2..]) & ~7) != 0)
                    {
                        p.Proto = IpsetExtFragment;
                        return;
                    }
                    next = frag[0];
                    continue;
                }
                case IpsetExtNone:
                    return;
            }
            break;
        }
        IpsetFillPorts(pkt, skip, next, ref p);
    }

    private static void IpsetFillPorts(PacketBuffer pkt, int skip, byte proto, ref IpsetPacket p)
    {
        int need = proto switch
        {
            IpsetProtoTCP => H.TCPMinimumSize,
            IpsetProtoSCTP => IpsetSCTPPortsSize,
            IpsetProtoUDP or IpsetProtoUDPLite => H.UDPMinimumSize,
            IpsetProtoICMP or IpsetProtoICMPv6 => IpsetICMPSize,
            _ => 0,
        };
        if (need == 0)
        {
            (p.Proto, p.PortsOK) = (proto, true);
            return;
        }
        Span<byte> b;
        Span<byte> hdr = pkt.TransportHeader().Slice();
        if (hdr.Length > 0 && skip == 0)
        {
            if (hdr.Length < need)
            {
                return;
            }
            b = hdr;
        }
        else
        {
            if (!pkt.Data().PullUp(skip + need, out Span<byte> d))
            {
                return;
            }
            b = d[skip..];
        }
        if (proto is IpsetProtoICMP or IpsetProtoICMPv6)
        {
            p.SrcPort = (ushort)((b[0] << 8) | b[1]);
            p.DstPort = p.SrcPort;
        }
        else
        {
            p.SrcPort = BinaryPrimitives.ReadUInt16BigEndian(b);
            p.DstPort = BinaryPrimitives.ReadUInt16BigEndian(b[2..]);
        }
        (p.Proto, p.PortsOK) = (proto, true);
    }

    /// <summary>Answers SO_IP_SET, the ipset getsockopt of the iptables set match (IPSetSockOpt).</summary>
    public static SysErr? IPSetSockOpt(KTask t, TcpipStack stk, Addr outPtr, long outLen, out IMarshallable? value)
    {
        value = null;
        if (outLen < IpSetReqOpSize)
        {
            return Syserr.ErrInvalidArgument;
        }
        var data = new byte[outLen];
        Errno cerr = t.CopyInBytes(outPtr, data, out _);
        if (cerr != Errno.NOERRNO)
        {
            return Syserr.FromError(cerr);
        }
        if (IpSetGet(IpsetRegistry.ExistingForStack(stk), data) is { } err)
        {
            return err;
        }
        value = new OptBytes(data);
        return null;
    }

    /// <summary>Handles one SO_IP_SET request in place (ipSetGet).</summary>
    internal static SysErr? IpSetGet(IpsetRegistry? reg, byte[] data)
    {
        int outLen = data.Length;
        uint op = BinaryPrimitives.ReadUInt32LittleEndian(data);
        if (op < IpSetOpVersion)
        {
            if (outLen < IpSetReqVersionSize)
            {
                return Syserr.ErrInvalidArgument;
            }
            if (BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(IpSetReqOffVersion)) < IpsetPkg.ProtocolVersionMin)
            {
                return Syserr.ErrProtocol;
            }
        }
        switch (op)
        {
            case IpSetOpVersion:
                if (outLen != IpSetReqVersionSize)
                {
                    return Syserr.ErrInvalidArgument;
                }
                BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(IpSetReqOffVersion), IpsetPkg.ProtocolVersion);
                return null;
            case IpSetOpGetByName:
            {
                if (outLen != IpSetReqGetSetSize)
                {
                    return Syserr.ErrInvalidArgument;
                }
                (ushort id, _) = LookupSetByName(reg, data.AsSpan(IpSetReqOffSet, IpSetNameIndexSize));
                BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(IpSetReqOffSet), id);
                return null;
            }
            case IpSetOpGetFName:
            {
                if (outLen != IpSetReqGetFamilySize)
                {
                    return Syserr.ErrInvalidArgument;
                }
                (ushort id, byte family) = LookupSetByName(reg, data.AsSpan(IpSetReqFamilyOffSet, IpSetNameIndexSize));
                BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(IpSetReqFamilyOffSet), id);
                if (id != IpsetPkg.InvalidID)
                {
                    BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(IpSetReqOffFamily), family);
                }
                return null;
            }
            case IpSetOpGetByIndex:
            {
                if (outLen != IpSetReqGetSetSize)
                {
                    return Syserr.ErrInvalidArgument;
                }
                ushort index = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(IpSetReqOffSet));
                int limit = reg?.Len() ?? IpsetPkg.DefaultMaxSets;
                if (index >= limit)
                {
                    return Syserr.ErrInvalidArgument;
                }
                string name = "";
                if (reg is not null)
                {
                    reg.NameByIndex(index, out name);
                }
                Span<byte> field = data.AsSpan(IpSetReqOffSet, IpSetNameIndexSize);
                int n = Math.Min(name.Length, field.Length);
                for (int i = 0; i < n; i++)
                {
                    field[i] = (byte)name[i];
                }
                data[IpSetReqOffSet + n] = 0;
                return null;
            }
            default:
                return Syserr.ErrInvalidDataMessage;
        }
    }

    private static (ushort Id, byte Family) LookupSetByName(IpsetRegistry? reg, ReadOnlySpan<byte> field)
    {
        string name = CString(field[..^1]);
        if (reg is null || !reg.Lookup(name, out ushort id, out byte family))
        {
            return (IpsetPkg.InvalidID, 0);
        }
        return (id, family);
    }
}
