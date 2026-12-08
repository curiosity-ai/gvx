// Port of pkg/sentry/socket/netfilter/targets.go, goto_xplat.go,
// ct_target.go, mark_target.go, snat.go, dnat.go, masquerade.go, and the
// DNAT revision 2 maker of zz_extensions_xplat.go.
//
// Go wraps the stack's targets by embedding them. Here each wrapper holds
// the stack target and forwards Action to it. Wrappers are records, so that
// Table.DeepEqual compares them by value as reflect.DeepEqual does.

using System.Buffers.Binary;
using Gvx.Abi;
using Gvx.Marshalling;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using SRoute = Gvx.Tcpip.Stack.Route;
using H = Gvx.Tcpip.Header.Header;
using SysErr = Gvx.Syserr.Error;

namespace Gvx.Sentry.Socket.Netfilter;

/// <summary>ACCEPT (netfilter.acceptTarget).</summary>
internal sealed record NfAcceptTarget(AcceptTarget Inner) : INfTarget
{
    public TargetID Id => new("", Inner.NetworkProtocol, 0);

    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, SRoute? r, IAddressableEndpoint? addressEP) => (RuleVerdict.RuleAccept, 0);
}

/// <summary>DROP (netfilter.dropTarget).</summary>
internal sealed record NfDropTarget(DropTarget Inner) : INfTarget
{
    public TargetID Id => new("", Inner.NetworkProtocol, 0);

    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, SRoute? r, IAddressableEndpoint? addressEP) => (RuleVerdict.RuleDrop, 0);
}

/// <summary>An ERROR target (netfilter.errorTarget).</summary>
internal sealed record NfErrorTarget(ErrorTarget Inner) : INfTarget
{
    public TargetID Id => new(Netfilter.ErrorTargetName, Inner.NetworkProtocol, 0);

    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, SRoute? r, IAddressableEndpoint? addressEP) => Inner.Action(pkt, hook, r, addressEP);
}

/// <summary>The head of a user chain (netfilter.userChainTarget).</summary>
internal sealed record NfUserChainTarget(UserChainTarget Inner) : INfTarget
{
    public TargetID Id => new(Netfilter.ErrorTargetName, Inner.NetworkProtocol, 0);

    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, SRoute? r, IAddressableEndpoint? addressEP) => Inner.Action(pkt, hook, r, addressEP);
}

/// <summary>RETURN (netfilter.returnTarget).</summary>
internal sealed record NfReturnTarget(ReturnTarget Inner) : INfTarget
{
    public TargetID Id => new("", Inner.NetworkProtocol, 0);

    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, SRoute? r, IAddressableEndpoint? addressEP) => (RuleVerdict.RuleReturn, 0);
}

/// <summary>REDIRECT; Addr round-trips to userspace but has no effect (netfilter.redirectTarget).</summary>
internal sealed record NfRedirectTarget(RedirectTarget Inner, Address Addr) : INfTarget
{
    public TargetID Id => new(Netfilter.RedirectTargetName, Inner.NetworkProtocol, 0);

    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, SRoute? r, IAddressableEndpoint? addressEP) => Inner.Action(pkt, hook, r, addressEP);
}

/// <summary>A CT target for conntrack zones (netfilter.ctTarget).</summary>
internal sealed record NfCTTarget(CTTarget Inner) : INfTarget
{
    public TargetID Id => new(Netfilter.CTTargetName, Inner.NetworkProtocol, 0);

    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, SRoute? r, IAddressableEndpoint? addressEP) => (RuleVerdict.RuleAccept, 0);
}

/// <summary>
/// A jump to a user chain (netfilter.JumpTarget). Offset is the byte offset of
/// the rule on the wire; SetEntries resolves it to RuleNum.
/// </summary>
public sealed record JumpTarget : INfTarget
{
    /// <summary>The byte offset of the rule to jump to.</summary>
    public uint Offset { get; set; }

    /// <summary>The rule to jump to.</summary>
    public int RuleNum { get; set; }

    /// <summary>The network protocol of the target.</summary>
    public NetworkProtocolNumber NetworkProtocol { get; set; }

    TargetID INfTarget.Id => new("", NetworkProtocol, 0);

    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, SRoute? r, IAddressableEndpoint? addressEP) => (RuleVerdict.RuleJump, RuleNum);
}

/// <summary>A "-g chain" rule: a jump without a return address (netfilter.GotoTarget).</summary>
public sealed record GotoTarget(JumpTarget Jump) : INfTarget
{
    TargetID INfTarget.Id => new("", Jump.NetworkProtocol, 0);

    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, SRoute? r, IAddressableEndpoint? addressEP) => (RuleVerdict.RuleGoto, Jump.RuleNum);
}

/// <summary>REJECT for IPv4; SetEntries sets the handler (netfilter.rejectIPv4Target).</summary>
internal sealed record NfRejectIPv4Target(RejectIPv4Target Inner) : INfTarget
{
    public TargetID Id => new(Netfilter.RejectTargetName, H.IPv4ProtocolNumber, 0);

    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, SRoute? r, IAddressableEndpoint? addressEP) => Inner.Action(pkt, hook, r, addressEP);
}

/// <summary>REJECT for IPv6; SetEntries sets the handler (netfilter.rejectIPv6Target).</summary>
internal sealed record NfRejectIPv6Target(RejectIPv6Target Inner) : INfTarget
{
    public TargetID Id => new(Netfilter.RejectTargetName, H.IPv6ProtocolNumber, 0);

    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, SRoute? r, IAddressableEndpoint? addressEP) => Inner.Action(pkt, hook, r, addressEP);
}

/// <summary>MARK (netfilter.markTarget).</summary>
internal sealed record NfMarkTarget(uint Mark, uint Mask, NetworkProtocolNumber NetworkProtocol) : INfTarget
{
    public TargetID Id => new(Netfilter.MarkTargetName, NetworkProtocol, Netfilter.MarkTargetRevision);

    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, SRoute? r, IAddressableEndpoint? addressEP)
    {
        pkt.Mark = (pkt.Mark & ~Mask) ^ Mark;
        return (RuleVerdict.RuleContinue, 0);
    }
}

/// <summary>SNAT with the revision it came in (netfilter.snatTarget).</summary>
internal sealed record NfSNATTarget(SNATTarget Inner, byte Revision) : INfTarget
{
    public TargetID Id => new(Netfilter.SNATTargetName, Inner.NetworkProtocol, Revision);

    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, SRoute? r, IAddressableEndpoint? addressEP) => Inner.Action(pkt, hook, r, addressEP);
}

/// <summary>DNAT with the revision it came in (netfilter.dnatTarget).</summary>
internal sealed record NfDNATTarget(DNATTarget Inner, byte Revision) : INfTarget, IDNATTargetMarker
{
    /// <summary>The wrapper embeds DNATTarget in Go, so it is a DNAT target too (IsDNATTarget).</summary>
    public bool IsDNATTarget() => true;

    public TargetID Id => new(Netfilter.DNATTargetName, Inner.NetworkProtocol, Revision);

    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, SRoute? r, IAddressableEndpoint? addressEP) => Inner.Action(pkt, hook, r, addressEP);
}

/// <summary>MASQUERADE; Raw holds the bytes userspace gave (netfilter.masqueradeTarget).</summary>
internal sealed record NfMasqueradeTarget(MasqueradeTarget Inner, byte[] Raw) : INfTarget
{
    public TargetID Id => new(Netfilter.MasqueradeTargetName, Inner.NetworkProtocol, 0);

    public (RuleVerdict Verdict, int JumpTo) Action(PacketBuffer pkt, Hook hook, SRoute? r, IAddressableEndpoint? addressEP) => Inner.Action(pkt, hook, r, addressEP);

    public bool Equals(NfMasqueradeTarget? o) => o is not null && Inner.Equals(o.Inner) && Raw.AsSpan().SequenceEqual(o.Raw);

    public override int GetHashCode() => Inner.GetHashCode();
}

public static partial class Netfilter
{
    /// <summary>The name of ERROR targets, which also head user chains (ErrorTargetName).</summary>
    public const string ErrorTargetName = "ERROR";

    /// <summary>The name of REDIRECT targets (RedirectTargetName).</summary>
    public const string RedirectTargetName = "REDIRECT";

    /// <summary>The name of REJECT targets (RejectTargetName).</summary>
    public const string RejectTargetName = "REJECT";

    /// <summary>The name of CT targets (CTTargetName).</summary>
    public const string CTTargetName = "CT";

    /// <summary>The name of MARK targets (MarkTargetName).</summary>
    public const string MarkTargetName = "MARK";

    internal const byte MarkTargetRevision = 2;

    /// <summary>The name of SNAT targets (SNATTargetName).</summary>
    public const string SNATTargetName = "SNAT";

    /// <summary>The name of DNAT targets (DNATTargetName).</summary>
    public const string DNATTargetName = "DNAT";

    /// <summary>The name of MASQUERADE targets (MasqueradeTargetName).</summary>
    public const string MasqueradeTargetName = "MASQUERADE";

    /// <summary>The goto flag of struct ipt_ip (iptFGoto).</summary>
    internal const byte IptFGoto = 0x02;

    /// <summary>Converts a port from network to host order (ntohs).</summary>
    internal static ushort Ntohs(ushort port) => BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(port) : port;

    /// <summary>Converts a port from host to network order (htons).</summary>
    internal static ushort Htons(ushort port) => Ntohs(port);

    internal static bool Same(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b) => a.SequenceEqual(b);

    private static void RegisterTargets()
    {
        foreach (NetworkProtocolNumber p in (ReadOnlySpan<NetworkProtocolNumber>)[H.IPv4ProtocolNumber, H.IPv6ProtocolNumber])
        {
            RegisterTargetMaker(new StandardTargetMaker(p));
        }
        foreach (NetworkProtocolNumber p in (ReadOnlySpan<NetworkProtocolNumber>)[H.IPv4ProtocolNumber, H.IPv6ProtocolNumber])
        {
            RegisterTargetMaker(new ErrorTargetMaker(p));
        }
        RegisterTargetMaker(new RedirectTargetMaker(H.IPv4ProtocolNumber));
        RegisterTargetMaker(new NfNATTargetMaker(H.IPv6ProtocolNumber));
        RegisterTargetMaker(new SnatTargetMakerV4(H.IPv4ProtocolNumber));
        RegisterTargetMaker(new NatTargetMakerR1(H.IPv4ProtocolNumber, dnat: false));
        RegisterTargetMaker(new NatTargetMakerR1(H.IPv6ProtocolNumber, dnat: false));
        RegisterTargetMaker(new NatTargetMakerR2(H.IPv4ProtocolNumber, dnat: false));
        RegisterTargetMaker(new NatTargetMakerR2(H.IPv6ProtocolNumber, dnat: false));
        RegisterTargetMaker(new MasqueradeTargetMaker(H.IPv4ProtocolNumber));
        RegisterTargetMaker(new MasqueradeTargetMaker(H.IPv6ProtocolNumber));
        RegisterTargetMaker(new CtTargetMaker(H.IPv4ProtocolNumber));
        RegisterTargetMaker(new CtTargetMaker(H.IPv6ProtocolNumber));
        RegisterTargetMaker(new DnatTargetMakerV4(H.IPv4ProtocolNumber));
        RegisterTargetMaker(new NatTargetMakerR1(H.IPv4ProtocolNumber, dnat: true));
        RegisterTargetMaker(new NatTargetMakerR1(H.IPv6ProtocolNumber, dnat: true));
        RegisterTargetMaker(new NatTargetMakerR2(H.IPv4ProtocolNumber, dnat: true));
        RegisterTargetMaker(new NatTargetMakerR2(H.IPv6ProtocolNumber, dnat: true));
        RegisterTargetMaker(new RejectTargetMaker(H.IPv4ProtocolNumber));
        RegisterTargetMaker(new RejectTargetMaker(H.IPv6ProtocolNumber));
    }

    private static void RegisterMarkTargets()
    {
        RegisterTargetMaker(new MarkTargetMaker(H.IPv4ProtocolNumber));
        RegisterTargetMaker(new MarkTargetMaker(H.IPv6ProtocolNumber));
    }

    /// <summary>
    /// Replaces the DNAT revision 2 makers with ones that report the full
    /// XTNATTargetV2 size (the init of zz_extensions_xplat.go).
    /// </summary>
    private static void RegisterDnatR2Override()
    {
        foreach (NetworkProtocolNumber p in (ReadOnlySpan<NetworkProtocolNumber>)[H.IPv4ProtocolNumber, H.IPv6ProtocolNumber])
        {
            var tm = new NatTargetMakerR2(p, dnat: true, fullSize: true);
            s_targetMakers[tm.Id] = tm;
        }
    }

    /// <summary>Converts a standard verdict to a target (translateToStandardTarget).</summary>
    internal static INfTarget? TranslateToStandardTarget(int val, NetworkProtocolNumber netProto, out SysErr? err)
    {
        err = null;
        switch (val)
        {
            case -Linux.NF_ACCEPT - 1:
                return new NfAcceptTarget(new AcceptTarget(netProto));
            case -Linux.NF_DROP - 1:
                return new NfDropTarget(new DropTarget(netProto));
            case -Linux.NF_QUEUE - 1:
                Log.Debugf($"netfilter: unsupported iptables verdict QUEUE");
                err = Syserr.ErrInvalidArgument;
                return null;
            case Linux.NF_RETURN:
                return new NfReturnTarget(new ReturnTarget(netProto));
            default:
                Log.Debugf($"netfilter: unknown iptables verdict {val}");
                err = Syserr.ErrInvalidArgument;
                return null;
        }
    }

    /// <summary>Parses the target of a rule from optVal, which holds only the target (parseTarget).</summary>
    internal static INfTarget? ParseTarget(in IPHeaderFilter filter, ReadOnlySpan<byte> optVal, bool ipv6, string tableName, out SysErr? err)
    {
        _ = ipv6;
        if (optVal.Length < Linux.SizeOfXTEntryTarget)
        {
            Log.Debugf($"netfilter: optVal has insufficient size for entry target {optVal.Length}");
            err = Syserr.ErrInvalidArgument;
            return null;
        }
        Marshaller.UnmarshalBytes(out XTEntryTarget target, optVal);
        string name = CString(target.Name);
        string want = TargetTable(name);
        if (want != "" && want != tableName)
        {
            Log.Debugf($"netfilter: target {GoText.Quote(name)} is only valid in the {want} table, not {tableName}");
            err = Syserr.ErrInvalidArgument;
            return null;
        }
        return UnmarshalTarget(target, filter, optVal, out err);
    }

    /// <summary>The name of the target in optVal, or "" (targetName).</summary>
    internal static string TargetName(ReadOnlySpan<byte> optVal)
    {
        if (optVal.Length < Linux.SizeOfXTEntryTarget)
        {
            return "";
        }
        Marshaller.UnmarshalBytes(out XTEntryTarget target, optVal);
        return CString(target.Name);
    }

    /// <summary>Turns a jump into a goto when the entry has the goto flag (applyGoto).</summary>
    internal static ITarget ApplyGoto(ITarget target, byte flags, byte gotoFlag) =>
        target is JumpTarget jump && (flags & gotoFlag) != 0 ? new GotoTarget(jump with { }) : target;

    /// <summary>The goto flag of the entry of a rule (gotoFlags).</summary>
    internal static byte GotoFlags(ITarget target, byte gotoFlag) => target is GotoTarget ? gotoFlag : (byte)0;

    /// <summary>The jump of a jump or goto target (asJumpTarget).</summary>
    internal static JumpTarget? AsJumpTarget(ITarget? target) => target switch
    {
        JumpTarget j => j,
        GotoTarget g => g.Jump,
        _ => null,
    };

    /// <summary>Marshals a target; a goto travels as a jump with the flag in the entry (marshalTargetForWire).</summary>
    internal static byte[] MarshalTargetForWire(ITarget target) =>
        target is GotoTarget gt ? MarshalTarget(gt.Jump) : MarshalTarget(target);

    private sealed class StandardTargetMaker(NetworkProtocolNumber proto) : ITargetMaker
    {
        public TargetID Id => new("", proto, 0);

        public byte[] Marshal(INfTarget target)
        {
            int verdict = target switch
            {
                NfAcceptTarget => -Linux.NF_ACCEPT - 1,
                NfDropTarget => -Linux.NF_DROP - 1,
                NfReturnTarget => Linux.NF_RETURN,
                JumpTarget j => (int)j.Offset,
                _ => throw new InvalidOperationException($"unknown target of type {target.GetType().Name}"),
            };
            var xt = new XTStandardTarget
            {
                Target = new XTEntryTarget { TargetSize = Linux.SizeOfXTStandardTarget },
                Verdict = verdict,
            };
            return Marshaller.Marshal(xt);
        }

        public INfTarget? Unmarshal(ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out SysErr? err)
        {
            if (buf.Length != Linux.SizeOfXTStandardTarget)
            {
                Log.Debugf($"netfilter: buf has wrong size for standard target {buf.Length}");
                err = Syserr.ErrInvalidArgument;
                return null;
            }
            Marshaller.UnmarshalBytes(out XTStandardTarget st, buf);
            if (st.Verdict < 0)
            {
                return TranslateToStandardTarget(st.Verdict, filter.NetworkProtocol(), out err);
            }
            err = null;
            return new JumpTarget { Offset = (uint)st.Verdict, NetworkProtocol = filter.NetworkProtocol() };
        }
    }

    private sealed class ErrorTargetMaker(NetworkProtocolNumber proto) : ITargetMaker
    {
        public TargetID Id => new(ErrorTargetName, proto, 0);

        public byte[] Marshal(INfTarget target)
        {
            string errorName = target switch
            {
                NfErrorTarget => ErrorTargetName,
                NfUserChainTarget uc => uc.Inner.Name,
                _ => throw new InvalidOperationException($"errorMakerTarget cannot marshal unknown type {target.GetType().Name}"),
            };
            var xt = new XTErrorTarget { Target = new XTEntryTarget { TargetSize = Linux.SizeOfXTErrorTarget } };
            CopyName(xt.Name, errorName);
            CopyName(xt.Target.Name, ErrorTargetName);
            return Marshaller.Marshal(xt);
        }

        public INfTarget? Unmarshal(ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out SysErr? err)
        {
            if (buf.Length != Linux.SizeOfXTErrorTarget)
            {
                Log.Debugf($"netfilter: buf has insufficient size for error target {buf.Length}");
                err = Syserr.ErrInvalidArgument;
                return null;
            }
            Marshaller.UnmarshalBytes(out XTErrorTarget et, buf);
            err = null;
            string name = CString(et.Name);
            if (name == ErrorTargetName)
            {
                return new NfErrorTarget(new ErrorTarget(filter.NetworkProtocol()));
            }
            return new NfUserChainTarget(new UserChainTarget(name, filter.NetworkProtocol()));
        }
    }

    private static bool IsTCPOrUDP(TransportProtocolNumber p) => p == H.TCPProtocolNumber || p == H.UDPProtocolNumber;

    private sealed class RedirectTargetMaker(NetworkProtocolNumber proto) : ITargetMaker
    {
        public TargetID Id => new(RedirectTargetName, proto, 0);

        public byte[] Marshal(INfTarget target)
        {
            var rt = (NfRedirectTarget)target;
            var xt = new XTRedirectTarget { Target = new XTEntryTarget { TargetSize = Linux.SizeOfXTRedirectTarget } };
            CopyName(xt.Target.Name, RedirectTargetName);
            xt.NfRange.RangeSize = 1;
            xt.NfRange.RangeIPV4.Flags |= Linux.NF_NAT_RANGE_PROTO_SPECIFIED;
            xt.NfRange.RangeIPV4.MinPort = Htons(rt.Inner.Port);
            xt.NfRange.RangeIPV4.MaxPort = xt.NfRange.RangeIPV4.MinPort;
            return Marshaller.Marshal(xt);
        }

        public INfTarget? Unmarshal(ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out SysErr? err)
        {
            err = Syserr.ErrInvalidArgument;
            if (buf.Length < Linux.SizeOfXTRedirectTarget)
            {
                Log.Debugf($"netfilter: redirectTargetMaker: buf has insufficient size for redirect target {buf.Length}");
                return null;
            }
            if (!IsTCPOrUDP(filter.Protocol))
            {
                Log.Debugf($"netfilter: redirectTargetMaker: bad proto {(uint)filter.Protocol}");
                return null;
            }
            Marshaller.UnmarshalBytes(out XTRedirectTarget rt, buf);
            NfNATIPV4MultiRangeCompat nfRange = rt.NfRange;
            if (nfRange.RangeSize != 1)
            {
                Log.Debugf($"netfilter: redirectTargetMaker: bad rangesize {nfRange.RangeSize}");
                return null;
            }
            if (nfRange.RangeIPV4.Flags != Linux.NF_NAT_RANGE_PROTO_SPECIFIED)
            {
                Log.Debugf($"netfilter: redirectTargetMaker: invalid range flags {nfRange.RangeIPV4.Flags}");
                return null;
            }
            if (nfRange.RangeIPV4.MinPort != nfRange.RangeIPV4.MaxPort)
            {
                Log.Debugf($"netfilter: redirectTargetMaker: MinPort != MaxPort ({nfRange.RangeIPV4.MinPort}, {nfRange.RangeIPV4.MaxPort})");
                return null;
            }
            if (!Same(nfRange.RangeIPV4.MinIP, nfRange.RangeIPV4.MaxIP))
            {
                Log.Debugf($"netfilter: redirectTargetMaker: MinIP != MaxIP");
                return null;
            }
            err = null;
            return new NfRedirectTarget(
                new RedirectTarget(Ntohs(nfRange.RangeIPV4.MinPort), filter.NetworkProtocol()),
                Address.AddrFrom4(nfRange.RangeIPV4.MinIP));
        }
    }

    private sealed class NfNATTargetMaker(NetworkProtocolNumber proto) : ITargetMaker
    {
        public TargetID Id => new(RedirectTargetName, proto, 0);

        public byte[] Marshal(INfTarget target)
        {
            var rt = (NfRedirectTarget)target;
            var nt = new XTNATTargetV1
            {
                Target = new XTEntryTarget { TargetSize = Linux.SizeOfXTNATTargetV1 },
                Range = new NFNATRange { Flags = Linux.NF_NAT_RANGE_PROTO_SPECIFIED },
            };
            CopyName(nt.Target.Name, RedirectTargetName);
            rt.Addr.AsSlice().CopyTo(nt.Range.MinAddr);
            rt.Addr.AsSlice().CopyTo(nt.Range.MaxAddr);
            nt.Range.MinProto = Htons(rt.Inner.Port);
            nt.Range.MaxProto = nt.Range.MinProto;
            return Marshaller.Marshal(nt);
        }

        public INfTarget? Unmarshal(ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out SysErr? err)
        {
            err = Syserr.ErrInvalidArgument;
            if (buf.Length < Linux.SizeOfXTNATTargetV1)
            {
                Log.Debugf($"netfilter: nfNATTargetMaker: buf has insufficient size ({buf.Length}) for nfNAT target ({Linux.SizeOfXTNATTargetV1})");
                return null;
            }
            if (!IsTCPOrUDP(filter.Protocol))
            {
                Log.Debugf($"netfilter: nfNATTargetMaker: bad proto {(uint)filter.Protocol}");
                return null;
            }
            Marshaller.UnmarshalBytes(out NFNATRange natRange, buf[Linux.SizeOfXTEntryTarget..]);
            if (!Same(natRange.MinAddr, natRange.MaxAddr))
            {
                Log.Debugf($"netfilter: nfNATTargetMaker: MinAddr and MaxAddr are different");
                return null;
            }
            if (natRange.MinProto != natRange.MaxProto)
            {
                Log.Debugf($"netfilter: nfNATTargetMaker: MinProto and MaxProto are different");
                return null;
            }
            if (natRange.Flags != Linux.NF_NAT_RANGE_PROTO_SPECIFIED)
            {
                Log.Debugf($"netfilter: nfNATTargetMaker: invalid range flags {natRange.Flags}");
                return null;
            }
            err = null;
            return new NfRedirectTarget(
                new RedirectTarget(Ntohs(natRange.MinProto), filter.NetworkProtocol()),
                Address.AddrFrom16(natRange.MinAddr));
        }
    }

    private sealed class CtTargetMaker(NetworkProtocolNumber proto) : ITargetMaker
    {
        public TargetID Id => new(CTTargetName, proto, 0);

        public byte[] Marshal(INfTarget target)
        {
            var ct = (NfCTTarget)target;
            var xt = new XTCTTargetInfoV0
            {
                Target = new XTEntryTarget { TargetSize = Linux.SizeOfXTCTTargetInfoV0 },
                Zone = ct.Inner.Zone,
            };
            CopyName(xt.Target.Name, CTTargetName);
            return Marshaller.Marshal(xt);
        }

        public INfTarget? Unmarshal(ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out SysErr? err)
        {
            if (buf.Length < Linux.SizeOfXTCTTargetInfoV0)
            {
                Log.Debugf($"netfilter: ctTargetMaker: buf has insufficient size for CT target {buf.Length}");
                err = Syserr.ErrInvalidArgument;
                return null;
            }
            Marshaller.UnmarshalBytes(out XTCTTargetInfoV0 ct, buf);
            err = null;
            return new NfCTTarget(new CTTarget(filter.NetworkProtocol(), ct.Zone));
        }
    }

    private sealed class MarkTargetMaker(NetworkProtocolNumber proto) : ITargetMaker
    {
        public TargetID Id => new(MarkTargetName, proto, MarkTargetRevision);

        public byte[] Marshal(INfTarget target)
        {
            var mt = (NfMarkTarget)target;
            var xt = new XTMarkTarget
            {
                Target = new XTEntryTarget { TargetSize = Linux.SizeOfXTMarkTarget, Revision = MarkTargetRevision },
                Mark = mt.Mark,
                Mask = mt.Mask,
            };
            CopyName(xt.Target.Name, MarkTargetName);
            return Marshaller.Marshal(xt);
        }

        public INfTarget? Unmarshal(ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out SysErr? err)
        {
            if (buf.Length != Linux.SizeOfXTMarkTarget)
            {
                Log.Debugf($"netfilter: markTargetMaker: buf size {buf.Length}, want {Linux.SizeOfXTMarkTarget}");
                err = Syserr.ErrInvalidArgument;
                return null;
            }
            Marshaller.UnmarshalBytes(out XTMarkTarget xt, buf);
            err = null;
            return new NfMarkTarget(xt.Mark, xt.Mask, filter.NetworkProtocol());
        }
    }

    /// <summary>The SNAT and DNAT fields both makers share.</summary>
    private readonly record struct NatFields(Address Addr, ushort Port, bool ChangeAddress, bool ChangePort);

    private static NatFields Fields(INfTarget t) => t switch
    {
        NfSNATTarget s => new(s.Inner.Addr, s.Inner.Port, s.Inner.ChangeAddress, s.Inner.ChangePort),
        NfDNATTarget d => new(d.Inner.Addr, d.Inner.Port, d.Inner.ChangeAddress, d.Inner.ChangePort),
        _ => throw new InvalidCastException(t.GetType().Name),
    };

    private static INfTarget MakeNat(bool dnat, NetworkProtocolNumber proto, Address addr, ushort port, bool changeAddress, bool changePort, byte rev) => dnat
        ? new NfDNATTarget(new DNATTarget { NetworkProtocol = proto, Addr = addr, Port = port, ChangeAddress = changeAddress, ChangePort = changePort }, rev)
        : new NfSNATTarget(new SNATTarget { NetworkProtocol = proto, Addr = addr, Port = port, ChangeAddress = changeAddress, ChangePort = changePort }, rev);

    /// <summary>The XTNATTargetV0 marshaller of SNAT and DNAT revision 0 (snatTargetMakerV4, dnatTargetMakerV4).</summary>
    private static byte[] MarshalNatV0(INfTarget target, string name)
    {
        NatFields f = Fields(target);
        var xt = new XTNATTargetV0 { Target = new XTEntryTarget { TargetSize = Linux.SizeOfXTNATTargetV0 } };
        CopyName(xt.Target.Name, name);
        if (f.ChangeAddress)
        {
            xt.NfRange.RangeIPV4.Flags |= Linux.NF_NAT_RANGE_MAP_IPS;
        }
        if (f.ChangePort)
        {
            xt.NfRange.RangeIPV4.Flags |= Linux.NF_NAT_RANGE_PROTO_SPECIFIED;
        }
        xt.NfRange.RangeSize = 1;
        xt.NfRange.RangeIPV4.MinPort = Htons(f.Port);
        xt.NfRange.RangeIPV4.MaxPort = xt.NfRange.RangeIPV4.MinPort;
        CopyAddr(xt.NfRange.RangeIPV4.MinIP, f.Addr);
        CopyAddr(xt.NfRange.RangeIPV4.MaxIP, f.Addr);
        return Marshaller.Marshal(xt);
    }

    /// <summary>copy(dst[:], addr.AsSlice()).</summary>
    private static void CopyAddr(Span<byte> dst, Address addr)
    {
        ReadOnlySpan<byte> a = addr.AsSlice();
        a[..Math.Min(a.Length, dst.Length)].CopyTo(dst);
    }

    private static INfTarget? UnmarshalNatV0(ReadOnlySpan<byte> buf, in IPHeaderFilter filter, bool dnat, out SysErr? err)
    {
        string who = dnat ? "dnatTargetMakerV4" : "snatTargetMakerV4";
        err = Syserr.ErrInvalidArgument;
        if (buf.Length < Linux.SizeOfXTNATTargetV0)
        {
            Log.Debugf($"netfilter: {who}: buf has insufficient size for nat target {buf.Length}");
            return null;
        }
        if (!IsTCPOrUDP(filter.Protocol))
        {
            Log.Debugf($"netfilter: {who}: bad proto {(uint)filter.Protocol}");
            return null;
        }
        Marshaller.UnmarshalBytes(out XTNATTargetV0 xt, buf);
        NfNATIPV4MultiRangeCompat nfRange = xt.NfRange;
        if (nfRange.RangeSize != 1)
        {
            Log.Debugf($"netfilter: {who}: bad rangesize {nfRange.RangeSize}");
            return null;
        }
        if (dnat && nfRange.RangeIPV4.MinPort == 0)
        {
            Log.Debugf($"netfilter: {who}: dnat target needs to specify a non-zero port");
            return null;
        }
        if (nfRange.RangeIPV4.MinPort != nfRange.RangeIPV4.MaxPort)
        {
            Log.Debugf($"netfilter: {who}: MinPort != MaxPort ({nfRange.RangeIPV4.MinPort}, {nfRange.RangeIPV4.MaxPort})");
            return null;
        }
        if (!Same(nfRange.RangeIPV4.MinIP, nfRange.RangeIPV4.MaxIP))
        {
            Log.Debugf($"netfilter: {who}: MinIP != MaxIP");
            return null;
        }
        if ((nfRange.RangeIPV4.Flags & ~(Linux.NF_NAT_RANGE_MAP_IPS | Linux.NF_NAT_RANGE_PROTO_SPECIFIED)) != 0)
        {
            Log.Debugf($"netfilter: {who}: unknown flags used ({nfRange.RangeIPV4.Flags:x})");
            return null;
        }
        err = null;
        return MakeNat(dnat, filter.NetworkProtocol(), Address.AddrFrom4(nfRange.RangeIPV4.MinIP), Ntohs(nfRange.RangeIPV4.MinPort),
            (nfRange.RangeIPV4.Flags & Linux.NF_NAT_RANGE_MAP_IPS) != 0, (nfRange.RangeIPV4.Flags & Linux.NF_NAT_RANGE_PROTO_SPECIFIED) != 0, 0);
    }

    private sealed class SnatTargetMakerV4(NetworkProtocolNumber proto) : ITargetMaker
    {
        public TargetID Id => new(SNATTargetName, proto, 0);

        public byte[] Marshal(INfTarget target) => MarshalNatV0(target, SNATTargetName);

        public INfTarget? Unmarshal(ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out SysErr? err) => UnmarshalNatV0(buf, filter, dnat: false, out err);
    }

    private sealed class DnatTargetMakerV4(NetworkProtocolNumber proto) : ITargetMaker
    {
        public TargetID Id => new(DNATTargetName, proto, 0);

        public byte[] Marshal(INfTarget target) => MarshalNatV0(target, DNATTargetName);

        public INfTarget? Unmarshal(ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out SysErr? err) => UnmarshalNatV0(buf, filter, dnat: true, out err);
    }

    private static Address NatAddr(NetworkProtocolNumber makerProto, ReadOnlySpan<byte> minAddr) => makerProto switch
    {
        H.IPv4ProtocolNumber => Address.AddrFrom4Slice(minAddr[..4]),
        H.IPv6ProtocolNumber => Address.AddrFrom16(minAddr),
        _ => throw new InvalidOperationException($"invalid protocol number: {(uint)makerProto}"),
    };

    /// <summary>SNAT and DNAT revision 1 (snatTargetMakerR1, dnatTargetMakerR1).</summary>
    private sealed class NatTargetMakerR1(NetworkProtocolNumber proto, bool dnat) : ITargetMaker
    {
        private string Name => dnat ? DNATTargetName : SNATTargetName;

        public TargetID Id => new(Name, proto, 1);

        public byte[] Marshal(INfTarget target)
        {
            NatFields f = Fields(target);
            var nt = new XTNATTargetV1 { Target = new XTEntryTarget { TargetSize = Linux.SizeOfXTNATTargetV1, Revision = 1 } };
            CopyName(nt.Target.Name, Name);
            if (f.ChangeAddress)
            {
                nt.Range.Flags |= Linux.NF_NAT_RANGE_MAP_IPS;
            }
            if (f.ChangePort)
            {
                nt.Range.Flags |= Linux.NF_NAT_RANGE_PROTO_SPECIFIED;
            }
            CopyAddr(nt.Range.MinAddr, f.Addr);
            CopyAddr(nt.Range.MaxAddr, f.Addr);
            nt.Range.MinProto = Htons(f.Port);
            nt.Range.MaxProto = nt.Range.MinProto;
            return Marshaller.Marshal(nt);
        }

        public INfTarget? Unmarshal(ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out SysErr? err)
        {
            string who = dnat ? "dnatTargetMakerR1" : "snatTargetMakerR1";
            err = Syserr.ErrInvalidArgument;
            if (buf.Length < Linux.SizeOfXTNATTargetV1)
            {
                Log.Debugf($"netfilter: {who}: buf has insufficient size ({buf.Length}) for NAT target ({Linux.SizeOfXTNATTargetV1})");
                return null;
            }
            if (!IsTCPOrUDP(filter.Protocol))
            {
                Log.Debugf($"netfilter: {who}: bad proto {(uint)filter.Protocol}");
                return null;
            }
            Marshaller.UnmarshalBytes(out NFNATRange natRange, buf[Linux.SizeOfXTEntryTarget..]);
            if (!Same(natRange.MinAddr, natRange.MaxAddr))
            {
                Log.Debugf($"netfilter: {who}: MinAddr and MaxAddr are different");
                return null;
            }
            if (natRange.MinProto != natRange.MaxProto)
            {
                Log.Debugf($"netfilter: {who}: MinProto and MaxProto are different");
                return null;
            }
            if ((natRange.Flags & ~(Linux.NF_NAT_RANGE_MAP_IPS | Linux.NF_NAT_RANGE_PROTO_SPECIFIED)) != 0)
            {
                Log.Debugf($"netfilter: {who}: unknown flags used ({natRange.Flags:x})");
                return null;
            }
            err = null;
            return MakeNat(dnat, filter.NetworkProtocol(), NatAddr(proto, natRange.MinAddr), Ntohs(natRange.MinProto),
                (natRange.Flags & Linux.NF_NAT_RANGE_MAP_IPS) != 0, (natRange.Flags & Linux.NF_NAT_RANGE_PROTO_SPECIFIED) != 0, 1);
        }
    }

    /// <summary>
    /// SNAT and DNAT revision 2 (snatTargetMakerR2, dnatTargetMakerR2). Go's
    /// marshal reports the XTNATTargetV1 size in the header; the DNAT override
    /// of zz_extensions_xplat.go (fullSize) reports XTNATTargetV2.
    /// </summary>
    private sealed class NatTargetMakerR2(NetworkProtocolNumber proto, bool dnat, bool fullSize = false) : ITargetMaker
    {
        private string Name => dnat ? DNATTargetName : SNATTargetName;

        public TargetID Id => new(Name, proto, 2);

        public byte[] Marshal(INfTarget target)
        {
            NatFields f = Fields(target);
            var nt = new XTNATTargetV2
            {
                Target = new XTEntryTarget { TargetSize = fullSize ? (ushort)Linux.SizeOfXTNATTargetV2 : (ushort)Linux.SizeOfXTNATTargetV1, Revision = 2 },
            };
            CopyName(nt.Target.Name, Name);
            if (f.ChangeAddress)
            {
                nt.Range.Flags |= Linux.NF_NAT_RANGE_MAP_IPS;
            }
            if (f.ChangePort)
            {
                nt.Range.Flags |= Linux.NF_NAT_RANGE_PROTO_SPECIFIED;
            }
            CopyAddr(nt.Range.MinAddr, f.Addr);
            CopyAddr(nt.Range.MaxAddr, f.Addr);
            nt.Range.MinProto = Htons(f.Port);
            nt.Range.MaxProto = nt.Range.MinProto;
            return Marshaller.Marshal(nt);
        }

        public INfTarget? Unmarshal(ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out SysErr? err)
        {
            string who = dnat ? "dnatTargetMakerR2" : "snatTargetMakerR2";
            err = Syserr.ErrInvalidArgument;
            if (buf.Length < Linux.SizeOfXTNATTargetV2)
            {
                Log.Debugf($"netfilter: {who}: buf has insufficient size ({buf.Length}) for NAT target ({Linux.SizeOfXTNATTargetV2})");
                return null;
            }
            if (!IsTCPOrUDP(filter.Protocol))
            {
                Log.Debugf($"netfilter: {who}: bad proto {(uint)filter.Protocol}");
                return null;
            }
            Marshaller.UnmarshalBytes(out NFNATRange2 natRange, buf[Linux.SizeOfXTEntryTarget..]);
            if (!Same(natRange.MinAddr, natRange.MaxAddr))
            {
                Log.Debugf($"netfilter: {who}: MinAddr and MaxAddr are different");
                return null;
            }
            if (natRange.MinProto != natRange.MaxProto)
            {
                Log.Debugf($"netfilter: {who}: MinProto and MaxProto are different");
                return null;
            }
            if (natRange.BaseProto != 0)
            {
                Log.Debugf($"netfilter: {who}: BaseProto is nonzero");
                return null;
            }
            if ((natRange.Flags & ~(Linux.NF_NAT_RANGE_MAP_IPS | Linux.NF_NAT_RANGE_PROTO_SPECIFIED)) != 0)
            {
                Log.Debugf($"netfilter: {who}: unknown flags used ({natRange.Flags:x})");
                return null;
            }
            err = null;
            return MakeNat(dnat, filter.NetworkProtocol(), NatAddr(proto, natRange.MinAddr), Ntohs(natRange.MinProto),
                (natRange.Flags & Linux.NF_NAT_RANGE_MAP_IPS) != 0, (natRange.Flags & Linux.NF_NAT_RANGE_PROTO_SPECIFIED) != 0, 2);
        }
    }

    private sealed class MasqueradeTargetMaker(NetworkProtocolNumber proto) : ITargetMaker
    {
        public TargetID Id => new(MasqueradeTargetName, proto, 0);

        public byte[] Marshal(INfTarget target)
        {
            var mt = (NfMasqueradeTarget)target;
            if (mt.Raw.Length > 0)
            {
                return (byte[])mt.Raw.Clone();
            }
            uint flags = 0;
            ushort minPort = 0, maxPort = 0;
            PortOrIdentRange ports = mt.Inner.Ports;
            if (ports.Size != 0)
            {
                flags = Linux.NF_NAT_RANGE_PROTO_SPECIFIED;
                minPort = Htons(ports.Start);
                maxPort = Htons((ushort)(ports.Start + ports.Size - 1));
            }
            if (proto == H.IPv6ProtocolNumber)
            {
                var x6 = new XTNATTargetV1
                {
                    Target = new XTEntryTarget { TargetSize = Linux.SizeOfXTNATTargetV1 },
                    Range = new NFNATRange { Flags = flags, MinProto = minPort, MaxProto = maxPort },
                };
                CopyName(x6.Target.Name, MasqueradeTargetName);
                return Marshaller.Marshal(x6);
            }
            var xt = new XTNATTargetV0 { Target = new XTEntryTarget { TargetSize = Linux.SizeOfXTNATTargetV0 } };
            CopyName(xt.Target.Name, MasqueradeTargetName);
            xt.NfRange.RangeSize = 1;
            xt.NfRange.RangeIPV4.Flags = flags;
            xt.NfRange.RangeIPV4.MinPort = minPort;
            xt.NfRange.RangeIPV4.MaxPort = maxPort;
            return Marshaller.Marshal(xt);
        }

        public INfTarget? Unmarshal(ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out SysErr? err)
        {
            NetworkProtocolNumber netProto = filter.NetworkProtocol();
            uint flags;
            ushort minPort, maxPort;
            err = Syserr.ErrInvalidArgument;
            switch (netProto)
            {
                case H.IPv4ProtocolNumber:
                {
                    if (buf.Length != Linux.SizeOfXTNATTargetV0)
                    {
                        Log.Debugf($"netfilter: masqueradeTargetMaker: buf size {buf.Length}, want {Linux.SizeOfXTNATTargetV0}");
                        return null;
                    }
                    Marshaller.UnmarshalBytes(out XTNATTargetV0 xt, buf);
                    if (xt.NfRange.RangeSize != 1)
                    {
                        Log.Debugf($"netfilter: masqueradeTargetMaker: bad rangesize {xt.NfRange.RangeSize}");
                        return null;
                    }
                    flags = xt.NfRange.RangeIPV4.Flags;
                    minPort = Ntohs(xt.NfRange.RangeIPV4.MinPort);
                    maxPort = Ntohs(xt.NfRange.RangeIPV4.MaxPort);
                    break;
                }
                case H.IPv6ProtocolNumber:
                {
                    if (buf.Length != Linux.SizeOfXTNATTargetV1)
                    {
                        Log.Debugf($"netfilter: masqueradeTargetMaker: buf size {buf.Length}, want {Linux.SizeOfXTNATTargetV1}");
                        return null;
                    }
                    Marshaller.UnmarshalBytes(out XTNATTargetV1 xt, buf);
                    flags = xt.Range.Flags;
                    minPort = Ntohs(xt.Range.MinProto);
                    maxPort = Ntohs(xt.Range.MaxProto);
                    break;
                }
                default:
                    Log.Debugf($"netfilter: masqueradeTargetMaker: unsupported network protocol {(uint)netProto}");
                    err = SyserrNetstack.ErrNotSupported;
                    return null;
            }
            if ((flags & Linux.NF_NAT_RANGE_MAP_IPS) != 0)
            {
                Log.Debugf($"netfilter: masqueradeTargetMaker: MAP_IPS is not supported");
                return null;
            }
            var inner = new MasqueradeTarget { NetworkProtocol = netProto };
            if ((flags & Linux.NF_NAT_RANGE_PROTO_SPECIFIED) != 0)
            {
                if (minPort > maxPort)
                {
                    Log.Debugf($"netfilter: masqueradeTargetMaker: invalid port range {minPort}-{maxPort}");
                    return null;
                }
                inner = inner with { Ports = new PortOrIdentRange(minPort, (uint)maxPort - minPort + 1) };
            }
            err = null;
            return new NfMasqueradeTarget(inner, buf.ToArray());
        }
    }

    private sealed class RejectTargetMaker(NetworkProtocolNumber proto) : ITargetMaker
    {
        public TargetID Id => new(RejectTargetName, proto, 0);

        public byte[] Marshal(INfTarget target) => proto switch
        {
            H.IPv4ProtocolNumber => MarshalIPv4(target),
            H.IPv6ProtocolNumber => MarshalIPv6(target),
            _ => throw new InvalidOperationException($"unsupported network protocol {(uint)proto}"),
        };

        private static byte[] MarshalIPv4(INfTarget tgt)
        {
            var rt = (NfRejectIPv4Target)tgt;
            int size = AlignUp8(Linux.SizeOfXTEntryTarget + Linux.SizeOfIPTRejectInfo);
            var xt = new XTEntryTarget { TargetSize = (ushort)size };
            CopyName(xt.Name, RejectTargetName);
            uint with = rt.Inner.RejectWith switch
            {
                RejectIPv4WithICMPType.RejectIPv4WithICMPNetUnreachable => Linux.IPT_ICMP_NET_UNREACHABLE,
                RejectIPv4WithICMPType.RejectIPv4WithICMPHostUnreachable => Linux.IPT_ICMP_HOST_UNREACHABLE,
                RejectIPv4WithICMPType.RejectIPv4WithICMPPortUnreachable => Linux.IPT_ICMP_PORT_UNREACHABLE,
                RejectIPv4WithICMPType.RejectIPv4WithICMPNetProhibited => Linux.IPT_ICMP_NET_PROHIBITED,
                RejectIPv4WithICMPType.RejectIPv4WithICMPHostProhibited => Linux.IPT_ICMP_HOST_PROHIBITED,
                RejectIPv4WithICMPType.RejectIPv4WithICMPAdminProhibited => Linux.IPT_ICMP_ADMIN_PROHIBITED,
                RejectIPv4WithICMPType.RejectIPv4WithTCPReset => Linux.IPT_TCP_RESET,
                RejectIPv4WithICMPType.RejectIPv4WithICMPEchoReply => Linux.IPT_ICMP_ECHOREPLY,
                _ => throw new InvalidOperationException($"unknown reject option {rt.Inner.RejectWith}"),
            };
            var buf = new byte[size];
            Span<byte> rest = Marshaller.MarshalBytes(in xt, buf);
            Marshaller.MarshalBytes(new IPTRejectInfo { With = with }, rest);
            return buf;
        }

        private static byte[] MarshalIPv6(INfTarget tgt)
        {
            var rt = (NfRejectIPv6Target)tgt;
            int size = AlignUp8(Linux.SizeOfXTEntryTarget + Linux.SizeOfIP6TRejectInfo);
            var xt = new XTEntryTarget { TargetSize = (ushort)size };
            CopyName(xt.Name, RejectTargetName);
            uint with = rt.Inner.RejectWith switch
            {
                RejectIPv6WithICMPType.RejectIPv6WithICMPNoRoute => Linux.IP6T_ICMP6_NO_ROUTE,
                RejectIPv6WithICMPType.RejectIPv6WithICMPAddrUnreachable => Linux.IP6T_ICMP6_ADDR_UNREACH,
                RejectIPv6WithICMPType.RejectIPv6WithICMPPortUnreachable => Linux.IP6T_ICMP6_PORT_UNREACH,
                RejectIPv6WithICMPType.RejectIPv6WithICMPAdminProhibited => Linux.IP6T_ICMP6_ADM_PROHIBITED,
                RejectIPv6WithICMPType.RejectIPv6WithTCPReset => Linux.IP6T_TCP_RESET,
                RejectIPv6WithICMPType.RejectIPv6WithICMPNotNeighbour => Linux.IP6T_ICMP6_NOT_NEIGHBOUR,
                RejectIPv6WithICMPType.RejectIPv6WithICMPPolicyFail => Linux.IP6T_ICMP6_POLICY_FAIL,
                RejectIPv6WithICMPType.RejectIPv6WithICMPRejectRoute => Linux.IP6T_ICMP6_REJECT_ROUTE,
                _ => throw new InvalidOperationException($"unknown reject option {rt.Inner.RejectWith}"),
            };
            var buf = new byte[size];
            Span<byte> rest = Marshaller.MarshalBytes(in xt, buf);
            Marshaller.MarshalBytes(new IP6TRejectInfo { With = with }, rest);
            return buf;
        }

        public INfTarget? Unmarshal(ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out SysErr? err)
        {
            switch (filter.NetworkProtocol())
            {
                case H.IPv4ProtocolNumber:
                {
                    if (buf.Length < Linux.SizeOfXTEntryTarget + Linux.SizeOfIPTRejectInfo)
                    {
                        Log.Debugf($"netfilter: rejectTargetMaker: buf has insufficient size {buf.Length}");
                        err = Syserr.ErrInvalidArgument;
                        return null;
                    }
                    Marshaller.UnmarshalBytes(out IPTRejectInfo info, buf[Linux.SizeOfXTEntryTarget..]);
                    RejectIPv4WithICMPType rejectWith;
                    switch (info.With)
                    {
                        case Linux.IPT_ICMP_PORT_UNREACHABLE:
                            rejectWith = RejectIPv4WithICMPType.RejectIPv4WithICMPPortUnreachable;
                            break;
                        case Linux.IPT_TCP_RESET:
                            if (filter.Protocol != H.TCPProtocolNumber)
                            {
                                Log.Debugf($"netfilter: rejectTargetMaker: TCP_RESET invalid for non-tcp");
                                err = Syserr.ErrInvalidArgument;
                                return null;
                            }
                            rejectWith = RejectIPv4WithICMPType.RejectIPv4WithTCPReset;
                            break;
                        case Linux.IPT_ICMP_HOST_UNREACHABLE:
                        case Linux.IPT_ICMP_NET_UNREACHABLE:
                        case Linux.IPT_ICMP_HOST_PROHIBITED:
                        case Linux.IPT_ICMP_NET_PROHIBITED:
                        case Linux.IPT_ICMP_ADMIN_PROHIBITED:
                            Log.Debugf($"netfilter: rejectTargetMaker: unsupported reject type {info.With}");
                            err = SyserrNetstack.ErrNotSupported;
                            return null;
                        default:
                            Log.Debugf($"netfilter: rejectTargetMaker: unknown reject type {info.With}");
                            err = Syserr.ErrInvalidArgument;
                            return null;
                    }
                    err = null;
                    return new NfRejectIPv4Target(new RejectIPv4Target(null!, rejectWith));
                }
                case H.IPv6ProtocolNumber:
                {
                    if (buf.Length < Linux.SizeOfXTEntryTarget + Linux.SizeOfIP6TRejectInfo)
                    {
                        Log.Debugf($"netfilter: rejectTargetMaker: buf has insufficient size {buf.Length}");
                        err = Syserr.ErrInvalidArgument;
                        return null;
                    }
                    Marshaller.UnmarshalBytes(out IP6TRejectInfo info, buf[Linux.SizeOfXTEntryTarget..]);
                    RejectIPv6WithICMPType rejectWith;
                    switch (info.With)
                    {
                        case Linux.IP6T_ICMP6_PORT_UNREACH:
                            rejectWith = RejectIPv6WithICMPType.RejectIPv6WithICMPPortUnreachable;
                            break;
                        case Linux.IP6T_TCP_RESET:
                            if (filter.Protocol != H.TCPProtocolNumber)
                            {
                                Log.Debugf($"netfilter: rejectTargetMaker: TCP_RESET invalid for non-tcp");
                                err = Syserr.ErrInvalidArgument;
                                return null;
                            }
                            rejectWith = RejectIPv6WithICMPType.RejectIPv6WithTCPReset;
                            break;
                        case Linux.IP6T_ICMP6_NO_ROUTE:
                        case Linux.IP6T_ICMP6_ADM_PROHIBITED:
                        case Linux.IP6T_ICMP6_NOT_NEIGHBOUR:
                        case Linux.IP6T_ICMP6_ADDR_UNREACH:
                        case Linux.IP6T_ICMP6_POLICY_FAIL:
                        case Linux.IP6T_ICMP6_REJECT_ROUTE:
                            Log.Debugf($"netfilter: rejectTargetMaker: unsupported reject type {info.With}");
                            err = SyserrNetstack.ErrNotSupported;
                            return null;
                        default:
                            Log.Debugf($"netfilter: rejectTargetMaker: unknown reject type {info.With}");
                            err = Syserr.ErrInvalidArgument;
                            return null;
                    }
                    err = null;
                    return new NfRejectIPv6Target(new RejectIPv6Target(null!, rejectWith));
                }
                default:
                    Log.Debugf($"netfilter: rejectTargetMaker: unsupported network protocol {(uint)filter.NetworkProtocol()}");
                    err = Syserr.ErrInvalidArgument;
                    return null;
            }
        }
    }
}
