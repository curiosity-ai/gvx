// Port of pkg/tcpip/network/ipv4/igmp.go: IGMPv1, v2 (RFC 2236), and v3
// (RFC 3376) on top of the generic multicast protocol of network/internal/ip.

using Gvx.Tcpip.Header;
using Gvx.Tcpip.Network.Internal.Ip;
using Gvx.Tcpip.Stack;
using Gvx.Time;
using H = Gvx.Tcpip.Header.Header;
using IPv4View = Gvx.Tcpip.Header.IPv4;
using StackT = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Tcpip.Network.Ipv4;

/// <summary>An IGMP version (ipv4.IGMPVersion).</summary>
public enum IGMPVersion : long
{
    IGMPVersion1 = 1,
    IGMPVersion2,
    IGMPVersion3,
}

/// <summary>An endpoint that runs IGMP (ipv4.IGMPEndpoint).</summary>
public interface IIGMPEndpoint
{
    /// <summary>Sets the IGMP version and returns the previous one.</summary>
    IGMPVersion SetIGMPVersion(IGMPVersion v);

    IGMPVersion GetIGMPVersion();
}

/// <summary>Options for IGMP (ipv4.IGMPOptions).</summary>
public struct IGMPOptions
{
    /// <summary>Whether IGMP runs. When false, joins and leaves stay local.</summary>
    public bool Enabled;
}

/// <summary>IGMP compatibility modes (ipv4.protocolMode).</summary>
internal enum IgmpProtocolMode : long
{
    V2OrV3,
    V1,
    V1Compatibility,
}

/// <summary>The IGMP state of an endpoint (ipv4.igmpState).</summary>
internal sealed class IgmpState(Endpoint ep) : IMulticastGroupProtocol
{
    // v1RouterPresentTimeout comes from RFC 2236 section 8.11.
    private static readonly Duration V1RouterPresentTimeout = Duration.FromSeconds(400);

    // v1MaxRespTime comes from RFC 2236 section 4.
    private static readonly Duration V1MaxRespTime = Duration.FromSeconds(10);

    private static readonly IPv4SerializableOption[] RouterAlertOption = [new IPv4SerializableRouterAlertOption()];

    internal readonly Endpoint _ep = ep;
    internal readonly GenericMulticastProtocolState _genericMulticastProtocol = new();
    internal IgmpProtocolMode _mode;
    internal Job _igmpV1Job = null!;

    public bool Enabled() => _ep.Proto.Options.IGMP.Enabled && !_ep.Nic.IsLoopback() && _ep.Enabled();

    public Error? SendReport(Address groupAddress, out bool sent)
    {
        IGMPType igmpType = IGMPType.IGMPv2MembershipReport;
        switch (_mode)
        {
            case IgmpProtocolMode.V2OrV3:
                break;
            case IgmpProtocolMode.V1:
            case IgmpProtocolMode.V1Compatibility:
                igmpType = IGMPType.IGMPv1MembershipReport;
                break;
            default:
                throw new InvalidOperationException($"unrecognized mode = {(long)_mode}");
        }
        return WritePacket(groupAddress, groupAddress, igmpType, out sent);
    }

    public Error? SendLeave(Address groupAddress)
    {
        switch (_mode)
        {
            case IgmpProtocolMode.V2OrV3:
                return WritePacket(H.IPv4AllRoutersGroup, groupAddress, IGMPType.IGMPLeaveGroup, out _);
            case IgmpProtocolMode.V1:
            case IgmpProtocolMode.V1Compatibility:
                return null;
            default:
                throw new InvalidOperationException($"unrecognized mode = {(long)_mode}");
        }
    }

    public bool ShouldPerformProtocol(Address groupAddress) => groupAddress != H.IPv4AllSystems;

    /// <summary>Builds an IGMPv3 report (ipv4.igmpv3ReportBuilder).</summary>
    private sealed class Igmpv3ReportBuilder(IgmpState igmp) : IMulticastGroupProtocolV2ReportBuilder
    {
        internal readonly List<IGMPv3ReportGroupAddressRecordSerializer> _records = [];

        public void AddRecord(MulticastGroupProtocolV2ReportRecordType genericRecordType, Address groupAddress)
        {
            IGMPv3ReportRecordType recordType = genericRecordType switch
            {
                MulticastGroupProtocolV2ReportRecordType.MulticastGroupProtocolV2ReportRecordModeIsInclude => IGMPv3ReportRecordType.IGMPv3ReportRecordModeIsInclude,
                MulticastGroupProtocolV2ReportRecordType.MulticastGroupProtocolV2ReportRecordModeIsExclude => IGMPv3ReportRecordType.IGMPv3ReportRecordModeIsExclude,
                MulticastGroupProtocolV2ReportRecordType.MulticastGroupProtocolV2ReportRecordChangeToIncludeMode => IGMPv3ReportRecordType.IGMPv3ReportRecordChangeToIncludeMode,
                MulticastGroupProtocolV2ReportRecordType.MulticastGroupProtocolV2ReportRecordChangeToExcludeMode => IGMPv3ReportRecordType.IGMPv3ReportRecordChangeToExcludeMode,
                MulticastGroupProtocolV2ReportRecordType.MulticastGroupProtocolV2ReportRecordAllowNewSources => IGMPv3ReportRecordType.IGMPv3ReportRecordAllowNewSources,
                MulticastGroupProtocolV2ReportRecordType.MulticastGroupProtocolV2ReportRecordBlockOldSources => IGMPv3ReportRecordType.IGMPv3ReportRecordBlockOldSources,
                _ => throw new InvalidOperationException($"unrecognied genericRecordType = {(long)genericRecordType}"),
            };
            _records.Add(new IGMPv3ReportGroupAddressRecordSerializer { RecordType = recordType, GroupAddress = groupAddress, Sources = null });
        }

        public Error? Send(out bool sent)
        {
            if (_records.Count == 0)
            {
                sent = false;
                return null;
            }
            IPv4OptionsSerializer options = RouterAlertOption;
            int mtu = (int)igmp._ep.MTU() - options.Length();
            bool allSentWithSpecifiedAddress = true;
            // Go never sets firstErr (it assigns nil when it is already
            // non-nil), so Send always returns a nil error.
            Error? firstErr = null;
            int start = 0;
            while (start < _records.Count)
            {
                int spaceLeft = mtu;
                int maxRecords = 0;
                for (; start + maxRecords < _records.Count; maxRecords++)
                {
                    int tmp = spaceLeft - _records[start + maxRecords].Length();
                    if (tmp > 0)
                    {
                        spaceLeft = tmp;
                    }
                    else
                    {
                        break;
                    }
                }
                var serializer = new IGMPv3ReportSerializer { Records = _records.GetRange(start, maxRecords).ToArray() };
                start += maxRecords;
                View icmpView = View.NewSize(serializer.Length());
                serializer.SerializeInto(icmpView.AsSlice());
                Error? err = igmp.WritePacketInner(icmpView, igmp._ep.Stats_.IGMP.PacketsSent.P.V3MembershipReport, options, H.IGMPv3RoutersAddress, out bool sentWithSpecifiedAddress);
                if (err is not null || !sentWithSpecifiedAddress)
                {
                    allSentWithSpecifiedAddress = false;
                }
                // With maxRecords == 0 Go loops forever; an MTU this small
                // cannot carry IPv4 at all.
                if (maxRecords == 0)
                {
                    break;
                }
            }
            sent = allSentWithSpecifiedAddress;
            return firstErr;
        }
    }

    public IMulticastGroupProtocolV2ReportBuilder NewReportV2Builder() => new Igmpv3ReportBuilder(this);

    public Duration V2QueryMaxRespCodeToV2Delay(ushort code)
    {
        if (code > byte.MaxValue)
        {
            throw new InvalidOperationException($"got IGMPv3 MaxRespCode = {code}, want <= {byte.MaxValue}");
        }
        return H.IGMPv3MaximumResponseDelay((byte)code);
    }

    public Duration V2QueryMaxRespCodeToV1Delay(ushort code) => new(code * Duration.MillisecondNs);

    internal void Init()
    {
        StackT stk = _ep.Proto.Stack;
        _genericMulticastProtocol.Init(_ep.Mu, new GenericMulticastProtocolOptions
        {
            Rand = stk.InsecureRNG(),
            Clock = stk.Clock(),
            Protocol = this,
            MaxUnsolicitedReportDelay = Ipv4.UnsolicitedReportIntervalMax,
        });
        _mode = IgmpProtocolMode.V2OrV3;
        _igmpV1Job = Job.NewJob(stk.Clock(), _ep.Mu, () => _mode = IgmpProtocolMode.V2OrV3);
    }

    /// <summary>Re-initializes what a checkpoint does not save, after a restore (restore).</summary>
    /// <remarks>Precondition: the endpoint's Mu is held.</remarks>
    internal void Restore()
    {
        StackT stk = _ep.Proto.Stack;
        _genericMulticastProtocol.Restore(_ep.Mu, stk.InsecureRNG());
        _igmpV1Job = Job.NewJob(stk.Clock(), _ep.Mu, () => _mode = IgmpProtocolMode.V2OrV3);
        if (_mode == IgmpProtocolMode.V1Compatibility)
        {
            _igmpV1Job.Schedule(V1RouterPresentTimeout);
        }
    }

    private bool IsSourceIPValidLocked(Address src, IGMPType messageType)
    {
        if (messageType == IGMPType.IGMPMembershipQuery)
        {
            return true;
        }
        bool isSourceIPValid = false;
        _ep.ForEachPrimaryEndpointLocked(addressEndpoint =>
        {
            if (addressEndpoint.Subnet().Contains(src))
            {
                isSourceIPValid = true;
                return false;
            }
            return true;
        });
        return isSourceIPValid;
    }

    private bool IsPacketValidLocked(PacketBuffer pkt, IGMPType messageType, bool hasRouterAlertOption)
    {
        IPv4View iph = pkt.NetworkHeader().Slice();
        if (!hasRouterAlertOption || iph.TTL() != H.IGMPTTL)
        {
            return false;
        }
        return IsSourceIPValidLocked(iph.SourceAddress(), messageType);
    }

    internal void HandleIGMP(PacketBuffer pkt, bool hasRouterAlertOption)
    {
        ref MultiCounterIGMPReceivedPacketStats received = ref _ep.Stats_.IGMP.PacketsReceived;
        if (!pkt.Data().PullUp(pkt.Data().Size(), out Span<byte> hdr))
        {
            received.Invalid.Increment();
            return;
        }
        IGMP h = hdr;
        if (hdr.Length < H.IGMPMinimumSize)
        {
            received.Invalid.Increment();
            return;
        }
        if (pkt.Data().Checksum() != 0xFFFF)
        {
            received.ChecksumErrors.Increment();
            return;
        }
        bool IsValid(PacketBuffer pkt, int len, int minimumSize, IGMPType type) =>
            len >= minimumSize && IsPacketValidLocked(pkt, type, hasRouterAlertOption);

        switch (h.Type())
        {
            case IGMPType.IGMPMembershipQuery:
                received.P.MembershipQuery.Increment();
                if (hdr.Length >= H.IGMPv3QueryMinimumSize)
                {
                    if (IsValid(pkt, hdr.Length, H.IGMPv3QueryMinimumSize, h.Type()))
                    {
                        HandleMembershipQueryV3(hdr);
                    }
                    else
                    {
                        received.Invalid.Increment();
                    }
                    return;
                }
                else if (!IsValid(pkt, hdr.Length, H.IGMPQueryMinimumSize, h.Type()))
                {
                    received.Invalid.Increment();
                    return;
                }
                HandleMembershipQuery(h.GroupAddress(), h.MaxRespTime());
                break;
            case IGMPType.IGMPv1MembershipReport:
                received.P.V1MembershipReport.Increment();
                if (!IsValid(pkt, hdr.Length, H.IGMPReportMinimumSize, h.Type()))
                {
                    received.Invalid.Increment();
                    return;
                }
                _genericMulticastProtocol.HandleReportLocked(h.GroupAddress());
                break;
            case IGMPType.IGMPv2MembershipReport:
                received.P.V2MembershipReport.Increment();
                if (!IsValid(pkt, hdr.Length, H.IGMPReportMinimumSize, h.Type()))
                {
                    received.Invalid.Increment();
                    return;
                }
                _genericMulticastProtocol.HandleReportLocked(h.GroupAddress());
                break;
            case IGMPType.IGMPLeaveGroup:
                received.P.LeaveGroup.Increment();
                if (!IsValid(pkt, hdr.Length, H.IGMPLeaveMessageMinimumSize, h.Type()))
                {
                    received.Invalid.Increment();
                    return;
                }
                // As per RFC 2236 Section 6, hosts ignore leave messages.
                break;
            default:
                received.Unrecognized.Increment();
                break;
        }
    }

    internal void ResetV1Present()
    {
        _igmpV1Job.Cancel();
        switch (_mode)
        {
            case IgmpProtocolMode.V2OrV3:
            case IgmpProtocolMode.V1:
                break;
            case IgmpProtocolMode.V1Compatibility:
                _mode = IgmpProtocolMode.V2OrV3;
                break;
            default:
                throw new InvalidOperationException($"unrecognized mode = {(long)_mode}");
        }
    }

    private void HandleMembershipQuery(Address groupAddress, Duration maxRespTime)
    {
        if (maxRespTime == default && Enabled())
        {
            switch (_mode)
            {
                case IgmpProtocolMode.V2OrV3:
                case IgmpProtocolMode.V1Compatibility:
                    _igmpV1Job.Cancel();
                    _igmpV1Job.Schedule(V1RouterPresentTimeout);
                    _mode = IgmpProtocolMode.V1Compatibility;
                    break;
                case IgmpProtocolMode.V1:
                    break;
                default:
                    throw new InvalidOperationException($"unrecognized mode = {(long)_mode}");
            }
            maxRespTime = V1MaxRespTime;
        }
        _genericMulticastProtocol.HandleQueryLocked(groupAddress, maxRespTime);
    }

    private void HandleMembershipQueryV3(IGMPv3Query igmpHdr)
    {
        if (!igmpHdr.Sources(out AddressIterator sources))
        {
            return;
        }
        _genericMulticastProtocol.HandleQueryV2Locked(
            igmpHdr.GroupAddress(),
            igmpHdr.MaximumResponseCode(),
            sources,
            igmpHdr.QuerierRobustnessVariable(),
            igmpHdr.QuerierQueryInterval());
    }

    private Error? WritePacket(Address destAddress, Address groupAddress, IGMPType igmpType, out bool sent)
    {
        View igmpView = View.NewSize(H.IGMPReportMinimumSize);
        IGMP igmpData = igmpView.AsSlice();
        igmpData.SetType(igmpType);
        igmpData.SetGroupAddress(groupAddress);
        igmpData.SetChecksum(H.IGMPCalculateChecksum(igmpData));
        ref MultiCounterIGMPSentPacketStats sentStats = ref _ep.Stats_.IGMP.PacketsSent;
        MultiCounterStat reportType = igmpType switch
        {
            IGMPType.IGMPv1MembershipReport => sentStats.P.V1MembershipReport,
            IGMPType.IGMPv2MembershipReport => sentStats.P.V2MembershipReport,
            IGMPType.IGMPLeaveGroup => sentStats.P.LeaveGroup,
            _ => throw new InvalidOperationException($"unrecognized igmp type = {(byte)igmpType}"),
        };
        return WritePacketInner(igmpView, reportType, RouterAlertOption, destAddress, out sent);
    }

    private Error? WritePacketInner(View buf, MultiCounterStat reportStat, IPv4OptionsSerializer options, Address destAddress, out bool sent)
    {
        sent = false;
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions
        {
            ReserveHeaderBytes = _ep.MaxHeaderLength(),
            Payload = Gvx.Buffer.MakeWithView(buf),
        });
        try
        {
            IAddressEndpoint? addressEndpoint = _ep.AcquireOutgoingPrimaryAddressRLocked(destAddress, default, false);
            if (addressEndpoint is null)
            {
                return null;
            }
            Address localAddr = addressEndpoint.AddressWithPrefix().Address;
            addressEndpoint.DecRef();
            if (_ep.AddIPHeader(localAddr, destAddress, pkt, new NetworkHeaderParams
            {
                Protocol = H.IGMPProtocolNumber,
                TTL = H.IGMPTTL,
                TOS = StackT.DefaultTOS,
            }, options) is { } err)
            {
                throw new InvalidOperationException($"failed to add IP header: {err}");
            }
            if (_ep.Nic.WritePacketToRemote(H.EthernetAddressFromMulticastIPv4Address(destAddress), pkt) is { } werr)
            {
                _ep.Stats_.IGMP.PacketsSent.Dropped.Increment();
                return werr;
            }
            reportStat.Increment();
            sent = true;
            return null;
        }
        finally
        {
            pkt.DecRef();
        }
    }

    internal void JoinGroup(Address groupAddress) => _genericMulticastProtocol.JoinGroupLocked(groupAddress);

    internal bool IsInGroup(Address groupAddress) => _genericMulticastProtocol.IsLocallyJoinedRLocked(groupAddress);

    internal Error? LeaveGroup(Address groupAddress) =>
        _genericMulticastProtocol.LeaveGroupLocked(groupAddress) ? null : ErrBadLocalAddress.Instance;

    internal void SoftLeaveAll() => _genericMulticastProtocol.MakeAllNonMemberLocked();

    internal void InitializeAll() => _genericMulticastProtocol.InitializeGroupsLocked();

    internal void SendQueuedReports() => _genericMulticastProtocol.SendQueuedReportsLocked();

    internal IGMPVersion SetVersion(IGMPVersion v)
    {
        IgmpProtocolMode prev = _mode;
        _igmpV1Job.Cancel();
        bool prevGenericModeV1;
        switch (v)
        {
            case IGMPVersion.IGMPVersion3:
                prevGenericModeV1 = _genericMulticastProtocol.SetV1ModeLocked(false);
                _mode = IgmpProtocolMode.V2OrV3;
                break;
            case IGMPVersion.IGMPVersion2:
                prevGenericModeV1 = _genericMulticastProtocol.SetV1ModeLocked(true);
                _mode = IgmpProtocolMode.V2OrV3;
                break;
            case IGMPVersion.IGMPVersion1:
                prevGenericModeV1 = _genericMulticastProtocol.SetV1ModeLocked(true);
                _mode = IgmpProtocolMode.V1;
                break;
            default:
                throw new InvalidOperationException($"unrecognized version = {(long)v}");
        }
        return ToIGMPVersion(prev, prevGenericModeV1);
    }

    private static IGMPVersion ToIGMPVersion(IgmpProtocolMode mode, bool genericV1) => mode switch
    {
        IgmpProtocolMode.V2OrV3 or IgmpProtocolMode.V1Compatibility => genericV1 ? IGMPVersion.IGMPVersion2 : IGMPVersion.IGMPVersion3,
        IgmpProtocolMode.V1 => IGMPVersion.IGMPVersion1,
        _ => throw new InvalidOperationException($"unrecognized mode = {(long)mode}"),
    };

    internal IGMPVersion GetVersion() => ToIGMPVersion(_mode, _genericMulticastProtocol.GetV1ModeLocked());
}
