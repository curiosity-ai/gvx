// Port of pkg/tcpip/network/ipv6/mld.go: MLDv1 (RFC 2710) and MLDv2
// (RFC 3810) on top of the generic multicast protocol of network/internal/ip.

using Gvx.Tcpip.Header;
using Gvx.Tcpip.Network.Internal.Ip;
using Gvx.Tcpip.Stack;
using Gvx.Time;
using H = Gvx.Tcpip.Header.Header;
using StackT = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Tcpip.Network.Ipv6;

/// <summary>The forced version of MLD (ipv6.MLDVersion).</summary>
public enum MLDVersion : long
{
    MLDVersion1 = 1,
    MLDVersion2,
}

/// <summary>A network endpoint that supports MLD (ipv6.MLDEndpoint).</summary>
public interface IMLDEndpoint
{
    /// <summary>Sets the MLD version and returns the previous one.</summary>
    MLDVersion SetMLDVersion(MLDVersion v);

    MLDVersion GetMLDVersion();
}

/// <summary>Options for MLD (ipv6.MLDOptions).</summary>
public struct MLDOptions
{
    /// <summary>Whether MLD runs. Ignored (false) on loopback interfaces.</summary>
    public bool Enabled;
}

/// <summary>The MLD state of an endpoint (ipv6.mldState).</summary>
internal sealed class MldState(Endpoint ep) : IMulticastGroupProtocol
{
    // The Hop-by-Hop header with a Router Alert option that every MLD message carries.
    private static readonly IPv6ExtHdrSerializer RouterAlertHeaders = new IPv6SerializableExtHdr[]
    {
        new IPv6SerializableHopByHopExtHdr(new IPv6RouterAlertOption { Value = IPv6RouterAlertValue.IPv6RouterAlertMLD }),
    };

    internal readonly Endpoint _ep = ep;
    internal readonly GenericMulticastProtocolState _genericMulticastProtocol = new();

    public bool Enabled() => _ep.Proto.Options.MLD.Enabled && !_ep.Nic.IsLoopback() && _ep.Enabled();

    public Error? SendReport(Address groupAddress, out bool sent) =>
        WritePacket(groupAddress, groupAddress, ICMPv6Type.ICMPv6MulticastListenerReport, out sent);

    public Error? SendLeave(Address groupAddress) =>
        WritePacket(H.IPv6AllRoutersLinkLocalMulticastAddress, groupAddress, ICMPv6Type.ICMPv6MulticastListenerDone, out _);

    public bool ShouldPerformProtocol(Address groupAddress)
    {
        if (groupAddress == H.IPv6AllNodesMulticastAddress)
        {
            return false;
        }
        IPv6MulticastScope scope = H.V6MulticastScope(groupAddress);
        return scope != IPv6MulticastScope.IPv6Reserved0MulticastScope && scope != IPv6MulticastScope.IPv6InterfaceLocalMulticastScope;
    }

    /// <summary>Builds an MLDv2 report (ipv6.mldv2ReportBuilder).</summary>
    private sealed class Mldv2ReportBuilder(MldState mld) : IMulticastGroupProtocolV2ReportBuilder
    {
        internal readonly List<MLDv2ReportMulticastAddressRecordSerializer> _records = [];

        public void AddRecord(MulticastGroupProtocolV2ReportRecordType genericRecordType, Address groupAddress)
        {
            MLDv2ReportRecordType recordType = genericRecordType switch
            {
                MulticastGroupProtocolV2ReportRecordType.MulticastGroupProtocolV2ReportRecordModeIsInclude => MLDv2ReportRecordType.MLDv2ReportRecordModeIsInclude,
                MulticastGroupProtocolV2ReportRecordType.MulticastGroupProtocolV2ReportRecordModeIsExclude => MLDv2ReportRecordType.MLDv2ReportRecordModeIsExclude,
                MulticastGroupProtocolV2ReportRecordType.MulticastGroupProtocolV2ReportRecordChangeToIncludeMode => MLDv2ReportRecordType.MLDv2ReportRecordChangeToIncludeMode,
                MulticastGroupProtocolV2ReportRecordType.MulticastGroupProtocolV2ReportRecordChangeToExcludeMode => MLDv2ReportRecordType.MLDv2ReportRecordChangeToExcludeMode,
                MulticastGroupProtocolV2ReportRecordType.MulticastGroupProtocolV2ReportRecordAllowNewSources => MLDv2ReportRecordType.MLDv2ReportRecordAllowNewSources,
                MulticastGroupProtocolV2ReportRecordType.MulticastGroupProtocolV2ReportRecordBlockOldSources => MLDv2ReportRecordType.MLDv2ReportRecordBlockOldSources,
                _ => throw new InvalidOperationException($"unrecognied genericRecordType = {(long)genericRecordType}"),
            };
            _records.Add(new MLDv2ReportMulticastAddressRecordSerializer { RecordType = recordType, MulticastAddress = groupAddress, Sources = null });
        }

        public Error? Send(out bool sent)
        {
            if (_records.Count == 0)
            {
                sent = false;
                return null;
            }
            int mtu = (int)mld._ep.MTU() - RouterAlertHeaders.Length();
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
                var serializer = new MLDv2ReportSerializer { Records = _records.GetRange(start, maxRecords).ToArray() };
                start += maxRecords;
                View icmpView = View.NewSize(H.ICMPv6HeaderSize + serializer.Length());
                serializer.SerializeInto(((ICMPv6)icmpView.AsSlice()).MessageBody());
                Error? err = mld.WritePacketInner(icmpView, ICMPv6Type.ICMPv6MulticastListenerV2Report,
                    mld._ep.Stats_.ICMP.PacketsSent.P.MulticastListenerReportV2, RouterAlertHeaders, H.MLDv2RoutersAddress, out bool sentWithSpecifiedAddress);
                if (err is not null || !sentWithSpecifiedAddress)
                {
                    allSentWithSpecifiedAddress = false;
                }
                // With maxRecords == 0 Go loops forever; an MTU this small
                // cannot carry IPv6 at all.
                if (maxRecords == 0)
                {
                    break;
                }
            }
            sent = allSentWithSpecifiedAddress;
            return firstErr;
        }
    }

    public IMulticastGroupProtocolV2ReportBuilder NewReportV2Builder() => new Mldv2ReportBuilder(this);

    public Duration V2QueryMaxRespCodeToV2Delay(ushort code) => H.MLDv2MaximumResponseDelay(code);

    public Duration V2QueryMaxRespCodeToV1Delay(ushort code) => new(code * Duration.MillisecondNs);

    internal void Init()
    {
        StackT stk = _ep.Proto.Stack;
        _genericMulticastProtocol.Init(_ep.Mu, new GenericMulticastProtocolOptions
        {
            Rand = stk.InsecureRNG(),
            Clock = stk.Clock(),
            Protocol = this,
            MaxUnsolicitedReportDelay = Ipv6.UnsolicitedReportIntervalMax,
        });
    }

    /// <summary>Re-initializes what a checkpoint does not save, after a restore (restore).</summary>
    /// <remarks>Precondition: the endpoint's Mu is held.</remarks>
    internal void Restore() => _genericMulticastProtocol.Restore(_ep.Mu, _ep.Proto.Stack.InsecureRNG());

    internal void HandleMulticastListenerQuery(MLD mldHdr) =>
        _genericMulticastProtocol.HandleQueryLocked(mldHdr.MulticastAddress(), mldHdr.MaximumResponseDelay());

    internal void HandleMulticastListenerQueryV2(MLDv2Query mldHdr)
    {
        if (!mldHdr.Sources(out AddressIterator sources))
        {
            return;
        }
        _genericMulticastProtocol.HandleQueryV2Locked(
            mldHdr.MulticastAddress(),
            mldHdr.MaximumResponseCode(),
            sources,
            mldHdr.QuerierRobustnessVariable(),
            mldHdr.QuerierQueryInterval());
    }

    internal void HandleMulticastListenerReport(MLD mldHdr) => _genericMulticastProtocol.HandleReportLocked(mldHdr.MulticastAddress());

    internal void JoinGroup(Address groupAddress) => _genericMulticastProtocol.JoinGroupLocked(groupAddress);

    internal bool IsInGroup(Address groupAddress) => _genericMulticastProtocol.IsLocallyJoinedRLocked(groupAddress);

    internal Error? LeaveGroup(Address groupAddress) =>
        _genericMulticastProtocol.LeaveGroupLocked(groupAddress) ? null : ErrBadLocalAddress.Instance;

    internal void SoftLeaveAll() => _genericMulticastProtocol.MakeAllNonMemberLocked();

    internal void InitializeAll() => _genericMulticastProtocol.InitializeGroupsLocked();

    internal void SendQueuedReports() => _genericMulticastProtocol.SendQueuedReportsLocked();

    internal MLDVersion SetVersion(MLDVersion v)
    {
        bool prev = v switch
        {
            MLDVersion.MLDVersion2 => _genericMulticastProtocol.SetV1ModeLocked(false),
            MLDVersion.MLDVersion1 => _genericMulticastProtocol.SetV1ModeLocked(true),
            _ => throw new InvalidOperationException($"unrecognized version = {(long)v}"),
        };
        return ToMLDVersion(prev);
    }

    private static MLDVersion ToMLDVersion(bool v1Generic) => v1Generic ? MLDVersion.MLDVersion1 : MLDVersion.MLDVersion2;

    internal MLDVersion GetVersion() => ToMLDVersion(_genericMulticastProtocol.GetV1ModeLocked());

    private Error? WritePacket(Address destAddress, Address groupAddress, ICMPv6Type mldType, out bool sent)
    {
        ref MultiCounterICMPv6SentPacketStats sentStats = ref _ep.Stats_.ICMP.PacketsSent;
        MultiCounterStat mldStat = mldType switch
        {
            ICMPv6Type.ICMPv6MulticastListenerReport => sentStats.P.MulticastListenerReport,
            ICMPv6Type.ICMPv6MulticastListenerDone => sentStats.P.MulticastListenerDone,
            _ => throw new InvalidOperationException($"unrecognized mld type = {(byte)mldType}"),
        };
        View icmpView = View.NewSize(H.ICMPv6HeaderSize + H.MLDMinimumSize);
        ((MLD)((ICMPv6)icmpView.AsSlice()).MessageBody()).SetMulticastAddress(groupAddress);
        return WritePacketInner(icmpView, mldType, mldStat, RouterAlertHeaders, destAddress, out sent);
    }

    private Error? WritePacketInner(View buf, ICMPv6Type mldType, MultiCounterStat reportStat, IPv6ExtHdrSerializer extensionHeaders, Address destAddress, out bool sent)
    {
        sent = false;
        ICMPv6 icmp = buf.AsSlice();
        icmp.SetType(mldType);

        // RFC 3590 section 4: use a link-local source address when one is
        // assigned, and the unspecified address otherwise.
        Address localAddress = _ep.GetLinkLocalAddressRLocked();
        if (localAddress.BitLen() == 0)
        {
            localAddress = H.IPv6Any;
        }
        icmp.SetChecksum(H.ICMPv6Checksum(new ICMPv6ChecksumParams { Header = icmp, Src = localAddress, Dst = destAddress }));

        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions
        {
            ReserveHeaderBytes = _ep.MaxHeaderLength() + extensionHeaders.Length(),
            Payload = Gvx.Buffer.MakeWithView(buf),
        });
        try
        {
            if (Ipv6.AddIPHeader(localAddress, destAddress, pkt, new NetworkHeaderParams
            {
                Protocol = H.ICMPv6ProtocolNumber,
                TTL = H.MLDHopLimit,
            }, extensionHeaders) is { } err)
            {
                throw new InvalidOperationException($"failed to add IP header: {err}");
            }
            if (_ep.Nic.WritePacketToRemote(H.EthernetAddressFromMulticastIPv6Address(destAddress), pkt) is { } werr)
            {
                _ep.Stats_.ICMP.PacketsSent.Dropped.Increment();
                return werr;
            }
            reportStat.Increment();
            sent = localAddress != H.IPv6Any;
            return null;
        }
        finally
        {
            pkt.DecRef();
        }
    }
}
