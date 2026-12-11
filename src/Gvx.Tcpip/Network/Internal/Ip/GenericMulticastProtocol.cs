// Port of pkg/tcpip/network/internal/ip/generic_multicast_protocol.go: the
// state machine shared by IGMP (RFC 2236, RFC 3376) and MLD (RFC 2710,
// RFC 3810).
//
// Go keeps a struct per group in a map and writes it back after each change;
// here the map holds one mutable object per group, which every path writes
// back or deletes the same way. Timer deadlines use the monotonic clock: Go
// uses wall time, which has the same steps on a manual clock and keeps
// nanoseconds that DateTime would round.

using Gvx.MathRand;
using Gvx.Tcpip.Header;
using Gvx.Time;

namespace Gvx.Tcpip.Network.Internal.Ip;

/// <summary>The record types of a version 2 report (ip.MulticastGroupProtocolV2ReportRecordType).</summary>
public enum MulticastGroupProtocolV2ReportRecordType : long
{
    MulticastGroupProtocolV2ReportRecordModeIsInclude = 1,
    MulticastGroupProtocolV2ReportRecordModeIsExclude,
    MulticastGroupProtocolV2ReportRecordChangeToIncludeMode,
    MulticastGroupProtocolV2ReportRecordChangeToExcludeMode,
    MulticastGroupProtocolV2ReportRecordAllowNewSources,
    MulticastGroupProtocolV2ReportRecordBlockOldSources,
}

/// <summary>Builds a version 2 report (ip.MulticastGroupProtocolV2ReportBuilder).</summary>
public interface IMulticastGroupProtocolV2ReportBuilder
{
    void AddRecord(MulticastGroupProtocolV2ReportRecordType recordType, Address groupAddress);

    /// <summary>Sends the report; sent is false when it had no records.</summary>
    Error? Send(out bool sent);
}

/// <summary>A multicast group protocol such as IGMP or MLD (ip.MulticastGroupProtocol).</summary>
public interface IMulticastGroupProtocol
{
    bool Enabled();

    Error? SendReport(Address groupAddress, out bool sent);

    Error? SendLeave(Address groupAddress);

    bool ShouldPerformProtocol(Address groupAddress);

    IMulticastGroupProtocolV2ReportBuilder NewReportV2Builder();

    Duration V2QueryMaxRespCodeToV2Delay(ushort code);

    Duration V2QueryMaxRespCodeToV1Delay(ushort code);
}

/// <summary>Options for <see cref="GenericMulticastProtocolState"/> (ip.GenericMulticastProtocolOptions).</summary>
public struct GenericMulticastProtocolOptions
{
    public GoRand Rand;
    public IClock Clock;
    public IMulticastGroupProtocol Protocol;

    /// <summary>The longest delay of an unsolicited report.</summary>
    public Duration MaxUnsolicitedReportDelay;
}

/// <summary>The generic multicast group protocol state (ip.GenericMulticastProtocolState).</summary>
public sealed class GenericMulticastProtocolState
{
    private const byte UnsolicitedTransmissionCount = 2;
    private const byte MinQueryResponseTransmissionCount = 1;

    /// <summary>The default robustness variable (RFC 3376 8.1, RFC 3810 9.1).</summary>
    public const byte DefaultRobustnessVariable = 2;

    /// <summary>The default query interval (RFC 3376 8.2, RFC 3810 9.2).</summary>
    public static readonly Duration DefaultQueryInterval = Duration.FromSeconds(125);

    internal enum ProtocolMode
    {
        V2,
        V1,
        V1Compatibility,
    }

    // The state of one group (multicastGroupState).
    internal sealed class GroupState
    {
        internal ulong Joins;
        internal byte TransmissionLeft;
        internal bool LastToSendReport;
        internal Job DelayedReportJob = null!;
        internal MonotonicTime DelayedReportJobFiresAt;
        internal bool DelayedReportJobFiresAtSet;
        internal HashSet<Address> QueriedIncludeSources = [];
        internal bool DeleteScheduled;

        internal void CancelDelayedReportJob()
        {
            DelayedReportJob.Cancel();
            DelayedReportJobFiresAtSet = false;
            DelayedReportJobFiresAt = default;
            TransmissionLeft = 0;
        }

        internal void ClearQueriedIncludeSources() => QueriedIncludeSources.Clear();
    }

    internal GenericMulticastProtocolOptions _opts;
    internal Dictionary<Address, GroupState>? _memberships;
    internal Lock _protocolMU = null!;
    internal byte _robustnessVariable;
    internal Duration _queryInterval;
    internal ProtocolMode _mode;
    internal ITimer? _modeTimer;
    internal ITimer? _generalQueryV2Timer;
    internal MonotonicTime _generalQueryV2TimerFiresAt;
    internal bool _generalQueryV2TimerFiresAtSet;
    internal ITimer? _stateChangedReportV2Timer;
    internal bool _stateChangedReportV2TimerSet;

    /// <summary>Reports whether the protocol is in version 1 mode (GetV1ModeLocked).</summary>
    public bool GetV1ModeLocked() => _mode switch
    {
        ProtocolMode.V2 or ProtocolMode.V1Compatibility => false,
        ProtocolMode.V1 => true,
        _ => throw new InvalidOperationException($"unrecognized mode = {(int)_mode}"),
    };

    private void StopModeTimer() => _modeTimer?.Stop();

    /// <summary>Forces version 1 mode on or off and returns the previous value (SetV1ModeLocked).</summary>
    public bool SetV1ModeLocked(bool v)
    {
        if (GetV1ModeLocked() == v)
        {
            return v;
        }
        if (v)
        {
            StopModeTimer();
            CancelV2ReportTimers();
            _mode = ProtocolMode.V1;
            return false;
        }
        _mode = ProtocolMode.V2;
        return true;
    }

    private void CancelV2ReportTimers()
    {
        if (_generalQueryV2Timer is not null)
        {
            _generalQueryV2Timer.Stop();
            _generalQueryV2TimerFiresAtSet = false;
        }
        if (_stateChangedReportV2Timer is not null)
        {
            _stateChangedReportV2Timer.Stop();
            _stateChangedReportV2TimerSet = false;
        }
    }

    /// <summary>Initializes the state; protocolMU guards it (Init).</summary>
    public void Init(Lock protocolMU, GenericMulticastProtocolOptions opts)
    {
        if (_memberships is not null)
        {
            throw new InvalidOperationException("attempted to initialize generic membership protocol state twice");
        }
        _opts = opts;
        _memberships = [];
        _protocolMU = protocolMU;
        _robustnessVariable = DefaultRobustnessVariable;
        _queryInterval = DefaultQueryInterval;
        _mode = ProtocolMode.V2;
    }

    /// <summary>
    /// Re-initializes the fields a checkpoint does not save, after a restore
    /// (Restore): each group's delayed report job and pending reports, and
    /// the mode and state-changed report timers.
    /// </summary>
    /// <remarks>Precondition: protocolMU is held.</remarks>
    public void Restore(Lock protocolMU, GoRand rand)
    {
        _protocolMU = protocolMU;
        _opts.Rand = rand;
        // Go ranges over the map; each iteration touches only its own group.
        foreach ((Address groupAddress, GroupState info) in _memberships ?? [])
        {
            info.DelayedReportJob = NewDelayedReportJob(groupAddress);
            if (_mode != ProtocolMode.V2 && info.TransmissionLeft > 0)
            {
                SetDelayTimerForAddressLocked(groupAddress, info, CalculateDelayTimerDuration(_opts.MaxUnsolicitedReportDelay));
            }
        }
        if (_mode == ProtocolMode.V1Compatibility)
        {
            Duration modeRevertDelay = _robustnessVariable * _queryInterval;
            _modeTimer = _opts.Clock.AfterFunc(modeRevertDelay, () =>
            {
                lock (_protocolMU)
                {
                    _mode = ProtocolMode.V2;
                }
            });
        }
        if (_stateChangedReportV2TimerSet)
        {
            _stateChangedReportV2TimerSet = false;
            ScheduleStateChangedTimer();
        }
    }

    /// <summary>Leaves every group on the wire without forgetting memberships (MakeAllNonMemberLocked).</summary>
    public void MakeAllNonMemberLocked()
    {
        if (!_opts.Protocol.Enabled())
        {
            return;
        }
        StopModeTimer();
        CancelV2ReportTimers();
        IMulticastGroupProtocolV2ReportBuilder? v2ReportBuilder = null;
        Action<Address, GroupState> handler;
        switch (_mode)
        {
            case ProtocolMode.V2:
                IMulticastGroupProtocolV2ReportBuilder b = _opts.Protocol.NewReportV2Builder();
                v2ReportBuilder = b;
                handler = (groupAddress, info) =>
                {
                    info.CancelDelayedReportJob();
                    b.AddRecord(MulticastGroupProtocolV2ReportRecordType.MulticastGroupProtocolV2ReportRecordChangeToIncludeMode, groupAddress);
                };
                break;
            case ProtocolMode.V1Compatibility:
                // Return to version 2 for the next join.
                _mode = ProtocolMode.V2;
                handler = TransitionToNonMemberLocked;
                break;
            case ProtocolMode.V1:
                handler = TransitionToNonMemberLocked;
                break;
            default:
                throw new InvalidOperationException($"unrecognized mode = {(int)_mode}");
        }
        foreach ((Address groupAddress, GroupState info) in _memberships!.ToArray())
        {
            if (!ShouldPerformForGroup(groupAddress))
            {
                continue;
            }
            handler(groupAddress, info);
            if (info.DeleteScheduled)
            {
                _memberships!.Remove(groupAddress);
            }
            else
            {
                info.TransmissionLeft = 0;
            }
        }
        v2ReportBuilder?.Send(out _);
    }

    /// <summary>Announces every group again (InitializeGroupsLocked).</summary>
    public void InitializeGroupsLocked()
    {
        if (!_opts.Protocol.Enabled())
        {
            return;
        }
        IMulticastGroupProtocolV2ReportBuilder? v2ReportBuilder = _mode switch
        {
            ProtocolMode.V2 => _opts.Protocol.NewReportV2Builder(),
            ProtocolMode.V1Compatibility or ProtocolMode.V1 => null,
            _ => throw new InvalidOperationException($"unrecognized mode = {(int)_mode}"),
        };
        foreach ((Address groupAddress, GroupState info) in _memberships!.ToArray())
        {
            InitializeNewMemberLocked(groupAddress, info, v2ReportBuilder);
        }
        if (v2ReportBuilder is null)
        {
            return;
        }
        if (v2ReportBuilder.Send(out bool sent) is null && sent)
        {
            ScheduleStateChangedTimer();
        }
        else
        {
            // The report did not go out; send it again later.
            foreach ((Address groupAddress, GroupState info) in _memberships!)
            {
                if (!ShouldPerformForGroup(groupAddress))
                {
                    continue;
                }
                info.TransmissionLeft++;
            }
        }
    }

    /// <summary>Sends the reports queued while the protocol could not send (SendQueuedReportsLocked).</summary>
    public void SendQueuedReportsLocked()
    {
        if (_stateChangedReportV2TimerSet)
        {
            return;
        }
        foreach ((Address groupAddress, GroupState info) in _memberships!.ToArray())
        {
            if (!info.DelayedReportJobFiresAtSet)
            {
                switch (_mode)
                {
                    case ProtocolMode.V2:
                        SendV2ReportAndMaybeScheduleChangedTimer(groupAddress, info, MulticastGroupProtocolV2ReportRecordType.MulticastGroupProtocolV2ReportRecordChangeToExcludeMode);
                        break;
                    case ProtocolMode.V1Compatibility or ProtocolMode.V1:
                        MaybeSendReportLocked(groupAddress, info);
                        break;
                    default:
                        throw new InvalidOperationException($"unrecognized mode = {(int)_mode}");
                }
            }
        }
    }

    internal Job NewDelayedReportJob(Address groupAddress) => Job.NewJob(_opts.Clock, _protocolMU, () =>
    {
        if (!_opts.Protocol.Enabled())
        {
            throw new InvalidOperationException($"delayed report job fired for group {groupAddress} while the multicast group protocol is disabled");
        }
        if (!_memberships!.TryGetValue(groupAddress, out GroupState? info))
        {
            throw new InvalidOperationException($"expected to find group state for group = {groupAddress}");
        }
        info.DelayedReportJobFiresAtSet = false;
        info.DelayedReportJobFiresAt = default;
        switch (_mode)
        {
            case ProtocolMode.V2:
                IMulticastGroupProtocolV2ReportBuilder reportBuilder = _opts.Protocol.NewReportV2Builder();
                reportBuilder.AddRecord(MulticastGroupProtocolV2ReportRecordType.MulticastGroupProtocolV2ReportRecordModeIsExclude, groupAddress);
                reportBuilder.Send(out _);
                break;
            case ProtocolMode.V1Compatibility or ProtocolMode.V1:
                MaybeSendReportLocked(groupAddress, info);
                break;
            default:
                throw new InvalidOperationException($"unrecognized mode = {(int)_mode}");
        }
        info.ClearQueriedIncludeSources();
    });

    /// <summary>Joins a group, or counts another join (JoinGroupLocked).</summary>
    public void JoinGroupLocked(Address groupAddress)
    {
        if (_memberships!.TryGetValue(groupAddress, out GroupState? info))
        {
            info.Joins++;
            if (info.Joins > 1)
            {
                // The group was already joined.
                return;
            }
        }
        else
        {
            info = new GroupState { Joins = 1, LastToSendReport = false, DelayedReportJob = NewDelayedReportJob(groupAddress) };
        }
        info.DeleteScheduled = false;
        info.ClearQueriedIncludeSources();
        info.DelayedReportJobFiresAtSet = false;
        info.DelayedReportJobFiresAt = default;
        info.LastToSendReport = false;
        InitializeNewMemberLocked(groupAddress, info, null);
        _memberships[groupAddress] = info;
    }

    /// <summary>Reports whether the group is joined and not being left (IsLocallyJoinedRLocked).</summary>
    public bool IsLocallyJoinedRLocked(Address groupAddress) =>
        _memberships!.TryGetValue(groupAddress, out GroupState? info) && !info.DeleteScheduled;

    private bool SendV2ReportAndMaybeScheduleChangedTimer(Address groupAddress, GroupState info, MulticastGroupProtocolV2ReportRecordType recordType)
    {
        if (info.TransmissionLeft == 0)
        {
            return false;
        }
        bool successfullySentAndHasMore = false;
        IMulticastGroupProtocolV2ReportBuilder reportBuilder = _opts.Protocol.NewReportV2Builder();
        reportBuilder.AddRecord(recordType, groupAddress);
        if (reportBuilder.Send(out bool sent) is null && sent)
        {
            info.TransmissionLeft--;
            successfullySentAndHasMore = info.TransmissionLeft != 0;
            if (successfullySentAndHasMore)
            {
                ScheduleStateChangedTimer();
            }
        }
        return successfullySentAndHasMore;
    }

    private void ScheduleStateChangedTimer()
    {
        if (_stateChangedReportV2TimerSet)
        {
            return;
        }
        Duration delay = CalculateDelayTimerDuration(_opts.MaxUnsolicitedReportDelay);
        if (_stateChangedReportV2Timer is null)
        {
            _stateChangedReportV2Timer = _opts.Clock.AfterFunc(delay, OnStateChangedReportV2Timer);
        }
        else
        {
            _stateChangedReportV2Timer.Reset(delay);
        }
        _stateChangedReportV2TimerSet = true;
    }

    private void OnStateChangedReportV2Timer()
    {
        lock (_protocolMU)
        {
            IMulticastGroupProtocolV2ReportBuilder reportBuilder = _opts.Protocol.NewReportV2Builder();
            bool nonEmptyReport = false;
            foreach ((Address groupAddress, GroupState info) in _memberships!.ToArray())
            {
                if (info.TransmissionLeft == 0 || !ShouldPerformForGroup(groupAddress))
                {
                    continue;
                }
                info.TransmissionLeft--;
                nonEmptyReport = true;
                MulticastGroupProtocolV2ReportRecordType mode = info.DeleteScheduled
                    ? MulticastGroupProtocolV2ReportRecordType.MulticastGroupProtocolV2ReportRecordChangeToIncludeMode
                    : MulticastGroupProtocolV2ReportRecordType.MulticastGroupProtocolV2ReportRecordChangeToExcludeMode;
                reportBuilder.AddRecord(mode, groupAddress);
                if (info.DeleteScheduled && info.TransmissionLeft == 0)
                {
                    // The last leave report went out.
                    _memberships!.Remove(groupAddress);
                }
            }
            reportBuilder.Send(out _);
            if (nonEmptyReport)
            {
                _stateChangedReportV2Timer!.Reset(CalculateDelayTimerDuration(_opts.MaxUnsolicitedReportDelay));
            }
            else
            {
                _stateChangedReportV2TimerSet = false;
            }
        }
    }

    /// <summary>Leaves a group once every join is left. Returns false if it was not joined (LeaveGroupLocked).</summary>
    public bool LeaveGroupLocked(Address groupAddress)
    {
        if (!_memberships!.TryGetValue(groupAddress, out GroupState? info) || info.Joins == 0)
        {
            return false;
        }
        info.Joins--;
        if (info.Joins != 0)
        {
            return true;
        }
        info.DeleteScheduled = true;
        info.CancelDelayedReportJob();
        if (!ShouldPerformForGroup(groupAddress))
        {
            _memberships.Remove(groupAddress);
            return true;
        }
        switch (_mode)
        {
            case ProtocolMode.V2:
                info.TransmissionLeft = _robustnessVariable;
                if (!SendV2ReportAndMaybeScheduleChangedTimer(groupAddress, info, MulticastGroupProtocolV2ReportRecordType.MulticastGroupProtocolV2ReportRecordChangeToIncludeMode))
                {
                    _memberships.Remove(groupAddress);
                }
                break;
            case ProtocolMode.V1Compatibility or ProtocolMode.V1:
                TransitionToNonMemberLocked(groupAddress, info);
                _memberships.Remove(groupAddress);
                break;
            default:
                throw new InvalidOperationException($"unrecognized mode = {(int)_mode}");
        }
        return true;
    }

    /// <summary>Handles a version 2 query (HandleQueryV2Locked).</summary>
    public void HandleQueryV2Locked(Address groupAddress, ushort maxResponseCode, AddressIterator sources, byte robustnessVariable, Duration queryInterval)
    {
        if (!_opts.Protocol.Enabled())
        {
            return;
        }
        switch (_mode)
        {
            case ProtocolMode.V1Compatibility or ProtocolMode.V1:
                HandleQueryInnerLocked(groupAddress, _opts.Protocol.V2QueryMaxRespCodeToV1Delay(maxResponseCode));
                return;
            case ProtocolMode.V2:
                break;
            default:
                throw new InvalidOperationException($"unrecognized mode = {(int)_mode}");
        }
        if (robustnessVariable != 0)
        {
            _robustnessVariable = robustnessVariable;
        }
        if (queryInterval.Nanoseconds() != 0)
        {
            _queryInterval = queryInterval;
        }
        Duration maxResponseTime = CalculateDelayTimerDuration(_opts.Protocol.V2QueryMaxRespCodeToV2Delay(maxResponseCode));

        // A pending general query response that fires sooner covers this query.
        MonotonicTime now = _opts.Clock.NowMonotonic();
        if (_generalQueryV2TimerFiresAtSet && _generalQueryV2TimerFiresAt.Sub(now) <= maxResponseTime)
        {
            return;
        }
        if (groupAddress.Unspecified())
        {
            if (_generalQueryV2Timer is null)
            {
                _generalQueryV2Timer = _opts.Clock.AfterFunc(maxResponseTime, OnGeneralQueryV2Timer);
            }
            else
            {
                _generalQueryV2Timer.Reset(maxResponseTime);
            }
            _generalQueryV2TimerFiresAt = now.Add(maxResponseTime);
            _generalQueryV2TimerFiresAtSet = true;
            return;
        }
        if (_memberships!.TryGetValue(groupAddress, out GroupState? info) && !info.DeleteScheduled && ShouldPerformForGroup(groupAddress))
        {
            if (!info.DelayedReportJobFiresAtSet || (!sources.Done() && info.QueriedIncludeSources.Count != 0))
            {
                while (sources.Next(out Address source))
                {
                    info.QueriedIncludeSources.Add(source);
                }
            }
            else
            {
                info.ClearQueriedIncludeSources();
            }
            SetDelayTimerForAddressLocked(groupAddress, info, maxResponseTime);
        }
    }

    private void OnGeneralQueryV2Timer()
    {
        lock (_protocolMU)
        {
            _generalQueryV2TimerFiresAtSet = false;
            _generalQueryV2TimerFiresAt = default;
            IMulticastGroupProtocolV2ReportBuilder reportBuilder = _opts.Protocol.NewReportV2Builder();
            foreach ((Address groupAddress, GroupState info) in _memberships!)
            {
                if (info.DeleteScheduled || !ShouldPerformForGroup(groupAddress))
                {
                    continue;
                }
                reportBuilder.AddRecord(MulticastGroupProtocolV2ReportRecordType.MulticastGroupProtocolV2ReportRecordModeIsExclude, groupAddress);
            }
            reportBuilder.Send(out _);
        }
    }

    /// <summary>Handles a version 1 query and enters version 1 compatibility mode (HandleQueryLocked).</summary>
    public void HandleQueryLocked(Address groupAddress, Duration maxResponseTime)
    {
        if (!_opts.Protocol.Enabled())
        {
            return;
        }
        switch (_mode)
        {
            case ProtocolMode.V2 or ProtocolMode.V1Compatibility:
                Duration modeRevertDelay = _robustnessVariable * _queryInterval;
                if (_modeTimer is null)
                {
                    _modeTimer = _opts.Clock.AfterFunc(modeRevertDelay, () =>
                    {
                        lock (_protocolMU)
                        {
                            _mode = ProtocolMode.V2;
                        }
                    });
                }
                else
                {
                    _modeTimer.Reset(modeRevertDelay);
                }
                _mode = ProtocolMode.V1Compatibility;
                CancelV2ReportTimers();
                break;
            case ProtocolMode.V1:
                break;
            default:
                throw new InvalidOperationException($"unrecognized mode = {(int)_mode}");
        }
        HandleQueryInnerLocked(groupAddress, maxResponseTime);
    }

    private void HandleQueryInnerLocked(Address groupAddress, Duration maxResponseTime)
    {
        maxResponseTime = CalculateDelayTimerDuration(maxResponseTime);
        if (groupAddress.Unspecified())
        {
            // A general query covers every group.
            foreach ((Address g, GroupState info) in _memberships!)
            {
                SetDelayTimerForAddressLocked(g, info, maxResponseTime);
            }
        }
        else if (_memberships!.TryGetValue(groupAddress, out GroupState? info) && !info.DeleteScheduled)
        {
            SetDelayTimerForAddressLocked(groupAddress, info, maxResponseTime);
        }
    }

    /// <summary>Handles a report of another host for the group (HandleReportLocked).</summary>
    public void HandleReportLocked(Address groupAddress)
    {
        if (!_opts.Protocol.Enabled())
        {
            return;
        }
        // Another host answered; this host need not (RFC 2236 3, RFC 2710 4).
        if (_memberships!.TryGetValue(groupAddress, out GroupState? info))
        {
            info.CancelDelayedReportJob();
            info.LastToSendReport = false;
        }
    }

    private void InitializeNewMemberLocked(Address groupAddress, GroupState info, IMulticastGroupProtocolV2ReportBuilder? callersV2ReportBuilder)
    {
        if (!ShouldPerformForGroup(groupAddress))
        {
            return;
        }
        info.LastToSendReport = false;
        switch (_mode)
        {
            case ProtocolMode.V2:
                info.TransmissionLeft = _robustnessVariable;
                if (callersV2ReportBuilder is null)
                {
                    SendV2ReportAndMaybeScheduleChangedTimer(groupAddress, info, MulticastGroupProtocolV2ReportRecordType.MulticastGroupProtocolV2ReportRecordChangeToExcludeMode);
                }
                else
                {
                    callersV2ReportBuilder.AddRecord(MulticastGroupProtocolV2ReportRecordType.MulticastGroupProtocolV2ReportRecordChangeToExcludeMode, groupAddress);
                    info.TransmissionLeft--;
                }
                break;
            case ProtocolMode.V1Compatibility or ProtocolMode.V1:
                info.TransmissionLeft = UnsolicitedTransmissionCount;
                MaybeSendReportLocked(groupAddress, info);
                break;
            default:
                throw new InvalidOperationException($"unrecognized mode = {(int)_mode}");
        }
    }

    private bool ShouldPerformForGroup(Address groupAddress) =>
        _opts.Protocol.ShouldPerformProtocol(groupAddress) && _opts.Protocol.Enabled();

    private void MaybeSendReportLocked(Address groupAddress, GroupState info)
    {
        if (info.TransmissionLeft == 0)
        {
            return;
        }
        // Count a report only once it was sent (RFC 2236 3, RFC 2710 4).
        if (_opts.Protocol.SendReport(groupAddress, out bool sent) is null && sent)
        {
            info.LastToSendReport = true;
            info.TransmissionLeft--;
            if (info.TransmissionLeft > 0)
            {
                SetDelayTimerForAddressLocked(groupAddress, info, CalculateDelayTimerDuration(_opts.MaxUnsolicitedReportDelay));
            }
        }
    }

    private void MaybeSendLeave(Address groupAddress, bool lastToSendReport)
    {
        if (!ShouldPerformForGroup(groupAddress) || !lastToSendReport)
        {
            return;
        }
        _ = _opts.Protocol.SendLeave(groupAddress);
    }

    private void TransitionToNonMemberLocked(Address groupAddress, GroupState info)
    {
        info.CancelDelayedReportJob();
        MaybeSendLeave(groupAddress, info.LastToSendReport);
        info.LastToSendReport = false;
    }

    private void SetDelayTimerForAddressLocked(Address groupAddress, GroupState info, Duration maxResponseTime)
    {
        if (!ShouldPerformForGroup(groupAddress))
        {
            return;
        }
        if (info.TransmissionLeft < MinQueryResponseTransmissionCount)
        {
            info.TransmissionLeft = MinQueryResponseTransmissionCount;
        }
        // A report due sooner already answers.
        MonotonicTime now = _opts.Clock.NowMonotonic();
        if (info.DelayedReportJobFiresAtSet && info.DelayedReportJobFiresAt.Sub(now) <= maxResponseTime)
        {
            return;
        }
        info.DelayedReportJob.Cancel();
        info.DelayedReportJob.Schedule(maxResponseTime);
        info.DelayedReportJobFiresAt = now.Add(maxResponseTime);
        info.DelayedReportJobFiresAtSet = true;
    }

    private Duration CalculateDelayTimerDuration(Duration maxRespTime)
    {
        // A delay in [0, maxRespTime) (RFC 2236 3, RFC 2710 4).
        if (maxRespTime.Nanoseconds() == 0)
        {
            return default;
        }
        return new Duration(_opts.Rand.Int63n(maxRespTime.Nanoseconds()));
    }
}
