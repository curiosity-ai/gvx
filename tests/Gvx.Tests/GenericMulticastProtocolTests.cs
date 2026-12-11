// Differential tests for the generic multicast protocol of
// pkg/tcpip/network/internal/ip, replaying tests/golden/gmp/gmp.txt from
// oracle/gmpshadow. grestore lines stop every timer, as a restored state has
// none, and call Restore.

using Gvx.MathRand;
using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Network.Internal.Ip;
using Gvx.Time;
using static Gvx.Tests.TcpipGolden;

namespace Gvx.Tests;

public class GenericMulticastProtocolTests
{
    private static readonly Address[] Groups =
    [
        Address.AddrFrom4(224, 0, 0, 1), Address.AddrFrom4(224, 0, 1, 1), Address.AddrFrom4(224, 0, 1, 2),
        Address.AddrFrom4(239, 1, 2, 3), Address.AddrFrom4(0, 0, 0, 0),
    ];

    private sealed class ConstSource(long v) : ISource
    {
        public long Int63() => v;

        public void Seed(long seed)
        {
        }
    }

    private sealed class FakeProto(List<string> log) : IMulticastGroupProtocol
    {
        public bool IsEnabled;
        public bool Fail;
        public readonly List<string> Log = log;

        private sealed class Builder(FakeProto p) : IMulticastGroupProtocolV2ReportBuilder
        {
            private readonly List<string> _records = [];

            public void AddRecord(MulticastGroupProtocolV2ReportRecordType recordType, Address groupAddress) =>
                _records.Add($"{(long)recordType}.{groupAddress}");

            public Error? Send(out bool sent)
            {
                sent = false;
                if (_records.Count == 0)
                {
                    return null;
                }
                _records.Sort(StringComparer.Ordinal);
                if (p.Fail)
                {
                    p.Log.Add("v2fail:" + string.Join("+", _records));
                    return ErrNoBufferSpace.Instance;
                }
                p.Log.Add("v2:" + string.Join("+", _records));
                sent = true;
                return null;
            }
        }

        public bool Enabled() => IsEnabled;

        public Error? SendReport(Address groupAddress, out bool sent)
        {
            sent = false;
            if (Fail)
            {
                Log.Add("repfail:" + groupAddress);
                return ErrNoBufferSpace.Instance;
            }
            Log.Add("rep:" + groupAddress);
            sent = true;
            return null;
        }

        public Error? SendLeave(Address groupAddress)
        {
            Log.Add("leave:" + groupAddress);
            return null;
        }

        public bool ShouldPerformProtocol(Address groupAddress) => groupAddress != Groups[0];

        public IMulticastGroupProtocolV2ReportBuilder NewReportV2Builder() => new Builder(this);

        public Duration V2QueryMaxRespCodeToV2Delay(ushort code) => new(code * 100_000_000L);

        public Duration V2QueryMaxRespCodeToV1Delay(ushort code) => new(code * 100_000_000L);
    }

    [Fact]
    public void Golden()
    {
        var log = new List<string>();
        var mu = new Lock();
        ManualClock clock = null!;
        FakeProto p = null!;
        GenericMulticastProtocolState g = null!;
        string? pendingLog = null;
        string? pendingState = null;
        long cv = 0;

        TcpipGolden.Handler Op(Func<string[], string> fn) => fields =>
        {
            if (pendingLog is not null)
            {
                return "<log Go did not print: " + pendingLog + ">";
            }
            string res;
            lock (mu)
            {
                res = fn(fields);
            }
            clock.RunImmediatelyScheduledJobs();
            lock (mu)
            {
                log.Sort(StringComparer.Ordinal);
                pendingLog = log.Count > 0 ? string.Join(",", log) : null;
                log.Clear();
                var joined = new List<string>();
                for (int i = 0; i < Groups.Length - 1; i++)
                {
                    if (g.IsLocallyJoinedRLocked(Groups[i]))
                    {
                        joined.Add(i.ToString(System.Globalization.CultureInfo.InvariantCulture));
                    }
                }
                pendingState = string.Join(",", joined);
            }
            return res;
        };

        Replay("gmp", "gmp.txt", 15000, new()
        {
            ["gnew"] = f =>
            {
                clock = ManualClock.NewManualClock();
                log.Clear();
                pendingLog = null;
                cv = L(f[1]);
                p = new FakeProto(log) { IsEnabled = Bool(f[3]) };
                g = new GenericMulticastProtocolState();
                g.Init(mu, new GenericMulticastProtocolOptions
                {
                    Rand = new GoRand(new ConstSource(L(f[1]))),
                    Clock = clock,
                    Protocol = p,
                    MaxUnsolicitedReportDelay = new Duration(L(f[2])),
                });
                return "ok";
            },
            ["gjoin"] = Op(f =>
            {
                Address a = Groups[L(f[1])];
                g.JoinGroupLocked(a);
                return B(g.IsLocallyJoinedRLocked(a));
            }),
            ["gleave"] = Op(f =>
            {
                Address a = Groups[L(f[1])];
                bool left = g.LeaveGroupLocked(a);
                return $"{B(left)} {B(g.IsLocallyJoinedRLocked(a))}";
            }),
            ["gq1"] = Op(f =>
            {
                g.HandleQueryLocked(Groups[L(f[1])], new Duration(L(f[2])));
                return B(g.GetV1ModeLocked());
            }),
            ["gq2"] = Op(f =>
            {
                byte[] b = Unhex(f[3]);
                Assert.True(new IGMPv3Query(b).Sources(out AddressIterator it));
                g.HandleQueryV2Locked(Groups[L(f[1])], (ushort)L(f[2]), it, (byte)L(f[4]), new Duration(L(f[5])));
                return "ok";
            }),
            ["greport"] = Op(f =>
            {
                g.HandleReportLocked(Groups[L(f[1])]);
                return "ok";
            }),
            ["gnonmember"] = Op(_ =>
            {
                g.MakeAllNonMemberLocked();
                return "ok";
            }),
            ["ginit"] = Op(_ =>
            {
                g.InitializeGroupsLocked();
                return "ok";
            }),
            ["gqueued"] = Op(_ =>
            {
                g.SendQueuedReportsLocked();
                return "ok";
            }),
            ["genabled"] = Op(f =>
            {
                if (Bool(f[1]))
                {
                    p.IsEnabled = true;
                    g.InitializeGroupsLocked();
                }
                else
                {
                    g.MakeAllNonMemberLocked();
                    p.IsEnabled = false;
                }
                return "ok";
            }),
            ["gfail"] = Op(f =>
            {
                p.Fail = Bool(f[1]);
                return "ok";
            }),
            ["gv1"] = Op(f => B(g.SetV1ModeLocked(Bool(f[1])))),
            ["grestore"] = Op(_ =>
            {
                // A checkpoint keeps no timers: stop them, as a restored
                // state has none, then restore (Go: Restore).
                foreach (GenericMulticastProtocolState.GroupState info in g._memberships!.Values)
                {
                    info.DelayedReportJob.Cancel();
                }
                g._modeTimer?.Stop();
                g._generalQueryV2Timer?.Stop();
                g._stateChangedReportV2Timer?.Stop();
                g.Restore(mu, new GoRand(new ConstSource(cv)));
                return "ok";
            }),
            ["gadvance"] = f =>
            {
                if (pendingLog is not null)
                {
                    return "<log Go did not print: " + pendingLog + ">";
                }
                clock.Advance(new Duration(L(f[1])));
                return Op(_ => B(g.GetV1ModeLocked()))(f);
            },
            ["glog"] = _ =>
            {
                string? s = pendingLog;
                pendingLog = null;
                return s ?? "<no log>";
            },
            ["gstate"] = _ => pendingState ?? "<no state>",
        });
    }
}
