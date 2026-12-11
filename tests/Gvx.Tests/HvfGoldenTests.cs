// Replays tests/golden/hvf/hvf.txt, produced by oracle/golden_hvf.go from the
// host-independent files of pkg/sentry/platform/hvf through
// oracle/hvfshadow/emit.go.

using System.Globalization;
using System.Runtime.CompilerServices;
using Gvx.Interop;
using Gvx.Sentry.Platform.Hvcommon;
using Gvx.Sentry.Platform.Hvf;
using static Gvx.Tests.WhpxGoldenTests;
using H = Gvx.Sentry.Platform.Hvf.Hvf;

namespace Gvx.Tests;

public sealed class HvfGoldenTests
{
    private static string Bool(bool b) => b ? "true" : "false";

    private static string Action(ExitAction a)
    {
        string s = ((int)a.Kind).ToString(CultureInfo.InvariantCulture);
        if (a.Info is { } si)
        {
            s += $" {si.Signo}/{si.Code}/{X(si.Addr())} {Acc(a.At)}";
        }
        return s + " " + Q(a.Err);
    }

    /// <summary>A scripted counter probe (emProbe).</summary>
    private sealed class Probe : ICounterProbe
    {
        public List<ulong> Offs = [];
        public List<bool> OffErrs = [];
        public bool SetErr;
        public List<(ulong, ulong, ulong, bool)> Samples = [];
        public readonly List<string> Log = [];

        public Exception? GetVTimerOffset(out ulong off)
        {
            off = Offs[0];
            bool bad = OffErrs[0];
            Offs.RemoveAt(0);
            OffErrs.RemoveAt(0);
            Log.Add("get");
            if (bad)
            {
                off = 0;
                return new Exception("fake: vtimer offset");
            }
            return null;
        }

        public Exception? SetVTimerOffset(ulong off)
        {
            Log.Add($"set={X(off)}");
            return SetErr ? new Exception("fake: set vtimer offset") : null;
        }

        public (ulong MachMid, ulong Guest, ulong Bracket, bool Ok) SampleGuestCNTVCT()
        {
            (ulong m, ulong g, ulong b, bool ok) = Samples[0];
            Samples.RemoveAt(0);
            Log.Add("sample");
            return (m, g, b, ok);
        }
    }

    private static string State(VmState v)
    {
        HvfCounterState? st = v.CounterState;
        if (st is null)
        {
            return "nil";
        }
        return $"voff={X(st.VtimerOffset)} off={X((ulong)st.Offset)} sleep={X((ulong)st.SleepDelta)} drift={st.DriftCycles} gen={st.Gen} ok={Bool(st.Ok)} reason={GoText.Quote(st.Reason)} check={v.CounterCheckGen}";
    }

    private sealed class NoStage2 : IStage2Backend
    {
        public Exception? MapHost(ulong host, ulong gpa, ulong size, bool writable) => null;

        public Exception? UnmapGPA(ulong gpa, ulong size) => null;

        public bool RefusedMemory(Exception err) => false;

        public Exception? AllocCopy(ulong size, out HostBuffer? mem)
        {
            mem = null;
            return new Exception("no copies");
        }

        public Exception? FreeCopy(HostBuffer mem) => null;
    }

    private static VmState NewVM()
    {
        VmState v = VmState.NewForTest(new NoStage2(), 40);
        v.CounterFreqFn = () => 24_000_000;
        return v;
    }

    private static (ulong, ulong, ulong, bool) Ok(ulong m, ulong g, ulong b) => (m, g, b, true);

    private static List<(string Name, Probe Probe)> CalibProbes() =>
    [
        ("ok", new() { Offs = [1000], OffErrs = [false], Samples = [Ok(50000, 49000, 10), Ok(98000, 97000, 12)] }),
        ("offerr", new() { Offs = [0], OffErrs = [true] }),
        ("s1", new() { Offs = [1000], OffErrs = [false], Samples = [(0, 0, 0, false)] }),
        ("s2", new() { Offs = [1000], OffErrs = [false], Samples = [Ok(50000, 49000, 10), (0, 0, 0, false)] }),
        ("mono", new() { Offs = [1000], OffErrs = [false], Samples = [Ok(50000, 49000, 10), Ok(40000, 39000, 10)] }),
        ("range", new() { Offs = [60000], OffErrs = [false], Samples = [Ok(50000, 49000, 10), Ok(98000, 97000, 10)] }),
        ("delta", new() { Offs = [1000], OffErrs = [false], Samples = [Ok(50000, 49000, 10), Ok(50500, 49500, 10)] }),
        ("noise", new() { Offs = [1000], OffErrs = [false], Samples = [Ok(50000, 49000, 3000), Ok(98000, 97000, 10)] }),
        ("skew", new() { Offs = [1000], OffErrs = [false], Samples = [Ok(50000, 49000, 10), Ok(98000, 98000, 10)] }),
        ("formula", new() { Offs = [1000], OffErrs = [false], Samples = [Ok(50000, 40000, 10), Ok(98000, 88000, 10)] }),
        ("hostma", new() { Offs = [100000], OffErrs = [false], Samples = [Ok(150000, 50000, 10), Ok(198000, 98000, 10)] }),
    ];

    private static Probe[] WorkerProbes() =>
    [
        new() { Offs = [1000], OffErrs = [false], Samples = [Ok(200000, 199000, 8)] },
        new() { Offs = [5, 1000], OffErrs = [false, false], Samples = [Ok(200000, 199000, 8)] },
        new() { Offs = [5], OffErrs = [false], SetErr = true },
        new() { Offs = [5, 6], OffErrs = [false, false] },
        new() { Offs = [1000], OffErrs = [false], Samples = [Ok(200000, 150000, 8)] },
    ];

    /// <summary>The lines of the counter section (emit.go, "Counter calibration scenarios").</summary>
    private static List<string> CounterLines()
    {
        List<string> lines = [];
        foreach ((string name, Probe probe) in CalibProbes())
        {
            VmState v = NewVM();
            v.CalibWaitFn = () => { };
            ulong mach = name == "hostma" ? 90000ul : 120000ul;
            ulong host = 7_000_000;
            v.MachAbsFn = () => mach += 3;
            v.HostCounterFn = () => host += 2;
            v.CalibrateWithProbe(probe);
            lines.Add($"calib {name} {string.Join(',', probe.Log)} | {State(v)}");
            if (!v.SupportsHostVDSO())
            {
                continue;
            }
            foreach (Probe w in WorkerProbes())
            {
                VmState v2 = NewVM();
                v2.CopyCounterStateForTest(v);
                v2.VerifyProbe(w);
                lines.Add($"verify {string.Join(',', w.Log)} | {State(v2)}");
            }
            (long g, bool gok) = v.GuestCycles();
            lines.Add($"cycles {g} {Bool(gok)} {v.GuestCounterValue()} | {State(v)}");
            host += 500000;
            v.CheckCounterDrift();
            lines.Add($"drift | {State(v)}");
            v.CheckCounterDrift();
            lines.Add($"drift | {State(v)}");
            mach = 500;
            (g, gok) = v.GuestCycles();
            lines.Add($"cycles {g} {Bool(gok)} {v.GuestCounterValue()} | {State(v)}");
            v.DisableCounterVDSO("again");
            lines.Add($"disable | {State(v)} {GoText.Quote(v.CounterCalibReason())}");
        }
        return lines;
    }

    [Fact]
    public void MatchesGo()
    {
        string[] golden = Golden.Lines("hvf", "hvf.txt");
        List<string> counter = CounterLines();
        int ci = 0;
        foreach (string line in golden)
        {
            string[] f = line.Split(' ');
            string got;
            switch (f[0])
            {
                case "vector":
                    got = "vector " + Sha(H.BuildVectorPage());
                    break;
                case "comm":
                    got = $"comm {Unsafe.SizeOf<HvfCommPageData>()} {H.CommOffFlags} {H.CommOffRoot} {H.CommOffVRegs} {H.CommOffFPSR} {H.CommOffFPCR}";
                    break;
                case "consts":
                    got = $"consts {X(H.SctlrEL1)} {X(H.SctlrRes1)} {X(H.KernelBaseVA)} {X(H.KernelCommBaseVA)} {H.KernelCommPages} {X(H.CounterProbeAddr)} {X(H.MaxUserAddress)} {X(H.HostPageSize)} {X(H.CntvCtlMasked)} {X(H.PstateUserMask)}";
                    break;
                case "stub":
                    got = $"stub {f[1]} {f[2]} {f[3]} {f[4]} {f[5]} {Action(H.DecodeStubExit(U(f[1]), U(f[2]), U(f[3]), U(f[4]), U(f[5])))}";
                    break;
                case "hv":
                    got = $"hv {f[1]} {f[2]} {f[3]} {Action(H.DecodeHypervisorExit(U(f[1]), U(f[2]), U(f[3])))}";
                    break;
                case "hverr":
                {
                    uint c = (uint)U(f[1]);
                    Exception? err = H.HvResult("hv_vm_create", c | 0xdead_0000_0000UL);
                    bool ok = H.HvCode(new WrappedError("wrapped: " + ErrorChain.W(err), err), out uint code);
                    got = $"hverr {f[1]} {GoText.Quote(H.HvCodeName(c))} {Q(err)} {X(code)} {Bool(ok)}";
                    break;
                }
                case "ticks":
                    got = $"ticks {f[1]} {f[2]} {H.SpinTicks(long.Parse(f[1], CultureInfo.InvariantCulture), U(f[2]))}";
                    break;
                case "policy":
                {
                    HandoffPolicy h = H.NewHandoffPolicy(U(f[1]), (int)U(f[2]));
                    got = $"policy {f[1]} {f[2]} {h.WorkerSpin} {h.WorkerCold} {h.CallerSpin} {h.CallerCold} {h.BurstWindow} {h.YieldInterval}";
                    break;
                }
                case "calib" or "verify" or "cycles" or "drift" or "disable":
                    got = counter[ci++];
                    break;
                case "nil":
                {
                    VmState? nv = null;
                    (long off, ulong gen, bool okk) = nv.GuestCounterState();
                    got = $"nil {off} {gen} {Bool(okk)} {Bool(nv.SupportsHostVDSO())}";
                    break;
                }
                case "abs":
                    got = $"abs {H.AbsDiffInt64(-5, 7)} {H.AbsDiffInt64(7, -5)} {H.AbsDiffUint64(3, 10)} {H.AbsDiffUint64(10, 3)}";
                    break;
                case "safe":
                    got = $"safe {Bool(H.GuestCounterInSafeSignedRange(1UL << 62))} {Bool(H.GuestCounterInSafeSignedRange((1UL << 63) - (1UL << 50)))}";
                    break;
                default:
                    throw new InvalidDataException("unknown golden line: " + line);
            }
            Assert.Equal(line, got);
        }
        Assert.Equal(counter.Count, ci);
        Assert.True(golden.Length > 300);
    }

    [Fact]
    public void SpillRoutineBounds()
    {
        Assert.True(H.InSpillRoutine(H.KernelVectorVA));
        Assert.True(H.InSpillRoutine(H.ReloadAddr - 4));
        Assert.False(H.InSpillRoutine(H.ReloadAddr));
        Assert.False(H.InSpillRoutine(H.KernelVectorVA - 4));
    }
}
