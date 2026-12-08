// Port of pkg/sentry/platform/systrap/probe_windows.go and
// fastselftest_windows.go: a short guest program that proves the stubs,
// the debug object, and the fast path work, and measures a round trip.

using System.Diagnostics;
using System.Runtime.Versioning;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Memmap;
using Gvx.Usermem;
using TaskContext = Gvx.IContext;

namespace Gvx.Sentry.Platform.Systrap.Windows;

/// <summary>The minimal memory manager of Probe (Go: probeMM).</summary>
[SupportedOSPlatform("windows")]
internal sealed class ProbeMM(WinAddressSpace a) : IMemoryManager
{
    // MMap accepts a fixed mapping, which is what the islands need.
    public Errno MMap(TaskContext ctx, MMapOpts opts, out Addr addr)
    {
        addr = opts.Fixed ? opts.Addr : default;
        return opts.Fixed ? Errno.NOERRNO : Errno.ENOSYS;
    }

    public IAddressSpace? AddressSpace() => a;

    public Errno FindVMAByName(AddrRange ar, string hint, out Addr addr, out ulong offset)
    {
        addr = default;
        offset = 0;
        return Errno.ENOENT;
    }

    public Errno WithPinnedMappings(TaskContext ctx, Addr addr, long length, Func<BlockSeq, Errno> f) => Errno.ENOSYS;

    public Errno CopyOut(TaskContext ctx, Addr addr, ReadOnlySpan<byte> src, IOOpts opts, out int n) => throw new NotSupportedException();

    public Errno CopyIn(TaskContext ctx, Addr addr, Span<byte> dst, IOOpts opts, out int n) => throw new NotSupportedException();

    public Errno ZeroOut(TaskContext ctx, Addr addr, long toZero, IOOpts opts, out long n) => throw new NotSupportedException();

    public Errno CopyOutFrom(TaskContext ctx, AddrRangeSeq ars, IReader src, IOOpts opts, out long n) => throw new NotSupportedException();

    public Errno CopyInTo(TaskContext ctx, AddrRangeSeq ars, IWriter dst, IOOpts opts, out long n) => throw new NotSupportedException();

    public Errno SwapUint32(TaskContext ctx, Addr addr, uint value, IOOpts opts, out uint old) => throw new NotSupportedException();

    public Errno CompareAndSwapUint32(TaskContext ctx, Addr addr, uint old, uint value, IOOpts opts, out uint prev) => throw new NotSupportedException();

    public Errno LoadUint32(TaskContext ctx, Addr addr, IOOpts opts, out uint value) => throw new NotSupportedException();
}

[SupportedOSPlatform("windows")]
public sealed partial class WinAddressSpace
{
    /// <summary>Maps one page of guest code, patched at once, without a memory file (Go: installCode).</summary>
    internal void InstallCode(TaskContext ctx, IMemoryManager mm, ulong b, byte[] code)
    {
        PrivPage pg = P.Priv.Alloc();
        code.CopyTo(pg.Bytes());
        Dictionary<ushort, WinSite>? sites;
        List<WinSlotRef>? slots;
        byte[] page = pg.Bytes().ToArray();
        try
        {
            (sites, slots, _, _) = PatchPage(ctx, mm, b, page, false, null);
        }
        catch (Exception)
        {
            P.Priv.Release(pg);
            throw;
        }
        page.CopyTo(pg.Bytes());
        lock (Mu)
        {
            try
            {
                Win.Map(b, WinEngine.BlockSize, pg.Chunk.Ref, pg.Off, ViewProt.ReadExec);
            }
            catch (Exception)
            {
                DiscardSlotRefs(slots);
                P.Priv.Release(pg);
                throw;
            }
            Blocks[b] = new ExecBlock { Base = b, State = BlockState.Exec, Priv = pg, HasPriv = true, Sites = sites, Slots = slots };
            WinNt.FlushInstructionCache(Sp.Proc, b, WinEngine.BlockSize);
        }
    }

    /// <summary>Maps one zeroed page of guest data without a memory file (Go: installData).</summary>
    internal void InstallData(ulong b)
    {
        PrivPage pg = P.Priv.Alloc();
        lock (Mu)
        {
            try
            {
                Win.Map(b, WinEngine.BlockSize, pg.Chunk.Ref, pg.Off, ViewProt.ReadWrite);
            }
            catch (Exception)
            {
                P.Priv.Release(pg);
                throw;
            }
        }
    }
}

/// <summary>Probe and the fast path self test (Go: probe_windows.go and fastselftest_windows.go).</summary>
[SupportedOSPlatform("windows")]
internal static class WinProbe
{
    private const ulong CodeAddr = 0x5555_0000_0000;
    private const ulong StackAddr = 0x7000_0000_0000;
    private const int SelfTestCalls = 5;
    private const int SelfTestTimeoutMs = 30_000;

    /// <summary>The error of a failed self test (Go: errFastSelfTest).</summary>
    public static readonly Exception ErrFastSelfTest = new("the fast path self test failed");

    private static IArchContext NewContext() =>
        WinPlatform.IsArm64 ? Gvx.Sentry.Arch.Arm64.Context64.New(Arch.Arch.ARM64) : Gvx.Sentry.Arch.Amd64.Context64.New(Arch.Arch.AMD64);

    /// <summary>Starts the engine, runs a probe program, and stops (Go: Probe).</summary>
    public static Exception? Probe(out ProbeInfo info)
    {
        WinDebugTrace.TraceMuted = true;
        info = new ProbeInfo();
        try
        {
            WinPlatform p;
            try
            {
                p = WinPlatform.New();
            }
            catch (Exception e)
            {
                return e;
            }
            try
            {
                info = new ProbeInfo
                {
                    Arch = WinPlatform.IsArm64 ? "arm64" : "amd64",
                    PageSize = (long)WinEngine.BlockSize,
                    ProtocolVersion = StubHostProtocol.ProtocolVersion,
                    UserMin = p.UserMin,
                    UserMax = p.UserMax,
                };
                WinAddressSpace a;
                try
                {
                    a = WinAddressSpace.New(p);
                }
                catch (Exception e)
                {
                    return new ErrUnavailable(XplatSystrap.HostName("windows"), $"the stub process failed: {e.Message}");
                }
                try
                {
                    info = info with { StubPID = a.Sp.Pid };
                    var mm = new ProbeMM(a);
                    a.InstallCode(Gvx.Context.Background(), mm, CodeAddr, WinArch.ProbeProgram(WinEngine.ProbeCalls));
                    a.InstallData(StackAddr);
                    info = info with { RoundTrip = RunProbeLoop(p, mm) };
                    return null;
                }
                catch (Exception e)
                {
                    return e;
                }
                finally
                {
                    a.Release();
                }
            }
            finally
            {
                p.Close();
            }
        }
        finally
        {
            WinDebugTrace.TraceMuted = false;
        }
    }

    // runProbeLoop runs the probe program and returns the mean round trip in nanoseconds (Go: runProbeLoop).
    private static long RunProbeLoop(WinPlatform p, ProbeMM mm)
    {
        var c = (WinContext)p.NewContext(Gvx.Context.Background());
        try
        {
            IArchContext ac = NewContext();
            ac.SetIP(CodeAddr);
            ac.SetStack(StackAddr + WinEngine.BlockSize - 0x100);
            long start = 0;
            for (int calls = 0; ; calls++)
            {
                Exception? err = c.Switch(Gvx.Context.Background(), mm, ac, -1, out SignalInfo? si, out _);
                if (si is not null || err is not null)
                {
                    throw new Exception($"guest probe stopped with signal {(si is null ? "<nil>" : si.Value.Signo.ToString(System.Globalization.CultureInfo.InvariantCulture))}, error {err?.Message ?? "<nil>"}");
                }
                ulong num = WinArch.ProbeSyscallNumber(ac);
                switch (num)
                {
                    case 5:
                        if (calls == 1)
                        {
                            start = Stopwatch.GetTimestamp();
                        }
                        break;
                    case 6:
                        if (calls != WinEngine.ProbeCalls)
                        {
                            throw new Exception($"guest made {calls} calls, want {WinEngine.ProbeCalls}");
                        }
                        long total = (long)Stopwatch.GetElapsedTime(start).TotalNanoseconds;
                        return total / (WinEngine.ProbeCalls - 1);
                    default:
                        throw new Exception($"guest probe made unexpected system call {num}");
                }
            }
        }
        finally
        {
            c.Release();
        }
    }

    /// <summary>Runs a few system calls and checks that each took the fast path (Go: selfTestFast).</summary>
    public static Exception? SelfTestFast(WinPlatform p)
    {
        WinAddressSpace a;
        try
        {
            a = WinAddressSpace.New(p);
        }
        catch (Exception e)
        {
            return new WinWrapError($"{ErrFastSelfTest.Message}: {e.Message}", ErrFastSelfTest);
        }
        try
        {
            var mm = new ProbeMM(a);
            try
            {
                a.InstallCode(Gvx.Context.Background(), mm, CodeAddr, WinArch.ProbeProgram(SelfTestCalls));
                a.InstallData(StackAddr);
            }
            catch (Exception e)
            {
                return new WinWrapError($"{ErrFastSelfTest.Message}: {e.Message}", ErrFastSelfTest);
            }
            var c = (WinContext)p.NewContext(Gvx.Context.Background());
            try
            {
                IArchContext ac = NewContext();
                ac.SetIP(CodeAddr);
                ac.SetStack(StackAddr + WinEngine.BlockSize - 0x100);
                Task<Exception?> run = Task.Run(() => RunSelfTest(c, mm, ac));
                if (run.Wait(SelfTestTimeoutMs))
                {
                    return run.Result;
                }
                a.Sp.Destroy();
                run.Wait();
                return new WinWrapError($"{ErrFastSelfTest.Message}: no stop within 30s", ErrFastSelfTest);
            }
            finally
            {
                c.Release();
            }
        }
        finally
        {
            a.Release();
        }
    }

    private static Exception? RunSelfTest(WinContext c, ProbeMM mm, IArchContext ac)
    {
        for (int calls = 0; ; calls++)
        {
            Exception? err = c.Switch(Gvx.Context.Background(), mm, ac, -1, out SignalInfo? si, out _);
            if (si is not null || err is not null)
            {
                return new WinWrapError($"{ErrFastSelfTest.Message}: the guest stopped with signal {(si is null ? "<nil>" : si.Value.Signo.ToString(System.Globalization.CultureInfo.InvariantCulture))}, error {err?.Message ?? "<nil>"}", ErrFastSelfTest);
            }
            ulong num = WinArch.ProbeSyscallNumber(ac);
            switch (num)
            {
                case 5:
                    break;
                case 6:
                    if (calls != SelfTestCalls)
                    {
                        return new WinWrapError($"{ErrFastSelfTest.Message}: the guest made {calls} calls, want {SelfTestCalls}", ErrFastSelfTest);
                    }
                    FastThread? f = c.Thread?.Fast;
                    if (f is null)
                    {
                        return new WinWrapError($"{ErrFastSelfTest.Message}: the thread has no fast slot", ErrFastSelfTest);
                    }
                    long got = Interlocked.Read(ref f.Traps);
                    if (got != SelfTestCalls + 1)
                    {
                        return new WinWrapError($"{ErrFastSelfTest.Message}: {got} of {SelfTestCalls + 1} system calls took the fast path", ErrFastSelfTest);
                    }
                    return null;
                default:
                    return new WinWrapError($"{ErrFastSelfTest.Message}: the guest made unexpected system call {num}", ErrFastSelfTest);
            }
        }
    }
}
