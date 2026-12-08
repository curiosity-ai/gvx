// Port of pkg/sentry/platform/systrap/systrap_xplat.go, platform_darwin.go,
// platform_windows.go, membarrier_windows.go, and hostwrite_windows.go: the
// Windows engine's Platform, its registration, the macOS refusal, the global
// memory barrier, and the observer of Sentry writes into memory files.

using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Platform.Interrupt;
using PlatformContext = Gvx.Sentry.Platform.IContext;
using TaskContext = Gvx.IContext;

namespace Gvx.Sentry.Platform.Systrap.Windows;

/// <summary>Systrap cannot run on this host; Reason names the missing prerequisite (Go: ErrUnavailable).</summary>
public sealed class ErrUnavailable(string host, string reason) : Exception($"systrap is unavailable on {host}: {reason}")
{
    /// <summary>The GOOS/GOARCH pair.</summary>
    public string Host { get; } = host;

    /// <summary>The missing prerequisite.</summary>
    public string Reason { get; } = reason;
}

/// <summary>A stub that Probe started, handshook with, and stopped (Go: ProbeInfo).</summary>
public sealed record ProbeInfo
{
    public string Arch { get; init; } = "";

    public long PageSize { get; init; }

    public long StubPID { get; init; }

    public uint ProtocolVersion { get; init; }

    /// <summary>The mean time of one guest system call round trip in nanoseconds.</summary>
    public long RoundTrip { get; init; }

    public ulong UserMin { get; init; }

    public ulong UserMax { get; init; }
}

/// <summary>The systrap backend of macOS and Windows (Go: systrap_xplat.go, platform_darwin.go).</summary>
public static class XplatSystrap
{
    /// <summary>The registration name of the unified systrap backend.</summary>
    public const string PlatformName = "systrap";

    /// <summary>GOOS/GOARCH of this process.</summary>
    public static string HostName(string os) =>
        os + "/" + (RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? "arm64" : "amd64");

    private sealed class Constructor : IConstructor
    {
        public Exception? New(Options opts, out IPlatform? platform)
        {
            Exception? err = XplatSystrap.New(out IPlatform? p);
            platform = p;
            return err;
        }

        // macOS and Windows have no seccomp, so the info only names the platform.
        public ISeccompInfo[] PrecompiledSeccompInfo() => [new StaticSeccompInfo { PlatformName = PlatformName }];
    }

    /// <summary>Registers the platform on macOS and Windows, as Go's package init does.</summary>
    public static void Register()
    {
        if (OperatingSystem.IsWindows() || OperatingSystem.IsMacOS())
        {
            Platform.Register(PlatformName, new Constructor());
        }
    }

    /// <summary>Opens the engine (Go: New). macOS uses hvf, so systrap refuses there.</summary>
    public static Exception? New(out IPlatform? platform)
    {
        platform = null;
        if (OperatingSystem.IsWindows())
        {
            try
            {
                platform = WinPlatform.New();
                return null;
            }
            catch (Exception e)
            {
                return e;
            }
        }
        if (OperatingSystem.IsMacOS())
        {
            return new ErrUnavailable(HostName("darwin"), "macOS uses Hypervisor.framework (hvf); the darwin systrap engine is disabled");
        }
        return new ErrUnavailable(HostName(OperatingSystem.IsLinux() ? "linux" : "unknown"), "the cross-platform engine runs on macOS and Windows only");
    }

    /// <summary>Starts and stops a stub and measures a round trip (Go: Probe).</summary>
    public static Exception? Probe(out ProbeInfo info)
    {
        if (OperatingSystem.IsWindows())
        {
            return WinProbe.Probe(out info);
        }
        info = new ProbeInfo();
        return New(out _);
    }
}

/// <summary>A failed alignment check (Go: AlignmentError).</summary>
public sealed class AlignmentError(string op, ulong addr, ulong len)
    : Exception($"{op} [{WinNt.Hex(addr)}, {WinNt.Hex(addr + len)}) is not aligned to the {WinEngine.BlockSize / 1024}KB host page")
{
    public string Op { get; } = op;

    public ulong Addr { get; } = addr;

    public ulong Len { get; } = len;
}

/// <summary>The state of an exec block (Go: blockState).</summary>
public enum BlockState : byte
{
    Data,
    Exec,
}

/// <summary>A memory file that reports the writes of Sentry code (Go: hostWriteSource).</summary>
public interface IHostWriteSource
{
    /// <summary>Registers fn for writes; returns the stop function.</summary>
    Action ObserveHostWrites(Action<FileRange> fn);
}

/// <summary>A memory file backed by per-chunk pagefile sections (Go: chunkSectionFile).</summary>
public interface IChunkSectionFile
{
    bool ChunkSection(ulong off, out nint section, out ulong chunkStart, out ulong chunkLen, out ulong fileID);
}

/// <summary>The pure helpers and constants of the Windows engine (Go: platform_windows.go).</summary>
public static class WinEngine
{
    /// <summary>The page size of the Windows engine.</summary>
    public const ulong BlockSize = 0x1000;

    /// <summary>The reach of the JMP from a site to a trampoline slot (Go: islandReach).</summary>
    public const ulong IslandReach = 120 << 20;

    /// <summary>The smallest distance of an island from the site (Go: islandMinOffset).</summary>
    public const ulong IslandMinOffset = 2 << 20;

    /// <summary>The system calls of a probe (Go: probeCalls).</summary>
    public const int ProbeCalls = 2000;

    /// <summary>The access kinds of ExceptionInformation[0] of an access violation.</summary>
    public const ulong AvRead = 0;
    public const ulong AvWrite = 1;
    public const ulong AvExecute = 8;

    /// <summary>The faults at one pc that the engine retries without a patch (Go: execRetryLimit).</summary>
    public const int ExecRetryLimit = 3;

    /// <summary>The stale faults at one pc that the engine retries while no view changed (Go: staleRetryLimit).</summary>
    public const int StaleRetryLimit = 4096;

    /// <summary>The store faults that one thread serves with store steps before it gives up (Go: storeFaultLimit).</summary>
    public const int StoreFaultLimit = 16;

    /// <summary>The single steps that one store step may take at its pc (Go: storeRepeatLimit).</summary>
    public const int StoreRepeatLimit = 64;

    /// <summary>Rounds n down to a page (Go: blockRound).</summary>
    public static ulong BlockRound(ulong n) => n & ~(BlockSize - 1);

    /// <summary>Returns an AlignmentError for an empty or unaligned range (Go: checkAligned).</summary>
    public static AlignmentError? CheckAligned(string op, ulong addr, ulong length) =>
        length == 0 || addr % BlockSize != 0 || length % BlockSize != 0 ? new AlignmentError(op, addr, length) : null;

    /// <summary>|a - b| (Go: absDiff).</summary>
    public static ulong AbsDiff(ulong a, ulong b) => a > b ? a - b : b - a;
}

/// <summary>The Windows engine: stub processes driven through a debug object and a fast path (Go: Platform).</summary>
[SupportedOSPlatform("windows")]
public sealed partial class WinPlatform : IPlatform, IAddressHolePlatform
{
    public const ulong BlockSize = WinEngine.BlockSize;
    public const ulong IslandReach = WinEngine.IslandReach;
    public const ulong IslandMinOffset = WinEngine.IslandMinOffset;
    public const int ProbeCalls = WinEngine.ProbeCalls;
    public static readonly Exception ErrAddressSpaceReleased = new("the address space is released");
    public static readonly Exception ErrPatchRaced = new("the block changed while it was patched");
    public static readonly Exception ErrPatchRestart = new WinWrapError(ErrPatchRaced.Message + ": a thread continues inside the patch", ErrPatchRaced);
    public static readonly ContextError ErrNoAddressSpace = new(new Exception("no stub address space"), Errno.EFAULT);

    internal static readonly bool IsArm64 = RuntimeInformation.ProcessArchitecture == Architecture.Arm64;

    internal StubHost Host = null!;
    internal Debugger Dbg = null!;
    internal StubPool? Pool;
    internal StubReaper? Reaper;
    internal readonly SectionCache Sections = new();
    internal readonly PrivPool Priv = new();
    internal readonly ImageCache Images = new();
    internal readonly AliasIndex Alias = new();
    private readonly HostWriteWatch _hostWrites = new();
    private long _hostWriteDrops;
    internal readonly ResidencyIndex Residency = new();
    private readonly HostWriteWatch _residencyWatch = new();

    /// <summary>The digest of each original frame whose scan found nothing to patch (Go: cleanCode).</summary>
    internal readonly ConcurrentDictionary<ulong, byte[]> CleanCode = new();

    internal nint BreakAddr;
    internal ulong UserMin;
    internal ulong UserMax;
    internal WindowLayout Layout = new([]);
    private AddrRange[] _holes = [];
    internal bool Fast;
    internal WinSpillCode Spill = new([], 0);
    internal SpinWindows Spin;
    internal ulong NtSetEvent;
    internal ulong NtWait;
    private Func<Exception?>? _threadInit;
    private long _barrierFence;
    private readonly Lock _barrierMu = new();
    private int _closed;
    private Exception? _closeErr;

    private static int s_configured;
    private static int s_fastSelfTestPassed;

    /// <summary>The fast path setting of GVX_SYSTRAP_FASTPATH (Go: fastPathMode).</summary>
    internal static readonly FastPathSetting FastPathMode = WinSpinWindows.ParseFastPathMode(Environment.GetEnvironmentVariable("GVX_SYSTRAP_FASTPATH"));

    private WinPlatform()
    {
    }

    /// <summary>Sets a function that each Switch runs on its thread before it runs a guest (Go: SetThreadInit).</summary>
    public void SetThreadInit(Func<Exception?>? fn) => Volatile.Write(ref _threadInit, fn);

    internal Func<Exception?>? ThreadInit => Volatile.Read(ref _threadInit);

    /// <summary>Opens the engine with the fast path when it works (Go: New).</summary>
    public static WinPlatform New()
    {
        if (!WinSpinWindows.New(0, out _, out string? serr))
        {
            throw new Exception(serr);
        }
        switch (FastPathMode)
        {
            case FastPathSetting.Off:
                return Open(false);
            case FastPathSetting.Required:
                return Open(true);
        }
        try
        {
            return Open(true);
        }
        catch (Exception err)
        {
            if (WinDebugTrace.TraceEvents)
            {
                WinDebugTrace.Tracef($"systrap: the fast path is unavailable, so the platform uses the debug path: {err.Message}");
            }
        }
        return Open(false);
    }

    private static string HostName => XplatSystrap.HostName("windows");

    private static WinPlatform Open(bool fast)
    {
        if (Interlocked.Exchange(ref s_configured, 1) == 0)
        {
            ConfigureArch();
        }
        if (fast)
        {
            _ = Task.Run(() => WinSpinWindows.TicksPerUs);
        }
        nint breakAddr;
        try
        {
            breakAddr = WinNt.DbgBreakPointAddr();
        }
        catch (Exception e)
        {
            throw new ErrUnavailable(HostName, $"ntdll!DbgBreakPoint is missing: {e.Message}");
        }
        Debugger dbg;
        try
        {
            dbg = Debugger.New();
        }
        catch (Exception e)
        {
            throw new ErrUnavailable(HostName, $"the debug object is unavailable: {e.Message}");
        }
        StubHost host;
        try
        {
            host = StubHost.Spawn(dbg.Obj);
        }
        catch (Exception e)
        {
            dbg.Close();
            throw new ErrUnavailable(HostName, $"the stub host did not start: {e.Message}");
        }
        var p = new WinPlatform { Host = host, Dbg = dbg, BreakAddr = breakAddr, UserMax = WinStubLayout.InternalBase };
        p.StartReaper();
        p.SetLayout([]);
        if (fast)
        {
            try
            {
                p.PrepareFast();
            }
            catch (Exception e)
            {
                p.StopReaper();
                dbg.Close();
                host.Close();
                throw new ErrUnavailable(HostName, $"the fast path is unavailable: {e.Message}");
            }
        }
        WinStubProc? first = p.SelectWindows(WinStubLayout.OptionalWindows);
        p.StartPool();
        if (first is not null && !p.Pool!.Ready.Writer.TryWrite(first))
        {
            first.Destroy();
        }
        if (p.Fast && Volatile.Read(ref s_fastSelfTestPassed) == 0)
        {
            Exception? err = WinProbe.SelfTestFast(p);
            if (err is not null)
            {
                p.Close();
                throw new ErrUnavailable(HostName, $"the fast path failed its self test: {err.Message}");
            }
            Volatile.Write(ref s_fastSelfTestPassed, 1);
        }
        return p;
    }

    // configureArch configures the guest address space width (Go: configureArch).
    private static void ConfigureArch()
    {
        if (IsArm64)
        {
            Gvx.Sentry.Arch.Arm64.Context64.ConfigureAddressSpace(1UL << 48);
        }
    }

    // setLayout uses the optional windows and the high window (Go: setLayout).
    internal void SetLayout(IReadOnlyList<GuestRange> optional)
    {
        var l = new List<GuestRange>(optional) { new(WinStubLayout.WindowHigh, WinStubLayout.WinBase, WinStubLayout.WinLimit) };
        Layout = new WindowLayout(l);
        UserMin = Layout.Min();
        _holes = [.. Layout.Holes()];
    }

    // selectWindows finds the optional windows that every new stub can reserve (Go: selectWindows).
    private WinStubProc? SelectWindows(IReadOnlyList<GuestRange> optional)
    {
        var opt = new List<GuestRange>(optional);
        while (true)
        {
            SetLayout(opt);
            Exception? err;
            try
            {
                return NewStubProcFresh();
            }
            catch (Exception e)
            {
                err = e;
            }
            if (WinErrors.As<WindowTakenError>(err) is { } taken)
            {
                var kept = opt.Where(w => w.Name != taken.Window).ToList();
                if (kept.Count < opt.Count)
                {
                    opt = kept;
                    Log.Warningf($"systrap: the host holds a part of the {taken.Window} guest windows in every new stub; the guests run without them: {err.Message}");
                    continue;
                }
            }
            Log.Warningf($"systrap: the guests run without the optional guest windows: {err.Message}");
            SetLayout([]);
            return null;
        }
    }

    /// <summary>The gaps between the guest windows (Go: UserAddressHoles).</summary>
    public AddrRange[] UserAddressHoles() => _holes;

    /// <summary>Stops every stub, the debugger, and the stub host (Go: Close).</summary>
    public Exception? Close()
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0)
        {
            return _closeErr;
        }
        if (WinDebugTrace.TraceWatch)
        {
            Console.Error.WriteLine($"systrap: closing, {WinDebugTrace.StatsLine()}");
        }
        _residencyWatch.StopAll();
        _hostWrites.StopAll();
        StopPool();
        StopReaper();
        Dbg.Close();
        try
        {
            Host.Close();
        }
        catch (Exception e)
        {
            _closeErr = e;
        }
        Priv.Close();
        Sections.Close();
        return _closeErr;
    }

    public ulong MapUnit() => 0;

    /// <summary>Guest memory counts against the cgroup of the Sentry (Go: CountsCgroupMemory).</summary>
    public bool CountsCgroupMemory() => true;

    public Addr MinUserAddress() => new(UserMin);

    public Addr MaxUserAddress() => new(UserMax);

    public Exception? NewAddressSpace(AddressSpaceOptions opts, out IAddressSpace? addressSpace)
    {
        try
        {
            addressSpace = WinAddressSpace.New(this);
            return null;
        }
        catch (Exception e)
        {
            addressSpace = null;
            return new ContextError(e, Errno.ENOMEM);
        }
    }

    /// <summary>The confinement of the stubs (Go: Confinement).</summary>
    public string Confinement()
    {
        Confine level = Host.Level;
        string s = "none";
        if ((level & Confine.Token) != 0)
        {
            s = "restricted low-integrity token, one-process job";
        }
        if ((level & Confine.Win32k) != 0)
        {
            s += ", Win32k disabled";
        }
        if ((level & Confine.Strict) != 0)
        {
            s += ", strict handle checks, extension points disabled";
        }
        if ((level & Confine.ImageLoad) != 0)
        {
            s += ", fonts and remote images disabled";
        }
        return s;
    }

    public static ulong BlockRound(ulong n) => WinEngine.BlockRound(n);

    public bool SupportsAddressSpaceIO() => false;

    public bool DetectsCPUPreemption() => NoCPUPreemptionDetection.DetectsCPUPreemption();

    public Exception? PreemptAllCPUs() => NoCPUPreemptionDetection.PreemptAllCPUs();

    public bool HasCPUNumbers() => NoCPUNumbers.HasCPUNumbers();

    public long NumCPUs() => NoCPUNumbers.NumCPUs();

    public Exception? PreemptCPU(int cpu) => NoCPUNumbers.PreemptCPU(cpu);

    public PlatformContext NewContext(TaskContext ctx) => new WinContext(this);

    public ISeccompInfo SeccompInfo() => new StaticSeccompInfo { PlatformName = XplatSystrap.PlatformName };

    public long ConcurrencyCount() => long.MaxValue;

    // ---- membarrier_windows.go ----

    public bool HaveGlobalMemoryBarrier() => true;

    /// <summary>
    /// Returns after every guest thread that ran guest code has stopped once,
    /// and every Sentry thread passed a barrier (Go: GlobalMemoryBarrier).
    /// </summary>
    public Exception? GlobalMemoryBarrier()
    {
        Interlocked.Increment(ref _barrierFence);
        Nt.FlushProcessWriteBuffers();
        lock (_barrierMu)
        {
            List<WinThread> held = LockAllThreads(Dbg.Stubs());
            try
            {
                var errs = new List<Exception?>();
                var stopped = new List<WinThread>();
                foreach (WinThread th in held)
                {
                    if (!th.MayRunGuest())
                    {
                        continue;
                    }
                    if (WinNt.SuspendThread(th.H) is { } e)
                    {
                        errs.Add(th.StopErr(e));
                        continue;
                    }
                    stopped.Add(th);
                }
                // The context request waits until the thread is off the processor.
                foreach (WinThread th in stopped)
                {
                    errs.Add(th.StopErr(th.GetContextErr(th.Ctx!.ControlFlags)));
                }
                foreach (WinThread th in stopped)
                {
                    Interlocked.Increment(ref th.BarrierStops);
                    errs.Add(th.StopErr(WinNt.ResumeThread(th.H)));
                }
                if (WinErrors.Join(errs) is { } err)
                {
                    Log.Warningf($"systrap: memory barrier: {err.Message}");
                    return new LinuxErrorException(Errno.EAGAIN);
                }
                return null;
            }
            finally
            {
                foreach (WinThread th in held)
                {
                    th.Mu.Exit();
                }
            }
        }
    }

    // lockAllThreads locks the Mu of every thread of the stubs without waiting on one while holding another.
    private static List<WinThread> LockAllThreads(List<WinStubProc> stubs)
    {
        var all = new List<WinThread>();
        foreach (WinStubProc sp in stubs)
        {
            lock (sp.Mu)
            {
                all.AddRange(sp.Threads.Values);
            }
        }
        var held = new List<WinThread>(all.Count);
        while (true)
        {
            held.Clear();
            WinThread? busy = null;
            foreach (WinThread th in all)
            {
                if (!th.Mu.TryEnter())
                {
                    busy = th;
                    break;
                }
                held.Add(th);
            }
            if (busy is null)
            {
                return held;
            }
            foreach (WinThread th in held)
            {
                th.Mu.Exit();
            }
            busy.Mu.Enter();
            busy.Mu.Exit();
        }
    }

    // ---- hostwrite_windows.go ----

    // watchHostWrites registers the platform as the observer of the writes into f (Go: watchHostWrites).
    internal void WatchHostWrites(IFile f, ulong file)
    {
        if (f is not IHostWriteSource src)
        {
            return;
        }
        StrongBoxLong copies = new(Alias.CopyCount(file));
        _hostWrites.Watch(file, () => src.ObserveHostWrites(fr => HostWrote(file, copies, fr)));
    }

    private readonly record struct StrongBoxLong(System.Runtime.CompilerServices.StrongBox<long> Box);

    // hostWrote drops every copy of the frames in fr of file (Go: hostWrote).
    private void HostWrote(ulong file, StrongBoxLong copies, FileRange fr)
    {
        // The read-modify-write is a full barrier.
        if (Interlocked.Add(ref copies.Box.Value, 0) == 0)
        {
            return;
        }
        ulong start = BlockRound(fr.Start);
        ulong end = BlockRound(fr.End + BlockSize - 1);
        foreach (FrameKey key in Alias.FramesIn(file, start, end - start))
        {
            Interlocked.Increment(ref _hostWriteDrops);
            if (Alias.DropAll(key) is { } err)
            {
                WinDebugTrace.Tracef($"systrap: drop the copies of frame {WinNt.Hex(key.Off)} after a write of the Sentry: {err.Message}");
            }
        }
    }

    /// <summary>How many frames lost their copies because Sentry code wrote them (Go: HostWriteDrops).</summary>
    public ulong HostWriteDrops() => (ulong)Interlocked.Read(ref _hostWriteDrops);

    // watchResidency registers the residency observer of f (Go: watchResidency).
    internal void WatchResidency(IFile f, ulong file)
    {
        if (file == 0 || f is not IResidencySource src)
        {
            return;
        }
        _residencyWatch.Watch(file, () => src.ObserveResidency((fr, resident) => Residency.ScanResidency(file, fr, resident)));
    }

    // ---- stub pool and reaper (stubproc_windows.go) ----

    internal void StartPool()
    {
        Pool = new StubPool();
        for (int i = 0; i < StubPool.Workers; i++)
        {
            var t = new Thread(FillPool) { IsBackground = true, Name = "systrap-pool" };
            Pool.Workers_.Add(t);
            t.Start();
        }
    }

    private void FillPool()
    {
        StubPool pool = Pool!;
        while (!pool.Stop.IsCancellationRequested)
        {
            WinStubProc sp;
            try
            {
                sp = NewStubProcFresh();
            }
            catch (Exception)
            {
                if (pool.Stop.Token.WaitHandle.WaitOne(250))
                {
                    return;
                }
                continue;
            }
            try
            {
                pool.Ready.Writer.WriteAsync(sp, pool.Stop.Token).AsTask().GetAwaiter().GetResult();
            }
            catch (OperationCanceledException)
            {
                sp.Destroy();
                return;
            }
        }
    }

    internal void StopPool()
    {
        if (Pool is null)
        {
            return;
        }
        Pool.Stop.Cancel();
        foreach (Thread t in Pool.Workers_)
        {
            t.Join();
        }
        var idle = new List<WinStubProc>();
        while (Pool.Ready.Reader.TryRead(out WinStubProc? sp))
        {
            idle.Add(sp);
        }
        foreach (WinStubProc sp in idle)
        {
            WinNt.TerminateProcess(sp.Proc);
        }
        foreach (WinStubProc sp in idle)
        {
            sp.Destroy();
        }
    }

    internal void StartReaper()
    {
        var r = new StubReaper();
        Reaper = r;
        r.Thread = new Thread(() =>
        {
            foreach ((WinStubProc sp, List<WinThread> threads) in r.Ch.GetConsumingEnumerable())
            {
                sp.FinishDestroy(threads);
            }
        })
        { IsBackground = true, Name = "systrap-reaper" };
        r.Thread.Start();
    }

    internal bool EnqueueReap(WinStubProc sp, List<WinThread> threads)
    {
        StubReaper? r = Reaper;
        if (r is null)
        {
            return false;
        }
        lock (r.Mu)
        {
            return !r.Stopped && r.Ch.TryAdd((sp, threads));
        }
    }

    internal void StopReaper()
    {
        StubReaper? r = Reaper;
        if (r is null)
        {
            return;
        }
        lock (r.Mu)
        {
            if (!r.Stopped)
            {
                r.Stopped = true;
                r.Ch.CompleteAdding();
            }
        }
        r.Thread?.Join();
    }

    // newStubProc takes a stub of the pool, or starts one (Go: newStubProc).
    internal WinStubProc NewStubProc()
    {
        if (Pool is not null)
        {
            while (Pool.Ready.Reader.TryRead(out WinStubProc? sp))
            {
                if (sp.Dead)
                {
                    sp.Destroy();
                    continue;
                }
                return sp;
            }
        }
        return NewStubProcFresh();
    }

    // newStubProcFresh starts a stub, retrying when the window is taken (Go: newStubProcFresh).
    internal WinStubProc NewStubProcFresh()
    {
        Exception? err = null;
        for (int i = 0; i < WinStubLayout.WindowAttempts; i++)
        {
            try
            {
                return WinStubProc.BringUp(this);
            }
            catch (Exception e)
            {
                err = e;
                if (!WinErrors.Is(e, WinStubLayout.ErrWindowTaken))
                {
                    break;
                }
            }
        }
        throw err!;
    }
}

/// <summary>The observers that the platform registered, by host file (Go: hostWriteWatch and residencyWatch).</summary>
internal sealed class HostWriteWatch
{
    private readonly Lock _mu = new();
    private Dictionary<ulong, Action>? _stops;
    private bool _closed;

    public void Watch(ulong file, Func<Action> start)
    {
        lock (_mu)
        {
            if (_closed || (_stops is not null && _stops.ContainsKey(file)))
            {
                return;
            }
            Action stop = start();
            _stops ??= [];
            _stops[file] = stop;
        }
    }

    public void StopAll()
    {
        Dictionary<ulong, Action>? stops;
        lock (_mu)
        {
            _closed = true;
            stops = _stops;
            _stops = null;
        }
        if (stops is null)
        {
            return;
        }
        foreach (Action stop in stops.Values)
        {
            stop();
        }
    }
}

/// <summary>The ready stubs and the workers that fill them (Go: stubPool).</summary>
[SupportedOSPlatform("windows")]
internal sealed class StubPool
{
    public const int Depth = 12;
    public const int Workers = 4;

    public readonly System.Threading.Channels.Channel<WinStubProc> Ready =
        System.Threading.Channels.Channel.CreateBounded<WinStubProc>(Depth);

    public readonly CancellationTokenSource Stop = new();
    public readonly List<Thread> Workers_ = [];
}

/// <summary>The thread that finishes the destruction of stubs (Go: stubReaper).</summary>
[SupportedOSPlatform("windows")]
internal sealed class StubReaper
{
    public readonly Lock Mu = new();
    public bool Stopped;
    public readonly System.Collections.Concurrent.BlockingCollection<(WinStubProc, List<WinThread>)> Ch = new(64);
    public Thread? Thread;
}
