// Port of pkg/sentry/control/pprof.go. The calls keep Go's control flow:
// no output file returns at once, each profile kind runs under its own
// lock for its duration or until Stop, and the output file closes at the
// end. The .NET runtime has no pprof writer or Go execution tracer: the CPU,
// heap, block, and mutex profiles are pprof files with Go's sample types and
// one sample of .NET runtime totals (PprofWriter), the goroutine profile is
// the calling thread's stack, and the trace receives no data (see
// docs/port/divergences.md).

using Gvx.Errors;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Urpc;
using Microsoft.Win32.SafeHandles;
using HostFD = Gvx.Fd.FD;
using KernelT = Gvx.Sentry.Kernel.Kernel;

namespace Gvx.Sentry.Control;

/// <summary>Profiling control functions; create it with NewProfile (Go: Profile).</summary>
public sealed class Profile : Gvx.Urpc.IStopper
{
    private readonly Lock _cpuMu = new();
    private readonly Lock _blockMu = new();
    private readonly Lock _mutexMu = new();
    private readonly Lock _traceMu = new();

    // Cancelled when profiling is done (Go: done, closed).
    private readonly CancellationTokenSource _done = new();

    private Profile(KernelT k) => Kernel = k;

    /// <summary>The kernel under profile.</summary>
    public KernelT Kernel { get; }

    /// <summary>Go: NewProfile.</summary>
    public static Profile NewProfile(KernelT k) => new(k);

    /// <summary>Ends every profile in progress (Go: Stop, which closes done).</summary>
    public void Stop() => _done.Cancel();

    // Go: select { case <-time.After(d): case <-p.done: }.
    private void Wait(long durationNs)
    {
        if (durationNs <= 0)
        {
            return;
        }
        long ms = durationNs / 1_000_000 + (durationNs % 1_000_000 != 0 ? 1 : 0);
        _done.Token.WaitHandle.WaitOne(TimeSpan.FromMilliseconds(Math.Min(ms, int.MaxValue)));
    }

    /// <summary>Collects a CPU profile for the duration (Go: CPU).</summary>
    public void CPU(CPUProfileOpts o, Empty _)
    {
        if (o.Files is not { Length: > 0 })
        {
            return; // Allowed.
        }
        using SafeFileHandle output = o.Files[0];
        lock (_cpuMu)
        {
            long start = PprofWriter.NowNanos();
            long cpu0 = PprofWriter.ProcessCpuNanos();
            Wait(o.Duration);
            long cpu = PprofWriter.ProcessCpuNanos() - cpu0;
            // Go samples at 100 Hz.
            const long period = 10_000_000;
            PprofWriter.WriteTo(output, PprofWriter.Encode(
                [new("samples", "count"), new("cpu", "nanoseconds")],
                [cpu / period, cpu],
                new("cpu", "nanoseconds"),
                period,
                start,
                PprofWriter.NowNanos() - start));
        }
    }

    /// <summary>Writes a heap profile after the delay (Go: Heap).</summary>
    public void Heap(HeapProfileOpts o, Empty _)
    {
        if (o.Files is not { Length: > 0 })
        {
            return; // Allowed.
        }
        using SafeFileHandle output = o.Files[0];
        Wait(o.Delay);
        // Get up-to-date statistics.
        GC.Collect();
        GCMemoryInfo info = GC.GetGCMemoryInfo();
        // Go's heap profile types, with runtime.MemProfileRate as the period.
        PprofWriter.WriteTo(output, PprofWriter.Encode(
            [new("alloc_objects", "count"), new("alloc_space", "bytes"), new("inuse_objects", "count"), new("inuse_space", "bytes")],
            [0, GC.GetTotalAllocatedBytes(), 0, info.HeapSizeBytes],
            new("space", "bytes"),
            512 * 1024,
            PprofWriter.NowNanos(),
            0));
    }

    /// <summary>Dumps the stacks of all goroutines (Go: Goroutine).</summary>
    public void Goroutine(GoroutineProfileOpts o, Empty _)
    {
        if (o.Files is not { Length: > 0 })
        {
            return; // Allowed.
        }
        using SafeFileHandle output = o.Files[0];
        // Go writes every goroutine's stack (debug=2); .NET can walk only the
        // calling thread's.
        PprofWriter.WriteTo(output, System.Text.Encoding.UTF8.GetBytes(
            $"goroutine {Environment.CurrentManagedThreadId} [running]:\n{Environment.StackTrace}\n\nthreads: {PprofWriter.ThreadCount()}\n"));
    }

    /// <summary>Collects a blocking profile for the duration (Go: Block).</summary>
    public void Block(BlockProfileOpts o, Empty _)
    {
        if (o.Files is not { Length: > 0 })
        {
            return; // Allowed.
        }
        using SafeFileHandle output = o.Files[0];
        lock (_blockMu)
        {
            // Go sets the rate (DefaultBlockProfileRate unless given) for the
            // collection and clears it after.
            long start = PprofWriter.NowNanos();
            long c0 = System.Threading.Monitor.LockContentionCount;
            Wait(o.Duration);
            // Lock contentions stand in for Go's blocking events; .NET does
            // not measure their delay.
            PprofWriter.WriteTo(output, PprofWriter.Encode(
                [new("contentions", "count"), new("delay", "nanoseconds")],
                [System.Threading.Monitor.LockContentionCount - c0, 0],
                new("contentions", "count"),
                o.Rate != 0 ? o.Rate : Gvx.Sentry.Control.Controlapi.Controlapi.DefaultBlockProfileRate,
                start,
                PprofWriter.NowNanos() - start));
        }
    }

    /// <summary>Collects a mutex profile for the duration (Go: Mutex).</summary>
    public void Mutex(MutexProfileOpts o, Empty _)
    {
        if (o.Files is not { Length: > 0 })
        {
            return; // Allowed.
        }
        using SafeFileHandle output = o.Files[0];
        lock (_mutexMu)
        {
            // Go sets the fraction (DefaultMutexProfileRate unless given) for
            // the collection and clears it after.
            long start = PprofWriter.NowNanos();
            long c0 = System.Threading.Monitor.LockContentionCount;
            Wait(o.Duration);
            // Lock contentions stand in for Go's blocking events; .NET does
            // not measure their delay.
            PprofWriter.WriteTo(output, PprofWriter.Encode(
                [new("contentions", "count"), new("delay", "nanoseconds")],
                [System.Threading.Monitor.LockContentionCount - c0, 0],
                new("contentions", "count"),
                o.Fraction != 0 ? o.Fraction : Gvx.Sentry.Control.Controlapi.Controlapi.DefaultMutexProfileRate,
                start,
                PprofWriter.NowNanos() - start));
        }
    }

    /// <summary>Collects an execution trace for the duration (Go: Trace).</summary>
    public void Trace(TraceProfileOpts o, Empty _)
    {
        if (o.Files is not { Length: > 0 })
        {
            return; // Allowed.
        }
        Errno err = HostFD.NewFromFile(o.Files[0], out HostFD output);
        if (err != Errno.NOERRNO)
        {
            throw new ControlException(err.HostMessage(), err);
        }
        try
        {
            lock (_traceMu)
            {
                // Go rebuilds the kernel's trace contexts before and after the
                // trace; the port has no Go trace regions to rebuild.
                Wait(o.Duration);
            }
        }
        finally
        {
            output.Close();
        }
    }
}
