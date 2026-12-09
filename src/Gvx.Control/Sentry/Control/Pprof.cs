// Port of pkg/sentry/control/pprof.go. The calls keep Go's control flow:
// no output file returns at once, each profile kind runs under its own
// lock for its duration or until Stop, and the output file closes at the
// end. The .NET runtime has no pprof writer or Go execution tracer, so the
// output receives no data (see docs/port/divergences.md), as in
// runsc/profile.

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
            Wait(o.Duration);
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
    }

    /// <summary>Dumps the stacks of all goroutines (Go: Goroutine).</summary>
    public void Goroutine(GoroutineProfileOpts o, Empty _)
    {
        if (o.Files is not { Length: > 0 })
        {
            return; // Allowed.
        }
        using SafeFileHandle output = o.Files[0];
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
            Wait(o.Duration);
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
            Wait(o.Duration);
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
