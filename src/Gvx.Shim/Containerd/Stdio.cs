// containerd/v2 pkg/stdio (platform.go) and Go's sync.WaitGroup as the
// shim's I/O copy loops use it.

using Gvx.Internal.Gvxshim;

namespace Gvx.Containerd;

/// <summary>Console handling of a platform (Go: stdio.Platform).</summary>
public interface IPlatform
{
    /// <summary>
    /// Copies between the console and the stdio FIFOs and returns the console
    /// to use from now on (Go: CopyConsole). Throws on failure.
    /// </summary>
    Console CopyConsole(ShimContext ctx, Console console, string id, string stdin, string stdout, string stderr, WaitGroup wg);

    /// <summary>Stops the console copy (Go: ShutdownConsole). Throws on failure.</summary>
    void ShutdownConsole(ShimContext ctx, Console? console);

    /// <summary>Releases the platform (Go: Close). Throws on failure.</summary>
    void Close();
}

/// <summary>Go: sync.WaitGroup.</summary>
public sealed class WaitGroup
{
    private readonly object _mu = new();
    private long _count;

    /// <summary>Adds delta to the counter; panics below zero as Go does.</summary>
    public void Add(long delta)
    {
        lock (_mu)
        {
            _count += delta;
            if (_count < 0)
            {
                throw new InvalidOperationException("sync: negative WaitGroup counter");
            }
            if (_count == 0)
            {
                Monitor.PulseAll(_mu);
            }
        }
    }

    /// <summary>Go: Done.</summary>
    public void Done() => Add(-1);

    /// <summary>Blocks until the counter is zero (Go: Wait).</summary>
    public void Wait()
    {
        lock (_mu)
        {
            while (_count != 0)
            {
                Monitor.Wait(_mu);
            }
        }
    }
}
