// Port of pkg/cleanup/cleanup.go.
//
// Go's Cleanup is a struct used through a pointer in deferred calls. The port
// is a class so that `using var cu = new Cleanup(...)` and later Add calls
// share one list; a mutable struct in a using variable would be copied.

namespace Gvx;

/// <summary>
/// Runs registered cleanup functions in reverse order unless released.
/// Typical use: <c>using var cu = new Cleanup(() =&gt; f.Close()); ... cu.Release();</c>
/// </summary>
public sealed class Cleanup : IDisposable
{
    private List<Action>? _cleaners;

    /// <summary>Creates an empty Cleanup (Go zero value).</summary>
    public Cleanup()
    {
    }

    /// <summary>Creates a Cleanup that runs f (Go <c>Make</c>).</summary>
    public Cleanup(Action f) => _cleaners = [f];

    /// <summary>Creates a Cleanup that runs f.</summary>
    public static Cleanup Make(Action f) => new(f);

    /// <summary>Adds a function to run on Clean.</summary>
    public void Add(Action f) => (_cleaners ??= []).Add(f);

    /// <summary>Calls all cleanup functions in reverse order, then forgets them.</summary>
    public void Clean()
    {
        // Go runs the functions first and clears the list afterwards, so a
        // throwing function leaves the list in place.
        Run(_cleaners);
        _cleaners = null;
    }

    /// <summary>
    /// Releases the cleanup from its duties: Clean no longer runs the
    /// registered functions. Returns an action that runs them, in case the
    /// caller needs it.
    /// </summary>
    public Action Release()
    {
        List<Action>? old = _cleaners;
        _cleaners = null;
        return () => Run(old);
    }

    /// <summary>Same as Clean.</summary>
    public void Dispose() => Clean();

    private static void Run(List<Action>? cleaners)
    {
        if (cleaners is null)
        {
            return;
        }
        for (int i = cleaners.Count - 1; i >= 0; i--)
        {
            cleaners[i]();
        }
    }
}
