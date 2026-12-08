// Go's context.Context as pkg/netbackend uses it: cancellation with a cause,
// derived contexts, and AfterFunc. Deadlines come from the caller's clock.

using Gvx.Errors;

namespace Gvx.Netbackend;

/// <summary>A cancelable Go context (context.Context). Background never ends.</summary>
public sealed class GoContext
{
    /// <summary>context.Canceled.</summary>
    public static readonly GoError Canceled = new("context canceled");

    /// <summary>context.DeadlineExceeded.</summary>
    public static readonly GoError DeadlineExceeded = new("context deadline exceeded");

    /// <summary>context.Background().</summary>
    public static readonly GoContext Background = new(null);

    private readonly CancellationTokenSource? _cts;
    private readonly Lock _mu = new();
    private GoError? _err;
    private GoError? _cause;
    private List<Action>? _afters;

    private GoContext(CancellationTokenSource? cts) => _cts = cts;

    /// <summary>A token that is canceled when the context ends (Done).</summary>
    public CancellationToken Done => _cts?.Token ?? CancellationToken.None;

    /// <summary>Reports whether the context can ever end (Done() != nil).</summary>
    public bool CanEnd => _cts is not null;

    /// <summary>Canceled, DeadlineExceeded, or null while the context runs (Err).</summary>
    public GoError? Err()
    {
        lock (_mu)
        {
            return _err;
        }
    }

    /// <summary>The cause of the end, or null while the context runs (context.Cause).</summary>
    public GoError? Cause()
    {
        lock (_mu)
        {
            return _cause ?? _err;
        }
    }

    /// <summary>A child that ends with the parent or when cancel runs (WithCancelCause).</summary>
    public static GoContext WithCancelCause(GoContext parent, out Action<GoError?> cancel)
    {
        GoContext c = new(new CancellationTokenSource());
        cancel = cause => c.End(Canceled, cause ?? Canceled);
        if (parent.CanEnd)
        {
            GoError? perr = parent.Err();
            if (perr is not null)
            {
                c.End(perr, parent.Cause());
            }
            else
            {
                parent.Done.Register(() => c.End(parent.Err() ?? Canceled, parent.Cause()));
            }
        }
        return c;
    }

    /// <summary>A child that ends with the parent or when cancel runs (WithCancel).</summary>
    public static GoContext WithCancel(GoContext parent, out Action cancel)
    {
        GoContext c = WithCancelCause(parent, out Action<GoError?> cc);
        cancel = () => cc(null);
        return c;
    }

    /// <summary>Ends the context with err and cause, if it has not ended.</summary>
    internal void End(GoError err, GoError? cause)
    {
        List<Action>? afters;
        lock (_mu)
        {
            if (_err is not null || _cts is null)
            {
                return;
            }
            _err = err;
            _cause = cause ?? err;
            afters = _afters;
            _afters = null;
        }
        _cts.Cancel();
        if (afters is not null)
        {
            foreach (Action a in afters)
            {
                ThreadPool.UnsafeQueueUserWorkItem(static s => s(), a, preferLocal: false);
            }
        }
    }

    /// <summary>
    /// Runs f on its own thread when the context ends (context.AfterFunc).
    /// The returned stop function reports whether it stopped f from running.
    /// </summary>
    public Func<bool> AfterFunc(Action f)
    {
        if (_cts is null)
        {
            return static () => true;
        }
        lock (_mu)
        {
            if (_err is null)
            {
                _afters ??= [];
                _afters.Add(f);
                return () =>
                {
                    lock (_mu)
                    {
                        return _afters is not null && _afters.Remove(f);
                    }
                };
            }
        }
        ThreadPool.UnsafeQueueUserWorkItem(static s => s(), f, preferLocal: false);
        return static () => false;
    }
}
