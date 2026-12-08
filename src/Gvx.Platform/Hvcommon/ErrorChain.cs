// Go error wrapping for the hvcommon error values: fmt.Errorf with one or
// more %w verbs, errors.Join, and errors.Is. Errors are Exception objects
// returned as values (never thrown), as IPagePool already does.

namespace Gvx.Sentry.Platform.Hvcommon;

/// <summary>An error that wraps zero or more errors (fmt.Errorf with %w, errors.Join).</summary>
public sealed class WrappedError : Exception
{
    private readonly Exception[] _wrapped;

    /// <summary>An error with message text that wraps every non-null error of wrapped.</summary>
    public WrappedError(string message, params Exception?[] wrapped)
        : base(message) => _wrapped = wrapped.OfType<Exception>().ToArray();

    /// <summary>The wrapped errors, in order.</summary>
    public IReadOnlyList<Exception> Wrapped => _wrapped;
}

/// <summary>Go's errors.Is, errors.Join, and %w text helpers over Exception values.</summary>
public static class ErrorChain
{
    /// <summary>
    /// errors.Is: reports whether err or any error it wraps is target. It
    /// follows WrappedError, AggregateException, and InnerException.
    /// </summary>
    public static bool Is(Exception? err, Exception target)
    {
        if (err is null)
        {
            return false;
        }
        if (ReferenceEquals(err, target))
        {
            return true;
        }
        switch (err)
        {
            case WrappedError w:
                foreach (Exception e in w.Wrapped)
                {
                    if (Is(e, target))
                    {
                        return true;
                    }
                }
                return false;
            case AggregateException a:
                foreach (Exception e in a.InnerExceptions)
                {
                    if (Is(e, target))
                    {
                        return true;
                    }
                }
                return false;
            default:
                return Is(err.InnerException, target);
        }
    }

    /// <summary>errors.Join: null when every error is null, else one message per line.</summary>
    public static Exception? Join(params Exception?[] errs)
    {
        string? text = null;
        foreach (Exception? e in errs)
        {
            if (e is not null)
            {
                text = text is null ? e.Message : text + "\n" + e.Message;
            }
        }
        return text is null ? null : new WrappedError(text, errs);
    }

    /// <summary>The text that %w prints for err: its message, or "%!w(&lt;nil&gt;)".</summary>
    public static string W(Exception? err) => err?.Message ?? "%!w(<nil>)";
}
