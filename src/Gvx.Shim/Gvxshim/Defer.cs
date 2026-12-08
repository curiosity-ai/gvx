// Go's "defer func() { result = errors.Join(result, cleanup()) }()" pattern.

using System.Net.Sockets;
using Gvx.Runsc;

namespace Gvx.Internal.Gvxshim;

/// <summary>Runs a body and joins the error of a deferred cleanup to its result.</summary>
internal static class Defer
{
    /// <summary>Whether e is an error value the Go code would return, not a bug.</summary>
    public static bool IsGoError(Exception e) => e is RunscException or IOException or SocketException or OperationCanceledException;

    /// <summary>errors.Join(a, b), keeping a lone error as is.</summary>
    public static Exception? Combine(Exception? a, Exception? b) => a is null ? b : b is null ? a : ShimErrors.Join(a, b);

    /// <summary>Runs body, then deferred; throws the joined errors.</summary>
    public static T Run<T>(Func<T> body, Func<Exception?> deferred)
    {
        T v;
        try
        {
            v = body();
        }
        catch (Exception e) when (IsGoError(e))
        {
            throw Combine(e, deferred())!;
        }
        if (deferred() is { } d)
        {
            throw d;
        }
        return v;
    }

    /// <summary>Runs body, then deferred; throws the joined errors.</summary>
    public static void Run(Action body, Func<Exception?> deferred) => Run<bool>(() =>
    {
        body();
        return true;
    }, deferred);
}
