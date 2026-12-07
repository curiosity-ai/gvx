// Go `error` values that carry a message and an optional wrapped cause.
//
// Kernel paths return Errno. Some ported packages (netstack header parsers)
// return Go errors built with errors.New and fmt.Errorf("...: %w", err), and
// callers test them with errors.Is. GoError keeps the Go message text and the
// wrap chain, so tests compare messages and callers keep errors.Is semantics.
// Errors are built only on failure paths.

namespace Gvx.Errors;

/// <summary>A Go error value: message text plus an optional wrapped error.</summary>
public class GoError
{
    /// <summary>io.EOF.</summary>
    public static readonly GoError EOF = new("EOF");

    /// <summary>io.ErrUnexpectedEOF.</summary>
    public static readonly GoError ErrUnexpectedEOF = new("unexpected EOF");

    /// <summary>io.ErrShortWrite.</summary>
    public static readonly GoError ErrShortWrite = new("short write");

    /// <summary>errors.New(message).</summary>
    public GoError(string message) => Message = message;

    /// <summary>fmt.Errorf with one %w verb: message is the full formatted text.</summary>
    public GoError(string message, GoError wrapped)
    {
        Message = message;
        Wrapped = wrapped;
    }

    /// <summary>The Error() text.</summary>
    public string Message { get; }

    /// <summary>The error that errors.Unwrap returns, or null.</summary>
    public GoError? Wrapped { get; }

    /// <summary>errors.Is: reports whether this error or any error it wraps is target.</summary>
    public bool Is(GoError target)
    {
        for (GoError? e = this; e is not null; e = e.Wrapped)
        {
            if (ReferenceEquals(e, target))
            {
                return true;
            }
        }
        return false;
    }

    public override string ToString() => Message;
}
