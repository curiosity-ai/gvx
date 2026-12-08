// Port of pkg/state/state.go: Save, Load, the stream header, and errors.
//
// Only the legacy wire engine is ported. Go's default graph engine writes a
// different stream format (marked by graphObjectFlag in the header), which
// Load rejects.

using System.Runtime.CompilerServices;
using System.Text;
using Gvx.State.Wire;

namespace Gvx.State;

/// <summary>An error of the state package (ErrState), with Go's text.</summary>
public sealed class StateException : Exception
{
    internal StateException(string message, Exception? inner = null)
        : base(message, inner)
    {
    }

    /// <summary>The innermost Go error text, without the wrapping context.</summary>
    public string Root
    {
        get
        {
            Exception e = this;
            while (e.InnerException is not null)
            {
                e = e.InnerException;
            }
            return e.Message;
        }
    }
}

/// <summary>A framed region in a statefile stream (state.Header).</summary>
public readonly record struct Header(ulong Length, bool Object, bool Graph);

/// <summary>Package functions of pkg/state.</summary>
public static class State
{
    /// <summary>The length counts objects rather than bytes.</summary>
    internal const ulong ObjectFlag = 1UL << 63;

    /// <summary>The region is a graph-engine stream of length bytes.</summary>
    internal const ulong GraphObjectFlag = 1UL << 62;

    /// <summary>Throws a state error with Go's text (Failf).</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    [System.Diagnostics.CodeAnalysis.DoesNotReturn]
    public static void Failf(string message) => throw new StateException(message);

    /// <summary>Wraps an error as Go's Failf("...: %w", err) does.</summary>
    internal static StateException Wrap(string context, Exception inner, bool replace = false) =>
        new(replace ? context : $"{context}: {inner.Message}", inner);

    /// <summary>
    /// Saves the graph rooted at root to w (state.Save with the legacy
    /// engine). context is passed to generated code as Sink.Context.
    /// </summary>
    public static void Save<T>(Stream w, T root, object? context = null) where T : class, IStateClass<T>
    {
        ArgumentNullException.ThrowIfNull(root);
        var e = new Encoder(new Writer(w), context);
        Run(() => e.Save(root, ((ClassStateType<T>)T.StateType).ObjectCodec));
    }

    /// <summary>
    /// Loads a graph saved by <see cref="Save{T}"/> or by Go's legacy engine
    /// into root (state.Load). context is passed to AfterLoad methods.
    /// </summary>
    public static void Load<T>(Stream r, T root, object? context = null) where T : class, IStateClass<T>
    {
        ArgumentNullException.ThrowIfNull(root);
        var wr = new Reader(r);
        Header hdr = ReadHeaderMode(wr);
        if (!hdr.Object)
        {
            Failf($"expected an object graph, got {hdr.Length} bytes of raw data");
        }
        if (hdr.Graph)
        {
            throw new NotSupportedException("graph-engine object streams are not supported; save with the legacy wire engine");
        }
        var d = new Decoder(wr, context);
        Run(() => d.Load(root, ((ClassStateType<T>)T.StateType).ObjectCodec, hdr.Length));
    }

    /// <summary>Converts non-state exceptions to StateException (safely).</summary>
    private static void Run(Action fn)
    {
        try
        {
            fn();
        }
        catch (StateException)
        {
            throw;
        }
        catch (Exception ex) when (ex is not (InsufficientExecutionStackException or OutOfMemoryException))
        {
            throw new StateException(ex.Message, ex);
        }
    }

    /// <summary>
    /// Writes a region header (state.WriteHeader). Raw data regions use
    /// object false so that tools can skip them.
    /// </summary>
    public static void WriteHeader(Writer w, ulong length, bool obj)
    {
        if ((length & ObjectFlag) != 0)
        {
            Failf($"impossibly huge length: {length}");
        }
        if (obj)
        {
            length |= ObjectFlag;
        }
        Wire.Wire.SaveUint(w, length);
    }

    /// <summary>Reads a region header (state.ReadHeaderMode). I/O errors pass through.</summary>
    public static Header ReadHeaderMode(Reader r)
    {
        ulong raw = Wire.Wire.LoadUint(r);
        return new Header(raw & ~(ObjectFlag | GraphObjectFlag), (raw & ObjectFlag) != 0, (raw & GraphObjectFlag) != 0);
    }

    /// <summary>Reads a region header (state.ReadHeader).</summary>
    public static (ulong Length, bool Object) ReadHeader(Reader r)
    {
        Header h = ReadHeaderMode(r);
        return (h.Length, h.Object);
    }
}

/// <summary>Short descriptions of wire objects for error text, in place of Go's %#v.</summary>
internal static class WireText
{
    public static string GoType(object? o) => o switch
    {
        null => "<nil>",
        Bool => "wire.Bool",
        Int => "wire.Int",
        Uint => "wire.Uint",
        Float32 => "wire.Float32",
        Float64 => "wire.Float64",
        Nil => "wire.Nil",
        _ => "*wire." + o.GetType().Name,
    };

    public static string Of(object? o)
    {
        switch (o)
        {
            case null:
                return "<nil>";
            case Uint u:
                return $"0x{u.Value:x}";
            case Int i:
                return i.Value.ToString(System.Globalization.CultureInfo.InvariantCulture);
            case Nil:
                return "wire.Nil{}";
            case Struct s:
                return $"&wire.Struct{{TypeID:0x{s.TypeID:x}}}";
            case FieldName f:
                return "." + Encoding.UTF8.GetString(f.Value.Span);
            case Wire.Index x:
                return $"[{x.Value}]";
            case TypeID t:
                return $"0x{t.Value:x}";
            default:
                return GoType(o) + "{...}";
        }
    }
}
