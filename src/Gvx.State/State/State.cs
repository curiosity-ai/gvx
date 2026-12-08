// Port of pkg/state/state.go: Save, Load, the stream header, and errors.
//
// Both engines are ported: the graph engine (the default, as in Go) and
// the legacy wire engine. Load detects the engine from the header.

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

    private static volatile bool s_useLegacyEngine;

    /// <summary>
    /// Enables or disables the graph engine for Save (EnableGraphEngine).
    /// Load detects the engine of a stream from its header.
    /// </summary>
    public static void EnableGraphEngine(bool enable) => s_useLegacyEngine = !enable;

    /// <summary>Reports whether Save uses the graph engine (GraphEngineEnabled).</summary>
    public static bool GraphEngineEnabled => !s_useLegacyEngine;

    /// <summary>
    /// Saves the graph rooted at root to w (state.Save). The graph engine
    /// is used unless <see cref="EnableGraphEngine"/> turned it off.
    /// context is passed to generated code as Sink.Context.
    /// </summary>
    public static void Save<T>(Stream w, T root, object? context = null) where T : class, IStateClass<T>
    {
        if (GraphEngineEnabled)
        {
            SaveGraph(w, root, context);
        }
        else
        {
            SaveLegacy(w, root, context);
        }
    }

    /// <summary>Saves with the legacy wire engine.</summary>
    public static void SaveLegacy<T>(Stream w, T root, object? context = null) where T : class, IStateClass<T>
    {
        ArgumentNullException.ThrowIfNull(root);
        var e = new Encoder(new Writer(w), context);
        Run(() => e.Save(root, ((ClassStateType<T>)T.StateType).ObjectCodec));
    }

    /// <summary>Saves with the graph engine (saveGraph).</summary>
    public static void SaveGraph<T>(Stream w, T root, object? context = null) where T : class, IStateClass<T>
    {
        ArgumentNullException.ThrowIfNull(root);
        GraphEncoder g = GraphEncoder.Rent(context);
        var type = (ClassStateType<T>)T.StateType;
        try
        {
            g.Save(root, type.ObjectCodec, type.GoType, g.Final);
        }
        catch (Exception ex) when (ex is not (StateException or InsufficientExecutionStackException or OutOfMemoryException))
        {
            throw new StateException(ex.Message, ex);
        }
        WriteGraphHeader(w, (ulong)g.Final.N);
        w.Write(g.Final.Written);
        g.Return();
    }

    /// <summary>
    /// Loads a graph saved by <see cref="Save{T}"/> or by Go into root
    /// (state.Load). context is passed to AfterLoad methods.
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
        var type = (ClassStateType<T>)T.StateType;
        if (hdr.Graph)
        {
            if (hdr.Length > MaxStreamLength)
            {
                throw new StateException($"invalid object graph length {hdr.Length}");
            }
            DecBuf input;
            if (r is MemoryStream ms && ms.TryGetBuffer(out ArraySegment<byte> seg) && (ulong)(ms.Length - ms.Position) >= hdr.Length)
            {
                // Decode in place rather than copying the stream.
                int start = seg.Offset + (int)ms.Position;
                input = new DecBuf(seg.Array!, start, start + (int)hdr.Length);
                ms.Position += (long)hdr.Length;
            }
            else
            {
                byte[] data = new byte[hdr.Length];
                int n = 0;
                while (n < data.Length)
                {
                    int got = r.Read(data, n, data.Length - n);
                    if (got == 0)
                    {
                        throw new StateException(n == 0 ? "EOF" : "unexpected EOF");
                    }
                    n += got;
                }
                input = new DecBuf(data, 0, data.Length);
            }
            GraphDecoder g = GraphDecoder.Rent(input, context);
            try
            {
                g.Load(root, type.GoType);
            }
            catch (Exception ex) when (ex is not (StateException or InsufficientExecutionStackException or OutOfMemoryException))
            {
                throw new StateException(ex.Message, ex);
            }
            g.Return();
            return;
        }
        var d = new Decoder(wr, context);
        Run(() => d.Load(root, type.ObjectCodec, hdr.Length));
    }

    /// <summary>The maximum length of an object graph (maxStreamLength).</summary>
    private const ulong MaxStreamLength = 1UL << 40;

    /// <summary>Writes the header of a graph-engine stream of length bytes (writeGraphHeader).</summary>
    internal static void WriteGraphHeader(Stream w, ulong length)
    {
        if ((length & (ObjectFlag | GraphObjectFlag)) != 0)
        {
            Failf($"impossibly huge length: {length}");
        }
        ulong v = length | ObjectFlag | GraphObjectFlag;
        Span<byte> b = stackalloc byte[10];
        int n = 0;
        while (v >= 0x80)
        {
            b[n++] = (byte)(v | 0x80);
            v >>= 7;
        }
        b[n++] = (byte)v;
        w.Write(b[..n]);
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
