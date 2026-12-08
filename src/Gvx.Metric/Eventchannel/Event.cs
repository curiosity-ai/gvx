// Port of pkg/eventchannel/event.go and pkg/eventchannel/rate.go.
//
// Host sockets stay behind IEventSocket so this assembly needs no P/Invoke.
// The Go SocketEmitter(fd) maps to SocketEmitter(IEventSocket); a host layer
// supplies the fd-backed socket.

using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using Gvx.Errors;
using Gvx.Eventchannel.Proto;
using Gvx.Proto;

namespace Gvx.Eventchannel;

/// <summary>Writes eventchannel messages (Go: eventchannel.Emitter).</summary>
public interface IEmitter
{
    /// <summary>
    /// Writes one message. Sets hangup when the emitter has hung up and
    /// should receive no further messages. Returns null on success.
    /// </summary>
    GoError? Emit(IMessage msg, out bool hangup);

    /// <summary>Closes the emitter. Emit must not be called afterwards.</summary>
    GoError? Close();
}

/// <summary>A byte stream socket for <see cref="SocketEmitter"/> (Go: *unet.Socket).</summary>
public interface IEventSocket
{
    /// <summary>Writes some of p; returns the errno and the bytes written.</summary>
    Errno Write(ReadOnlySpan<byte> p, out int n);

    /// <summary>Closes the socket.</summary>
    Errno Close();
}

/// <summary>A Go error that carries an errno (Go: unix.Errno as error).</summary>
public sealed class ErrnoError(Errno errno) : GoError(errno.Message())
{
    public Errno Errno { get; } = errno;
}

/// <summary>Package-level eventchannel functions.</summary>
public static class Eventchannel
{
    /// <summary>The emitter used by <see cref="Emit"/> (Go: DefaultEmitter).</summary>
    public static MultiEmitter DefaultEmitter { get; } = new();

    /// <summary>Emits msg to all registered emitters.</summary>
    public static GoError? Emit(IMessage msg) => DefaultEmitter.Emit(msg, out _);

    /// <summary>Emits msg and logs a warning on failure.</summary>
    public static GoError? LogEmit(IMessage msg)
    {
        var err = DefaultEmitter.Emit(msg, out _);
        if (err is not null)
        {
            Log.Warningf($"unable to emit event: {err.Message}");
        }
        return err;
    }

    /// <summary>Adds an emitter to the default emitter.</summary>
    public static void AddEmitter(IEmitter e) => DefaultEmitter.AddEmitter(e);

    /// <summary>Reports whether any emitters are registered.</summary>
    public static bool HaveEmitters() => DefaultEmitter.Count > 0;

    /// <summary>Go: eventchannel.SocketEmitter.</summary>
    public static IEmitter SocketEmitter(IEventSocket socket) => new SocketEmitter(socket);

    /// <summary>Go: eventchannel.DebugEmitterFrom.</summary>
    public static IEmitter DebugEmitterFrom(IEmitter inner) => new DebugEmitter(inner);

    /// <summary>Go: eventchannel.RateLimitedEmitterFrom.</summary>
    public static IEmitter RateLimitedEmitterFrom(IEmitter inner, double maxRate, int burst) =>
        new RateLimitedEmitter(inner, maxRate, burst);
}

/// <summary>
/// Fans messages out to several emitters (Go: multiEmitter). Go iterates a map
/// in random order; this keeps insertion order, one of Go's outcomes.
/// </summary>
public sealed class MultiEmitter : IEmitter
{
    private readonly Lock _mu = new();
    private readonly Dictionary<IEmitter, byte> _emitters = new(ReferenceEqualityComparer.Instance);

    internal int Count
    {
        get
        {
            lock (_mu)
            {
                return _emitters.Count;
            }
        }
    }

    /// <summary>Emits to every emitter; always reports no hangup itself.</summary>
    public GoError? Emit(IMessage msg, out bool hangup)
    {
        hangup = false;
        lock (_mu)
        {
            GoError? err = null;
            List<IEmitter>? hungUp = null;
            foreach (var e in _emitters.Keys)
            {
                var eerr = e.Emit(msg, out bool h);
                if (eerr is not null)
                {
                    err = err is null
                        ? new GoError($"error emitting {ProtoText.Marshal(msg)}: on {e}: {eerr.Message}")
                        : new GoError($"{err.Message}; on {e}: {eerr.Message}");
                    // Log as well, since most callers ignore the error.
                    Log.Warningf($"Error emitting {ProtoText.Marshal(msg)} on {e}: {eerr.Message}");
                }
                if (h)
                {
                    Log.Infof($"Hangup on eventchannel emitter {e}.");
                    (hungUp ??= []).Add(e);
                }
            }
            if (hungUp is not null)
            {
                foreach (var e in hungUp)
                {
                    _emitters.Remove(e);
                }
            }
            return err;
        }
    }

    /// <summary>Adds e; adding it twice keeps one entry.</summary>
    public void AddEmitter(IEmitter e)
    {
        lock (_mu)
        {
            _emitters.TryAdd(e, 0);
        }
    }

    /// <summary>Closes and removes every emitter; returns the first error.</summary>
    public GoError? Close()
    {
        lock (_mu)
        {
            GoError? err = null;
            foreach (var e in _emitters.Keys)
            {
                var eerr = e.Close();
                if (err is null && eerr is not null)
                {
                    err = eerr;
                }
            }
            _emitters.Clear();
            return err;
        }
    }
}

/// <summary>
/// Writes each message as a uvarint length followed by a binary
/// google.protobuf.Any (Go: socketEmitter).
/// </summary>
internal sealed class SocketEmitter(IEventSocket socket) : IEmitter
{
    /// <summary>The Any type URL prefix that anypb.New uses.</summary>
    internal const string TypeUrlPrefix = "type.googleapis.com/";

    /// <summary>Encodes msg in the eventchannel wire format.</summary>
    internal static byte[] Frame(IMessage msg)
    {
        var any = new Any
        {
            TypeUrl = TypeUrlPrefix + msg.Descriptor.FullName,
            // Go's default Marshal orders maps randomly; sorted keys are one outcome.
            Value = Google.Protobuf.ByteString.CopyFrom(msg.ToDeterministicByteArray()),
        };
        int n = any.CalculateSize();
        var p = new byte[VarintLen((ulong)n) + n];
        int off = PutUvarint(p, (ulong)n);
        any.WriteTo(p.AsSpan(off));
        return p;
    }

    public GoError? Emit(IMessage msg, out bool hangup)
    {
        hangup = false;
        byte[] p = Frame(msg);
        for (int done = 0; done < p.Length;)
        {
            var e = socket.Write(p.AsSpan(done), out int n);
            if (e != Errno.NOERRNO)
            {
                hangup = e == Errno.EPIPE;
                return new ErrnoError(e);
            }
            done += n;
        }
        return null;
    }

    public GoError? Close()
    {
        var e = socket.Close();
        return e == Errno.NOERRNO ? null : new ErrnoError(e);
    }

    internal static int VarintLen(ulong v)
    {
        int n = 1;
        while (v >= 0x80)
        {
            v >>= 7;
            n++;
        }
        return n;
    }

    /// <summary>Go: binary.PutUvarint.</summary>
    internal static int PutUvarint(Span<byte> b, ulong v)
    {
        int i = 0;
        while (v >= 0x80)
        {
            b[i++] = (byte)(v | 0x80);
            v >>= 7;
        }
        b[i++] = (byte)v;
        return i;
    }
}

/// <summary>Wraps each message in a DebugEvent with its text form (Go: debugEmitter).</summary>
internal sealed class DebugEmitter(IEmitter inner) : IEmitter
{
    public GoError? Emit(IMessage msg, out bool hangup)
    {
        var ev = new DebugEvent
        {
            Name = msg.Descriptor.FullName,
            Text = ProtoText.Marshal(msg),
        };
        return inner.Emit(ev, out hangup);
    }

    public GoError? Close() => inner.Close();
}

/// <summary>Drops messages beyond a token-bucket rate (Go: rateLimitedEmitter).</summary>
internal sealed class RateLimitedEmitter(IEmitter inner, double maxRate, int burst) : IEmitter
{
    private readonly RateLimiter _limiter = RateLimiter.FromLimit(maxRate, burst);

    public GoError? Emit(IMessage msg, out bool hangup)
    {
        if (!_limiter.Allow())
        {
            // Drop event.
            hangup = false;
            return null;
        }
        return inner.Emit(msg, out hangup);
    }

    public GoError? Close() => inner.Close();
}

/// <summary>An <see cref="IEventSocket"/> over a .NET stream.</summary>
public sealed class StreamEventSocket(Stream stream) : IEventSocket
{
    public Errno Write(ReadOnlySpan<byte> p, out int n)
    {
        try
        {
            stream.Write(p);
            stream.Flush();
            n = p.Length;
            return Errno.NOERRNO;
        }
        catch (IOException ex)
        {
            n = 0;
            // On Unix the HResult low bits carry the errno.
            return (ex.HResult & 0xffff) == (int)Errno.EPIPE ? Errno.EPIPE : Errno.EIO;
        }
        catch (ObjectDisposedException)
        {
            n = 0;
            return Errno.EPIPE;
        }
    }

    public Errno Close()
    {
        stream.Dispose();
        return Errno.NOERRNO;
    }
}
