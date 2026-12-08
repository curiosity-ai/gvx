// Port of pkg/sentry/control/events.go.

using Gvx.Errors;
using Gvx.Interop;
using Gvx.Urpc;
using EC = Gvx.Eventchannel.Eventchannel;
using EventEmitter = Gvx.Eventchannel.IEmitter;
using EventSocket = Gvx.Eventchannel.IEventSocket;
using HostErrno = Gvx.Host.HostErrno;

namespace Gvx.Sentry.Control;

/// <summary>The arguments of eventchannel commands (Go: EventsOpts).</summary>
public sealed class EventsOpts : FilePayload;

/// <summary>The control server state of eventchannel commands (Go: Events).</summary>
public sealed class Events
{
    private EventEmitter? _emitter;

    /// <summary>
    /// Takes a connected Unix domain socket from the client and makes it the
    /// debug emitter of the sentry eventchannel, replacing an earlier one
    /// (Go: AttachDebugEmitter).
    /// </summary>
    public void AttachDebugEmitter(EventsOpts o, Empty _)
    {
        if ((o.Files?.Length ?? 0) < 1)
        {
            throw new InvalidOperationException("no output writer provided");
        }

        // Go: o.ReleaseFD(0), then Release: the emitter owns the descriptor.
        var handle = o.Files![0];
        int sockFD = (int)handle.DangerousGetHandle();
        handle.SetHandleAsInvalid();

        // SocketEmitter takes ownership of sockFD.
        EventEmitter emitter = EC.SocketEmitter(new FDEventSocket(sockFD));

        // If there is already a debug emitter, close the old one.
        _emitter?.Close();
        _emitter = EC.DebugEmitterFrom(emitter);

        // Register the new stream destination.
        EC.AddEmitter(_emitter);
    }

    /// <summary>An eventchannel socket over a host descriptor that it owns.</summary>
    private sealed class FDEventSocket(int fd) : EventSocket
    {
        public Errno Write(ReadOnlySpan<byte> p, out int n)
        {
            long r = Posix.Write(fd, p);
            n = r > 0 ? (int)r : 0;
            return HostErrno.FromResult(r);
        }

        public Errno Close() => HostErrno.FromResult(Posix.Close(fd));
    }
}
