// Port of pkg/sentry/seccheck/sinks/remote/remote.go: a sink that sends
// each point, serialized as protobuf behind a wire.Header, to a remote
// process over a SOCK_SEQPACKET Unix-domain socket. A point that cannot be
// sent (socket buffer full) is dropped instead of blocking the application.

using System.Buffers;
using System.Runtime.CompilerServices;
using Google.Protobuf;
using Gvx.Errors;
using Gvx.Fmt;
using Gvx.Sentry.Seccheck.Points.Proto;
using Gvx.Time;
using WireHeader = Gvx.Sentry.Seccheck.Sinks.Remote.Wire.Header;
using WireConsts = Gvx.Sentry.Seccheck.Sinks.Remote.Wire.Wire;
using PbSyscall = Gvx.Sentry.Seccheck.Points.Proto.Syscall;

namespace Gvx.Sentry.Seccheck.Sinks.Remote;

/// <summary>The remote sink (Go: the unexported remote type).</summary>
public sealed class RemoteSink : ISink
{
    /// <summary>The registered sink name.</summary>
    public const string SinkName = "remote";

    /// <summary>The sink description that Seccheck.Sinks registers.</summary>
    public static readonly SinkDesc Desc = new(SinkName, SetupSink, New);

    private readonly ISinkEndpoint _endpoint;
    private uint _droppedCount;
    private readonly long _retries;
    private readonly long _initialBackoffNs;
    private readonly long _maxBackoffNs;

    /// <summary>Sleeps for a Go duration in nanoseconds; tests replace it.</summary>
    internal Action<long> Sleep { get; set; } = GoSleep;

    private RemoteSink(ISinkEndpoint endpoint, long retries, long initialBackoffNs, long maxBackoffNs)
    {
        _endpoint = endpoint;
        _retries = retries;
        _initialBackoffNs = initialBackoffNs;
        _maxBackoffNs = maxBackoffNs;
    }

    /// <summary>The retries option.</summary>
    internal long Retries => _retries;

    /// <summary>The initial backoff in nanoseconds.</summary>
    internal long InitialBackoffNs => _initialBackoffNs;

    /// <summary>The maximum backoff in nanoseconds.</summary>
    internal long MaxBackoffNs => _maxBackoffNs;

    /// <summary>
    /// setupSink: connects to config["endpoint"] and performs the handshake.
    /// The caller owns the returned endpoint.
    /// </summary>
    private static GoError? SetupSink(Dictionary<string, object?>? config, out ISinkEndpoint? endpoint)
    {
        endpoint = null;
        if (config is null || !config.TryGetValue("endpoint", out object? addrOpaque))
        {
            return new GoError("endpoint not present in configuration");
        }
        if (addrOpaque is not string addr)
        {
            return new GoError($"endpoint {GoFormat.QuoteJsonValue(addrOpaque)} is not a string");
        }
        GoError? err = UnixSeqpacketEndpoint.Setup(addr, out UnixSeqpacketEndpoint? ep);
        endpoint = ep;
        return err;
    }

    private static GoError? ParseDuration(Dictionary<string, object?> config, string name, out bool ok, out long ns)
    {
        ok = false;
        ns = 0;
        if (!config.TryGetValue(name, out object? opaque))
        {
            return null;
        }
        if (opaque is not string duration)
        {
            return new GoError($"{name} {GoFormat.FormatJsonValue(opaque)} is not an string");
        }
        GoError? err = DurationParser.Parse(duration, out Duration d);
        if (err is not null)
        {
            return err;
        }
        ok = true;
        ns = d.Nanoseconds();
        return null;
    }

    /// <summary>new: creates a remote sink over the endpoint from setup.</summary>
    private static GoError? New(Dictionary<string, object?>? config, ISinkEndpoint? endpoint, out ISink? sink)
    {
        sink = null;
        if (endpoint is null)
        {
            return new GoError("remote sink requires an endpoint");
        }
        config ??= [];
        long retries = 0;
        long initialBackoff = 25 * Duration.MicrosecondNs;
        long maxBackoff = 10 * Duration.MillisecondNs;
        if (config.TryGetValue("retries", out object? retriesOpaque))
        {
            if (retriesOpaque is not double r)
            {
                return new GoError($"retries {GoFormat.QuoteJsonValue(retriesOpaque)} is not an int");
            }
            retries = Seccheck.GoFloatToInt(r);
            if ((double)retries != r)
            {
                return new GoError($"retries {GoFormat.QuoteJsonValue(retriesOpaque)} is not an int");
            }
        }
        GoError? err = ParseDuration(config, "backoff", out bool ok, out long backoff);
        if (err is not null)
        {
            return err;
        }
        if (ok)
        {
            initialBackoff = backoff;
        }
        err = ParseDuration(config, "backoff_max", out ok, out backoff);
        if (err is not null)
        {
            return err;
        }
        if (ok)
        {
            maxBackoff = backoff;
        }
        if (initialBackoff > maxBackoff)
        {
            return new GoError($"initial backoff ({new Duration(initialBackoff)}) cannot be larger than max backoff ({new Duration(maxBackoff)})");
        }
        sink = new RemoteSink(endpoint, retries, initialBackoff, maxBackoff);
        return null;
    }

    /// <summary>Creates a sink directly, for hosts that build their own endpoint.</summary>
    public static GoError? Create(Dictionary<string, object?>? config, ISinkEndpoint? endpoint, out ISink? sink) =>
        New(config, endpoint, out sink);

    public string Name() => SinkName;

    public SinkStatus Status() => new() { DroppedCount = Volatile.Read(ref _droppedCount) };

    /// <summary>Closes the endpoint. Racing points simply fail to be delivered.</summary>
    public void Stop() => _endpoint.Dispose();

    private static void GoSleep(long ns)
    {
        // time.Sleep returns at once for zero or negative durations.
        if (ns > 0)
        {
            Thread.Sleep(TimeSpan.FromTicks(Math.Max(1, ns / 100)));
        }
    }

    /// <summary>Serializes msg behind a header and sends it, retrying on EAGAIN.</summary>
    internal void Write(IMessage? msg, MessageType msgType)
    {
        int size = msg?.CalculateSize() ?? 0;
        int total = WireConsts.HeaderStructSize + size;
        byte[] buf = ArrayPool<byte>.Shared.Rent(total);
        try
        {
            var hdr = new WireHeader
            {
                HeaderSize = WireConsts.HeaderStructSize,
                DroppedCount = Volatile.Read(ref _droppedCount),
                MessageType = (ushort)msgType,
            };
            hdr.MarshalUnsafe(buf);
            if (msg is not null)
            {
                msg.WriteTo(buf.AsSpan(WireConsts.HeaderStructSize, size));
            }
            Send(buf.AsSpan(0, total));
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    private void Send(ReadOnlySpan<byte> packet)
    {
        long backoff = _initialBackoffNs;
        for (long i = 0; ; i++)
        {
            // The flags must match the sendmsg(2) rule of the sentry's seccomp filters.
            Errno err = _endpoint.Send(packet);
            if (err == Errno.NOERRNO)
            {
                return;
            }
            if (err != Errno.EAGAIN || i >= _retries)
            {
                Dropped(err);
                return;
            }
            Retrying(i, err, backoff);
            Sleep(backoff);
            backoff *= 2;
            if (_maxBackoffNs > 0 && backoff > _maxBackoffNs)
            {
                backoff = _maxBackoffNs;
            }
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void Dropped(Errno err)
    {
        Log.Debugf($"Write failed, dropping point: {err}");
        Interlocked.Increment(ref _droppedCount);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void Retrying(long i, Errno err, long backoff) =>
        Log.Debugf($"Write failed, retrying ({i + 1}/{_retries}) in {new Duration(backoff)}: {err}");

    public GoError? Clone(IContext? ctx, FieldSet fields, CloneInfo info)
    {
        Write(info, MessageType.MessageSentryClone);
        return null;
    }

    public GoError? Execve(IContext? ctx, FieldSet fields, ExecveInfo info)
    {
        Write(info, MessageType.MessageSentryExec);
        return null;
    }

    public GoError? ExitNotifyParent(IContext? ctx, FieldSet fields, ExitNotifyParentInfo info)
    {
        Write(info, MessageType.MessageSentryExitNotifyParent);
        return null;
    }

    public GoError? TaskExit(IContext? ctx, FieldSet fields, TaskExit info)
    {
        Write(info, MessageType.MessageSentryTaskExit);
        return null;
    }

    public GoError? Mmap(IContext? ctx, FieldSet fields, MmapInfo info)
    {
        Write(info, MessageType.MessageSentryMmap);
        return null;
    }

    public GoError? ContainerStart(IContext? ctx, FieldSet fields, Start info)
    {
        Write(info, MessageType.MessageContainerStart);
        return null;
    }

    public GoError? RawSyscall(IContext? ctx, FieldSet fields, PbSyscall info)
    {
        Write(info, MessageType.MessageSyscallRaw);
        return null;
    }

    public GoError? Syscall(IContext? ctx, FieldSet fields, ContextData? ctxData, MessageType msgType, IMessage msg)
    {
        Write(msg, msgType);
        return null;
    }
}
