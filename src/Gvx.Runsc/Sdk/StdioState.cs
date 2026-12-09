// The stateify code of pkg/gvx (gvx_state_autogen.go) and the restore
// bridge of state_bridge.go: the guest stdio devices and descriptions, the
// stdin pump, the network namespace stack creator, and the chunk memory of
// mapped files convert to the state model and back through the external
// model hooks of the Sentry. A restore binds the host streams of the new
// process (RestoreStdio) and collects the restored pumps so Run can start
// them and the terminals.

using Gvx.Sentry.Kernel;
using Gvx.Sentry.StateModel;
using Gvx.State;
using M = Gvx.Sentry.StateModel.Gvx;
using MV = Gvx.Sentry.StateModel.Sentry.Vfs;
using PgallocMemoryFile = Gvx.Sentry.Pgalloc.MemoryFile;

namespace Gvx.Sdk;

/// <summary>The host standard streams that a restore binds (Go: RestoreStdio).</summary>
internal sealed record RestoreStdio(Stream? Stdin, Stream? Stdout, Stream? Stderr, bool? RawHost);

/// <summary>The stdin pumps a restore loaded (Go: restoreStdioCollector).</summary>
internal sealed class RestoreStdioCollector
{
    public readonly Lock Mu = new();
    public readonly List<StdinPump> Pumps = [];
    public readonly List<TtyState> Ttys = [];
}

/// <summary>The context keys of a pkg/gvx restore (Go: ctxRestoreStdio and ctxRestoreCollector).</summary>
internal static class RestoreContext
{
    public static readonly object Stdio = new();
    public static readonly object Collector = new();

    public static RestoreStdio? StdioOf(IContext ctx) => ctx.Value(Stdio) as RestoreStdio;

    public static RestoreStdioCollector? CollectorOf(IContext ctx) => ctx.Value(Collector) as RestoreStdioCollector;

    // Go: resolveStdioStreams.
    public static (Stream? Reader, Stream? Writer) Resolve(StdioStreamKind stream, bool sharedOutErr, bool isTTY, RestoreStdio stdio)
    {
        if (isTTY)
        {
            return stream == StdioStreamKind.Stderr
                ? (stdio.Stdin, stdio.Stderr ?? (sharedOutErr ? stdio.Stdout : null))
                : (stdio.Stdin, stdio.Stdout);
        }
        return Resolve(stream, stdio);
    }

    // Go: resolveStdioStreams without a terminal.
    public static (Stream? Reader, Stream? Writer) Resolve(StdioStreamKind stream, RestoreStdio stdio) => stream switch
    {
        StdioStreamKind.Stdin => (stdio.Stdin, null),
        StdioStreamKind.Stdout => (null, stdio.Stdout),
        StdioStreamKind.Stderr => (null, stdio.Stderr),
        _ => (null, null),
    };
}

/// <summary>The model hooks of the savable types of pkg/gvx.</summary>
internal static class GvxStateModel
{
    private static readonly Lazy<bool> s_registered = new(RegisterOnce);

    /// <summary>Chains the pkg/gvx models onto the Sentry's external model hooks once.</summary>
    public static void Register() => _ = s_registered.Value;

    private static bool RegisterOnce()
    {
        Func<ModelSaver, object, object?>? prevModel = StateModelHooks.ExternalModel;
        Func<ModelLoader, object, object?>? prevLive = StateModelHooks.ExternalLive;
        Func<ModelSaver, Gvx.Sentry.Vfs.FileDescriptionImpl, MV.FileDescription?>? prevFD = StateModelHooks.ExternalFileDescription;
        StateModelHooks.ExternalModel = (s, live) => Model(s, live) ?? prevModel?.Invoke(s, live);
        StateModelHooks.ExternalLive = (l, m) => Live(l, m) ?? prevLive?.Invoke(l, m);
        StateModelHooks.ExternalFileDescription = (s, impl) => impl is StdioFD fd ? fd.ToModel(s).vfsfd : prevFD?.Invoke(s, impl);
        return true;
    }

    private static object? Model(ModelSaver s, object live) => live switch
    {
        StdioFD fd => fd.ToModel(s),
        StdioDevice d => d.ToModel(s),
        StdinPump p => p.ToModel(s),
        GuestNetnsCreator c => c.ToModel(s),
        MemoryFileChunks c => c.ToModel(s),
        TtyState t => t.ToModel(s),
        _ => null,
    };

    private static object? Live(ModelLoader l, object m) => m switch
    {
        M.StdioFD fd => StdioFD.Load(l, fd),
        M.StdioDevice d => StdioDevice.Load(l, d),
        M.StdinPump p => StdinPump.Load(l, p),
        M.GuestNetnsCreator c => GuestNetnsCreator.Load(l, c),
        M.MemoryFileChunks c => MemoryFileChunks.Load(l, c),
        M.TtyState t => TtyState.Load(l, t),
        _ => null,
    };
}

internal sealed partial class StdinPump
{
    internal M.StdinPump ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.StdinPump m))
        {
            return m;
        }
        m = s.Add(this, new M.StdinPump());
        m.wq = Wq.ToModel(s);
        lock (_mu)
        {
            m.buf = _buf.Length == 0 ? default : new GoSlice<byte>([.. _buf], _buf.Length);
        }
        return m;
    }

    internal static StdinPump? Load(ModelLoader l, M.StdinPump? m) => l.Obj(m, m =>
    {
        // Go: afterLoad binds the stdin of the restoring process; without
        // one, reads see EOF.
        var p = new StdinPump(RestoreContext.StdioOf(l.Ctx)?.Stdin);
        l.Add(m.wq, p.Wq);
        if (RestoreContext.CollectorOf(l.Ctx) is { } c)
        {
            lock (c.Mu)
            {
                c.Pumps.Add(p);
            }
        }
        return p;
    }, (p, m) =>
    {
        p._buf = m.buf.Span.ToArray();
    });

    /// <summary>Restarts the host reader of a restored pump that a guest waits on (Go: activateRestored).</summary>
    internal void ActivateRestored()
    {
        bool notify = false;
        lock (_mu)
        {
            if (_stopped || Wq.IsEmpty)
            {
                return;
            }
            if (_buf.Length > 0 || _err is not null)
            {
                notify = true;
            }
            else
            {
                StartReadLocked(4096);
            }
        }
        if (notify)
        {
            Wq.Notify(Gvx.Waiter.EventMask.ReadableEvents);
        }
    }
}

internal sealed partial class TtyState
{
    // A restored terminal: Load binds the host streams of the new process.
    private TtyState()
    {
        KTTY = null!;
    }

    internal M.TtyState ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.TtyState m))
        {
            return m;
        }
        m = s.Add(this, new M.TtyState());
        lock (Mu)
        {
            m.termios = Gvx.Sentry.Fsimpl.Devpts.LineDiscipline.TermiosModel(Termios);
            m.winsize = new Gvx.Sentry.StateModel.Abi.Linux.Winsize { Row = Winsize.Row, Col = Winsize.Col, Xpixel = Winsize.Xpixel, Ypixel = Winsize.Ypixel };
            m.fgPgrp = _fgPgrp;
            m.session = _session;
            m.rawHost = _rawHost;
            m.lineBuf = _lineBuf.Count == 0 ? default : new GoSlice<byte>([.. _lineBuf], _lineBuf.Count);
            m.readBuf = _readBuf.Count == 0 ? default : new GoSlice<byte>([.. _readBuf], _readBuf.Count);
            m.pendingEOF = _pendingEOF;
            m.hostEOF = _hostEOF;
            m.stopped = _stopped;
        }
        m.ktty = KTTY.ToModel(s);
        m.wq = Wq.ToModel(s);
        return m;
    }

    internal static TtyState? Load(ModelLoader l, M.TtyState? m) => l.Obj(m, m =>
    {
        var t = new TtyState();
        l.Add(m.wq, t.Wq);
        return t;
    }, (t, m) =>
    {
        t.Termios = Gvx.Sentry.Fsimpl.Devpts.LineDiscipline.TermiosFromModel(m.termios);
        t.Winsize = new Gvx.Abi.Winsize { Row = m.winsize.Row, Col = m.winsize.Col, Xpixel = m.winsize.Xpixel, Ypixel = m.winsize.Ypixel };
        t._fgPgrp = m.fgPgrp;
        t._session = m.session;
        t._rawHost = m.rawHost;
        t._lineBuf.AddRange(m.lineBuf.Span);
        t._readBuf.AddRange(m.readBuf.Span);
        t._pendingEOF = m.pendingEOF;
        t._hostEOF = m.hostEOF;
        t._stopped = m.stopped;
        t.KTTY = TTY.Load(l, m.ktty)!;
        // Go: afterLoad binds the streams of the restoring process.
        if (RestoreContext.StdioOf(l.Ctx) is { } stdio)
        {
            t._in = stdio.Stdin;
            t._out = stdio.Stdout;
            if (stdio.RawHost is { } raw)
            {
                t._rawHost = raw;
            }
            t._hostErr = null;
            t._stopped = false;
        }
        t._hostEOF = t._in is null;
        if (RestoreContext.CollectorOf(l.Ctx) is { } c)
        {
            lock (c.Mu)
            {
                c.Ttys.Add(t);
            }
        }
    });
}

internal sealed partial class StdioDevice
{
    internal M.StdioDevice ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.StdioDevice m))
        {
            return m;
        }
        m = s.Add(this, new M.StdioDevice());
        m.stream = (byte)Stream;
        m.sharedOutErr = SharedOutErr;
        m.tty = Tty?.ToModel(s);
        m.pump = Pump?.ToModel(s);
        return m;
    }

    internal static StdioDevice? Load(ModelLoader l, M.StdioDevice? m) => l.Obj(m, m =>
    {
        var stream = (StdioStreamKind)m.stream;
        TtyState? tty = TtyState.Load(l, m.tty);
        RestoreStdio? stdio = RestoreContext.StdioOf(l.Ctx);
        (Stream? reader, Stream? writer) = stdio is not null ? RestoreContext.Resolve(stream, m.sharedOutErr, tty is not null, stdio) : (null, null);
        // Go: afterLoad shares the terminal's output lock unless stderr
        // writes to another stream.
        Lock? mu = tty is not null && (stream != StdioStreamKind.Stderr || m.sharedOutErr || (stdio is not null && writer == stdio.Stdout)) ? tty.OutMu : null;
        return new StdioDevice(stream, m.sharedOutErr, reader, writer, tty, StdinPump.Load(l, m.pump), mu);
    }, static (_, _) => { });
}

internal sealed partial class StdioFD
{
    internal M.StdioFD ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.StdioFD m))
        {
            return m;
        }
        m = s.Add(this, new M.StdioFD());
        Vfsfd.FillModel(s, m.vfsfd);
        m.stream = (byte)StreamKind;
        m.sharedOutErr = SharedOutErr;
        m.dev = Dev?.ToModel(s);
        m.tty = _tty?.ToModel(s);
        m.pump = _pump?.ToModel(s);
        return m;
    }

    internal static StdioFD? Load(ModelLoader l, M.StdioFD? m) => l.Obj(m, m =>
    {
        var stream = (StdioStreamKind)m.stream;
        StdioDevice? dev = StdioDevice.Load(l, m.dev);
        TtyState? tty = TtyState.Load(l, m.tty);
        Stream? reader, writer;
        Lock mu;
        if (dev is not null)
        {
            (reader, writer, mu) = (dev.Reader, dev.Writer, dev.Mu);
        }
        else
        {
            RestoreStdio? stdio = RestoreContext.StdioOf(l.Ctx);
            (reader, writer) = stdio is not null ? RestoreContext.Resolve(stream, m.sharedOutErr, tty is not null, stdio) : (null, null);
            // Go: afterLoad shares the terminal's output lock unless stderr
            // writes to another stream than the terminal's (the restored
            // terminal writes to the new stdout, or to nothing).
            mu = tty is not null && (stream != StdioStreamKind.Stderr || m.sharedOutErr || writer == stdio?.Stdout) ? tty.OutMu : new Lock();
        }
        var fd = new StdioFD(stream, m.sharedOutErr, dev, reader, writer, tty, StdinPump.Load(l, m.pump), mu);
        l.Add(m.vfsfd, fd.Vfsfd);
        return fd;
    }, (fd, m) => fd.Vfsfd.FromModel(l, m.vfsfd));
}

internal sealed partial class GuestNetnsCreator
{
    internal M.GuestNetnsCreator ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.GuestNetnsCreator m))
        {
            return m;
        }
        m = s.Add(this, new M.GuestNetnsCreator());
        m.k = Kernel is null ? null : (Gvx.Sentry.StateModel.Sentry.Kernel.Kernel?)StateModelHooks.Iface(s, Kernel);
        m.rawSockets = RawSockets;
        m.packetSocketWrite = PacketSocketWrite;
        return m;
    }

    internal static GuestNetnsCreator? Load(ModelLoader l, M.GuestNetnsCreator? m) => l.Obj(m, m =>
        new GuestNetnsCreator(
            m.k is null ? null : (Gvx.Sentry.Kernel.Kernel?)StateModelHooks.Live(l, m.k),
            new Gvx.Netbackend.StackOptions { RawSockets = m.rawSockets, PacketSocketWrite = m.packetSocketWrite }),
        static (_, _) => { });
}

internal sealed partial class MemoryFileChunks
{
    internal M.MemoryFileChunks ToModel(ModelSaver s) =>
        s.TryGet(this, out M.MemoryFileChunks m) ? m : s.Add(this, new M.MemoryFileChunks());

    // Go: afterLoad takes the MemoryFile of the load context.
    internal static MemoryFileChunks? Load(ModelLoader l, M.MemoryFileChunks? m) => l.Obj(m, _ =>
        new MemoryFileChunks(PgallocMemoryFile.MemoryFileFromContext(l.Ctx) ?? throw new StateException("gvx: restore context has no MemoryFile")),
        static (_, _) => { });
}
