// Port of pkg/sentry/state/stateipc/client.go and asyncfileclient_refs.go:
// stateio.AsyncReader and AsyncWriter over an AsyncFileServer.
//
// stateio methods return Errno in the port. Errors that Go returns as text
// (urpc failures, Flipcall shutdown, short completion counts) become an Errno
// plus the Go text in LastError: ESHUTDOWN for a Flipcall shutdown, EIO
// otherwise.

using Gvx.Errors;
using Gvx.Flipcall;
using Gvx.Interop;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.State.Stateio;
using Gvx.Urpc;
using Microsoft.Win32.SafeHandles;
using UrpcClient = Gvx.Urpc.Client;
using UrpcFilePayload = Gvx.Urpc.FilePayload;

namespace Gvx.Sentry.State.Stateipc;

/// <summary>
/// Async I/O through an AsyncFileServer, which may be in another process
/// (Go: AsyncFileClient). The caller holds one reference.
/// </summary>
public sealed class AsyncFileClient
{
    private const short PollIn = 0x1;
    private const short PollHup = 0x10;
    private const short PollRdhup = 0x2000;

    private readonly Lock _filesMu = new();

    // The endpoints to shut down if the server disconnects.
    private readonly HashSet<AsyncReadWriter> _files = new(ReferenceEqualityComparer.Instance);

    private readonly Thread _watchdog;
    private Eventfd _watchdogStop;
    private long _refs = 1;

    internal readonly UrpcClient Uc;

    private AsyncFileClient(UrpcClient uc, Eventfd stop)
    {
        Uc = uc;
        _watchdogStop = stop;
        _watchdog = new Thread(WatchdogMain) { IsBackground = true, Name = "stateipc-watchdog" };
    }

    /// <summary>
    /// Returns a client that talks to a server over uc, with one reference
    /// held by the caller. It owns uc, even when it throws (Go: NewAsyncFileClient).
    /// </summary>
    public static AsyncFileClient New(UrpcClient uc)
    {
        Errno e;
        Eventfd stop;
        try
        {
            e = Eventfd.Create(out stop);
        }
        catch (EventfdException ex)
        {
            uc.Close();
            throw new StateioException($"failed to create watchdog eventfd: {ex.Message}", Errno.EIO);
        }
        if (e != Errno.NOERRNO)
        {
            uc.Close();
            throw new StateioException($"failed to create watchdog eventfd: {e.Message()}", e);
        }
        var c = new AsyncFileClient(uc, stop);
        c._watchdog.Start();
        return c;
    }

    // Shuts down Flipcall endpoints if the urpc socket disconnects.
    private void WatchdogMain()
    {
        Span<PollEvent> events = stackalloc PollEvent[2];
        events[0] = new PollEvent { FD = _watchdogStop.FD, Events = PollIn };
        events[1] = new PollEvent { FD = Uc.Socket.FD(), Events = PollHup | PollRdhup };
        while (true)
        {
            int r = Posix.Poll(events, -1);
            if (r < 0)
            {
                if (r == -(int)Errno.EINTR)
                {
                    continue;
                }
                throw new InvalidOperationException($"stateipc.AsyncFileClient: watchdog got ppoll error: {((Errno)(uint)(-r)).Message()}");
            }
            if (events[0].Revents != 0)
            {
                return;
            }
            if (events[1].Revents != 0)
            {
                Log.Infof($"stateipc.AsyncFileClient: socket disconnected, shutting down file connections");
                lock (_filesMu)
                {
                    foreach (AsyncReadWriter rw in _files)
                    {
                        rw.Ioep.Ep.Shutdown();
                    }
                }
                return;
            }
        }
    }

    /// <summary>Adds a reference.</summary>
    public void IncRef() => Interlocked.Increment(ref _refs);

    /// <summary>Drops a reference; the last one stops the watchdog and closes the urpc client.</summary>
    public void DecRef()
    {
        long n = Interlocked.Decrement(ref _refs);
        if (n > 0)
        {
            return;
        }
        if (n < 0)
        {
            throw new InvalidOperationException("Decrementing non-positive ref count");
        }
        // Each reader or writer holds a reference, so none needs shutting down.
        Errno e = _watchdogStop.Notify();
        if (e != Errno.NOERRNO)
        {
            // The watchdog still stops, with a spurious disconnect message,
            // after the urpc client closes below.
            Log.Warningf($"stateipc.AsyncFileClient: failed to stop watchdog: {e.Message()}");
        }
        else
        {
            _watchdog.Join();
        }
        _watchdogStop.Close();
        Uc.Close();
    }

    /// <summary>Opens path for reading; the reader holds a client reference (Go: OpenRead).</summary>
    public IAsyncReader OpenRead(string path) => Open(path, Stateipc.OpenModeRead);

    /// <summary>Opens path for writing; the writer holds a client reference (Go: OpenWrite).</summary>
    public IAsyncWriter OpenWrite(string path) => Open(path, Stateipc.OpenModeWrite);

    private AsyncReadWriter Open(string path, long mode)
    {
        lock (_filesMu)
        {
            var req = new OpenRequest { Path = path, Mode = mode };
            var resp = new OpenResponse();
            Call("AsyncFileServer.Open", req, ref resp, StateipcJson.Default.OpenRequest, StateipcJson.Default.OpenResponse);
            SafeFileHandle[] files = resp.Files ?? [];
            if (files.Length != 1)
            {
                new UrpcFilePayload { Files = files }.Close();
                throw new StateioException($"got {files.Length} file descriptors, expected 1", Errno.EIO);
            }
            // The packet window file is not needed once it is mapped.
            using SafeFileHandle pw = files[0];
            var rw = new AsyncReadWriter(this, resp.MaxIOBytes, resp.MaxRanges, resp.MaxParallel, resp.Handle, mode == Stateipc.OpenModeRead);
            if (rw.Ioep.Ep.Init(EndpointSide.ClientSide, new PacketWindowDescriptor((int)pw.DangerousGetHandle(), resp.PacketWindowOffset, resp.PacketWindowLength)) is { } err)
            {
                rw.CloseWithoutEndpoint();
                throw new StateioException($"failed to initialize client flipcall endpoint: {err.Message}", Errno.EIO);
            }
            rw.StartConnector();
            _files.Add(rw);
            IncRef();
            return rw;
        }
    }

    internal void Call<TArg, TResult>(string method, TArg arg, ref TResult result, System.Text.Json.Serialization.Metadata.JsonTypeInfo<TArg> ai, System.Text.Json.Serialization.Metadata.JsonTypeInfo<TResult> ri)
    {
        try
        {
            Uc.Call(method, arg, ref result, ai, ri);
        }
        catch (UrpcException e)
        {
            throw new StateioException(e.Message, e.Errno == Errno.NOERRNO ? Errno.EIO : e.Errno);
        }
    }

    internal void Forget(AsyncReadWriter rw)
    {
        lock (_filesMu)
        {
            _files.Remove(rw);
        }
    }
}

/// <summary>
/// A reader or writer of one server file (Go: asyncReadWriter). It acts as
/// either an AsyncReader or an AsyncWriter, never both.
/// </summary>
internal sealed class AsyncReadWriter : IAsyncReader, IAsyncWriter
{
    private readonly AsyncFileClient _client;
    private readonly uint _maxIOBytes;
    private readonly uint _maxRanges;
    private readonly uint _maxParallel;
    private readonly uint _handle;
    private readonly bool _isReader;

    // The number of submissions the next Wait sends.
    private uint _numSubmissions;

    internal readonly IOEndpoint Ioep = new();

    private readonly Lock _connectMu = new();
    private bool _connected;
    private Errno _connectErr;
    private Thread? _connector;

    private ulong _reserve;

    /// <summary>Go's text for the last error a method returned.</summary>
    public string? LastError { get; private set; }

    internal AsyncReadWriter(AsyncFileClient client, uint maxIOBytes, uint maxRanges, uint maxParallel, uint handle, bool isReader)
    {
        _client = client;
        _maxIOBytes = maxIOBytes;
        _maxRanges = maxRanges;
        _maxParallel = maxParallel;
        _handle = handle;
        _isReader = isReader;
    }

    internal void StartConnector()
    {
        _connector = new Thread(() => EnsureConnected()) { IsBackground = true, Name = "stateipc-connect" };
        _connector.Start();
    }

    public Errno Close()
    {
        Errno err = CloseWithoutEndpoint();
        Ioep.Ep.Shutdown();
        _connector?.Join();
        _client.Forget(this);
        Ioep.Destroy();
        _client.DecRef();
        return err;
    }

    internal Errno CloseWithoutEndpoint()
    {
        var resp = new CloseResponse();
        try
        {
            _client.Call("AsyncFileServer.Close", new CloseRequest { Handle = _handle }, ref resp, StateipcJson.Default.CloseRequest, StateipcJson.Default.CloseResponse);
            return Errno.NOERRNO;
        }
        catch (StateioException e)
        {
            LastError = e.Message;
            return e.Errno;
        }
    }

    private Errno EnsureConnected()
    {
        lock (_connectMu)
        {
            if (!_connected)
            {
                _connected = true;
                if (Ioep.Ep.Connect() is { } err)
                {
                    _connectErr = FlipcallErrno(err);
                    LastError = err.Message;
                }
                if (_isReader)
                {
                    Ioep.ResetForReadSubmissions();
                }
                else
                {
                    Ioep.ResetForWriteSubmissions();
                }
            }
            return _connectErr;
        }
    }

    private static Errno FlipcallErrno(GoError err) => err is ShutdownError ? Errno.ESHUTDOWN : Errno.EIO;

    public ulong MaxReadBytes() => _maxIOBytes;

    public ulong MaxWriteBytes() => _maxIOBytes;

    public int MaxRanges() => (int)_maxRanges;

    public int MaxParallel() => (int)_maxParallel;

    public bool NeedRegisterDestinationFD() => true;

    public bool NeedRegisterSourceFD() => true;

    public Errno RegisterDestinationFD(int fd, ulong size, ClientFileRangeSetting[]? settings, out object? df) =>
        RegisterClientFD(fd, size, settings, out df);

    public Errno RegisterSourceFD(int fd, ulong size, ClientFileRangeSetting[]? settings, out object? sf) =>
        RegisterClientFD(fd, size, settings, out sf);

    private Errno RegisterClientFD(int fd, ulong size, ClientFileRangeSetting[]? settings, out object? handle)
    {
        handle = null;
        int dupFD = Posix.Dup(fd);
        if (dupFD < 0)
        {
            var e = (Errno)(uint)(-dupFD);
            LastError = $"failed to dup registered FD: {e.Message()}";
            return e;
        }
        var req = new RegisterClientFileRequest
        {
            Handle = _handle,
            Files = [new SafeFileHandle(dupFD, ownsHandle: true)],
            Size = size,
            Writable = _isReader,
            Settings = settings,
        };
        try
        {
            var resp = new RegisterClientFileResponse();
            _client.Call("AsyncFileServer.RegisterClientFile", req, ref resp, StateipcJson.Default.RegisterClientFileRequest, StateipcJson.Default.RegisterClientFileResponse);
            handle = new ClientFileHandle(resp.Handle);
            return Errno.NOERRNO;
        }
        catch (StateioException e)
        {
            LastError = e.Message;
            return e.Errno;
        }
        finally
        {
            req.Close();
        }
    }

    public void AddRead(int id, long off, object? dstFile, FileRange dstFR, Iovec dstMap)
    {
        if (EnsureConnected() != Errno.NOERRNO)
        {
            return;
        }
        Ioep.WriteReadSubmissionHeader((uint)id, off, ((ClientFileHandle)dstFile!).Handle, 1);
        Ioep.WriteFileRanges(new ReadOnlySpan<FileRange>(in dstFR));
        _numSubmissions++;
    }

    public void AddReadv(int id, long off, ulong total, object? dstFile, FileRange[]? dstFRs, Iovec[] dstMaps)
    {
        if (EnsureConnected() != Errno.NOERRNO)
        {
            return;
        }
        uint numRanges = (uint)(dstFRs?.Length ?? 0);
        Ioep.WriteReadSubmissionHeader((uint)id, off, ((ClientFileHandle)dstFile!).Handle, numRanges);
        Ioep.WriteFileRanges(dstFRs);
        _numSubmissions++;
    }

    public void AddWrite(int id, object? srcFile, FileRange srcFR, Iovec srcMap)
    {
        if (EnsureConnected() != Errno.NOERRNO)
        {
            return;
        }
        Ioep.WriteWriteSubmissionHeader((uint)id, ((ClientFileHandle)srcFile!).Handle, 1);
        Ioep.WriteFileRanges(new ReadOnlySpan<FileRange>(in srcFR));
        _numSubmissions++;
    }

    public void AddWritev(int id, ulong total, object? srcFile, FileRange[]? srcFRs, Iovec[] srcMaps)
    {
        if (EnsureConnected() != Errno.NOERRNO)
        {
            return;
        }
        uint numRanges = (uint)(srcFRs?.Length ?? 0);
        Ioep.WriteWriteSubmissionHeader((uint)id, ((ClientFileHandle)srcFile!).Handle, numRanges);
        Ioep.WriteFileRanges(srcFRs);
        _numSubmissions++;
    }

    public Errno Wait(List<Completion> cs, int minCompletions)
    {
        Errno err = EnsureConnected();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        uint minCompletions32 = (uint)Math.Max(minCompletions, 0);
        if (_isReader)
        {
            Ioep.WriteReadRequestHeader(minCompletions32);
        }
        else
        {
            Ioep.WriteWriteRequestHeader(minCompletions32, 0, _reserve);
            _reserve = 0;
        }
        if (Ioep.Ep.SendRecv(_numSubmissions, out uint numCompletions) is { } ferr)
        {
            LastError = ferr.Message;
            return FlipcallErrno(ferr);
        }
        Ioep.ResetForCompletions();
        int respErrno = Ioep.ResponseErrno;
        for (uint i = 0; i < numCompletions; i++)
        {
            Ioep.ScanCompletion(out uint id, out uint n, out int errno);
            Errno ce = Stateipc.IOErrorFromErrno(errno);
            if (ce == Stateipc.ErrUnknownErrno)
            {
                LastError = Stateipc.UnknownErrnoMessage("completion", errno);
            }
            cs.Add(new Completion((int)id, n, ce));
        }
        _numSubmissions = 0;
        if (_isReader)
        {
            Ioep.ResetForReadSubmissions();
        }
        else
        {
            Ioep.ResetForWriteSubmissions();
        }
        if (respErrno != 0)
        {
            Errno re = Stateipc.IOErrorFromErrno(respErrno);
            if (re == Stateipc.ErrUnknownErrno)
            {
                LastError = Stateipc.UnknownErrnoMessage("I/O response", respErrno);
            }
            return re;
        }
        if (numCompletions < minCompletions32)
        {
            LastError = $"server returned {numCompletions} completions (want {minCompletions32})";
            return Errno.EIO;
        }
        return Errno.NOERRNO;
    }

    public void Reserve(ulong n) => _reserve = n;

    public Errno Finalize()
    {
        Errno err = EnsureConnected();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Ioep.WriteWriteRequestHeader(0, 1, 0);
        if (Ioep.Ep.SendRecv(0, out _) is { } ferr)
        {
            LastError = ferr.Message;
            return FlipcallErrno(ferr);
        }
        int errno = Ioep.ResponseErrno;
        Errno re = Stateipc.IOErrorFromErrno(errno);
        if (re == Stateipc.ErrUnknownErrno)
        {
            LastError = Stateipc.UnknownErrnoMessage("finalize response", errno);
        }
        return re;
    }
}

/// <summary>A registered client file (Go: clientFileHandle).</summary>
internal sealed record ClientFileHandle(uint Handle);
