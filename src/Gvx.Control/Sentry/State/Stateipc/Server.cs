// Port of pkg/sentry/state/stateipc/server.go and the
// destinationFileAtomicPtrMap and sourceFileAtomicPtrMap instantiations:
// a urpc handler that serves files to a stateipc client.
//
// Client file handles are assigned in order and never released, so the
// handle maps are copy-on-write arrays indexed by handle, which is what the
// identity hasher makes of Go's AtomicPtrMap.

using System.Numerics;
using Gvx.Errors;
using Gvx.Flipcall;
using Gvx.Interop;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.State.Stateio;
using Gvx.Urpc;
using Microsoft.Win32.SafeHandles;
using UrpcFilePayload = Gvx.Urpc.FilePayload;
using UrpcServer = Gvx.Urpc.Server;

namespace Gvx.Sentry.State.Stateipc;

/// <summary>Implementation details of an AsyncFileServer (Go: AsyncFileServerImpl).</summary>
public interface IAsyncFileServerImpl
{
    /// <summary>Runs when the server stops.</summary>
    void Destroy();

    /// <summary>Opens a file for reading. Throw to fail with a message.</summary>
    IAsyncReader OpenRead(string path);

    /// <summary>Opens a file for writing. Throw to fail with a message.</summary>
    IAsyncWriter OpenWrite(string path);
}

/// <summary>A urpc handler that serves files to a stateipc client (Go: AsyncFileServer).</summary>
public sealed class AsyncFileServer : IStopper
{
    private const int ProtRead = 1;
    private const int ProtWrite = 2;
    private const int MapShared = 1;
    private const int MadvHugepage = 14;
    private const int MadvNohugepage = 15;

    internal readonly Lock FilesMu = new();
    private readonly Dictionary<uint, OpenFile> _files = [];
    private uint _nextFileHandle;
    private readonly PacketWindowAllocator _pwa = new();
    private readonly IAsyncFileServerImpl _impl;

    private AsyncFileServer(IAsyncFileServerImpl impl) => _impl = impl;

    /// <summary>Returns a new server (Go: NewAsyncFileServer).</summary>
    public static AsyncFileServer New(IAsyncFileServerImpl impl)
    {
        var s = new AsyncFileServer(impl);
        if (s._pwa.Init() is { } err)
        {
            throw new StateioException($"failed to initialize flipcall packet window allocator: {err.Message}", Errno.EIO);
        }
        return s;
    }

    /// <summary>
    /// Registers the RPC methods AsyncFileServer.Open, Close, and
    /// RegisterClientFile, and Stop as a stopper (Go: urpc.Server.Register).
    /// </summary>
    public void RegisterOn(UrpcServer srv)
    {
        StateipcJson j = StateipcJson.Default;
        srv.Register("AsyncFileServer.Open", (OpenRequest r) => Open(r), j.OpenRequest, j.OpenResponse, () => new OpenRequest());
        srv.Register("AsyncFileServer.Close", (CloseRequest r) => Close(r), j.CloseRequest, j.CloseResponse, () => new CloseRequest());
        srv.Register("AsyncFileServer.RegisterClientFile", (RegisterClientFileRequest r) => RegisterClientFile(r), j.RegisterClientFileRequest, j.RegisterClientFileResponse, () => new RegisterClientFileRequest());
        srv.AddStopper(this);
    }

    /// <summary>Closes all files and destroys the implementation (Go: Stop).</summary>
    public void Stop()
    {
        _pwa.Destroy();
        OpenFile[] files;
        lock (FilesMu)
        {
            files = [.. _files.Values];
            foreach (OpenFile f in files)
            {
                if (!f.Destroyed)
                {
                    f.Ioep.Ep.Shutdown();
                }
            }
        }
        foreach (OpenFile f in files)
        {
            f.WaitDone();
        }
        _impl.Destroy();
    }

    /// <summary>Opens a file (Go: Open). Throws with Go's error text.</summary>
    public OpenResponse Open(OpenRequest req)
    {
        var resp = new OpenResponse();
        using var cu = new Cleanup();
        OpenFile f;
        switch (req.Mode)
        {
            case Stateipc.OpenModeRead:
            {
                IAsyncReader ar = _impl.OpenRead(req.Path);
                cu.Add(() => ar.Close());
                f = new ReadFile(this, req.Path, ar);
                break;
            }
            case Stateipc.OpenModeWrite:
            {
                IAsyncWriter aw = _impl.OpenWrite(req.Path);
                cu.Add(() => aw.Close());
                f = new WriteFile(this, req.Path, aw);
                break;
            }
            default:
                throw new StateioException($"unknown open mode {req.Mode}", Errno.EINVAL);
        }
        resp.MaxIOBytes = f.MaxIOBytes;
        resp.MaxRanges = f.MaxRanges;
        resp.MaxParallel = f.MaxParallel;

        // Initialize the Flipcall connection.
        long len = Flipcall.Flipcall.PacketWindowLengthForDataCap(Stateipc.GetDataSize(f.MaxRanges, f.MaxParallel, req.Mode));
        if (_pwa.Allocate(len, out PacketWindowDescriptor pwd) is { } aerr)
        {
            throw new StateioException($"failed to allocate flipcall packet window: {aerr.Message}", Errno.EIO);
        }
        resp.PacketWindowOffset = pwd.Offset;
        resp.PacketWindowLength = pwd.Length;
        int dupFD = Posix.Dup(pwd.FD);
        if (dupFD < 0)
        {
            throw new StateioException($"failed to dup flipcall packet window FD: {((Errno)(uint)(-dupFD)).Message()}", (Errno)(uint)(-dupFD));
        }
        resp.Files = [new SafeFileHandle(dupFD, ownsHandle: true)];
        cu.Add(() => resp.Files[0].Dispose());
        if (f.Ioep.Ep.Init(EndpointSide.ServerSide, pwd) is { } ierr)
        {
            throw new StateioException($"failed to initialize server flipcall endpoint: {ierr.Message}", Errno.EIO);
        }
        cu.Add(f.Ioep.Destroy);

        // Register a server file handle.
        uint handle;
        lock (FilesMu)
        {
            handle = _nextFileHandle++;
            if (_files.ContainsKey(handle))
            {
                // Only possible after wraparound, which normal operation does not reach.
                Log.Warningf($"stateipc.AsyncFileServer({f.Path}): server file handle reuse at handle {handle}");
                throw new StateioException("all server file handles in use", Errno.EBUSY);
            }
            _files[handle] = f;
            resp.Handle = handle;
            f.StartRunning();
        }
        f.StartServing(handle);
        cu.Release();
        return resp;
    }

    /// <summary>Closes an open file and returns its reader or writer's Close error (Go: Close).</summary>
    public CloseResponse Close(CloseRequest req)
    {
        OpenFile? f;
        lock (FilesMu)
        {
            if (!_files.Remove(req.Handle, out f))
            {
                throw new StateioException($"invalid file handle: {req.Handle}", Errno.EINVAL);
            }
            if (!f.Destroyed)
            {
                f.Ioep.Ep.Shutdown();
            }
        }
        f.WaitDone();
        if (f.CloseErr != Errno.NOERRNO)
        {
            throw new StateioException(f.CloseErr.Message(), f.CloseErr);
        }
        return new CloseResponse();
    }

    /// <summary>
    /// Registers a client memory-mappable file as the destination of reads
    /// from, or the source of writes to, the server file with the given
    /// handle (Go: RegisterClientFile).
    /// </summary>
    public RegisterClientFileResponse RegisterClientFile(RegisterClientFileRequest req)
    {
        SafeFileHandle[] files = req.Files ?? [];
        if (files.Length != 1)
        {
            new UrpcFilePayload { Files = files }.Close();
            throw new StateioException($"got {files.Length} file descriptors, expected 1", Errno.EINVAL);
        }
        // The file is not needed after mapping and registration.
        using SafeFileHandle file = files[0];
        int fd = (int)file.DangerousGetHandle();

        HostSlice mapping = default;
        using var cu = new Cleanup();
        if (req.Size > 0)
        {
            int prot = ProtRead | (req.Writable ? ProtWrite : 0);
            long m = Posix.Mmap(0, req.Size, prot, MapShared, fd, 0);
            if (m < 0 && m > -4096)
            {
                throw new StateioException($"failed to map file: {((Errno)(uint)(-m)).Message()}", (Errno)(uint)(-m));
            }
            mapping = new HostSlice((nint)m, req.Size);
            HostSlice mm = mapping;
            cu.Add(() => Posix.Munmap(mm.Addr, mm.Len));
            foreach (ClientFileRangeSetting setting in req.Settings ?? [])
            {
                if (!IsValidFileRange(setting.FileRange, mapping.Len))
                {
                    throw new StateioException($"invalid FileRange: {FormatRange(setting.FileRange)}", Errno.EINVAL);
                }
                int advice = setting.Property switch
                {
                    ClientFileRangeProperty.PropertyHugepage => MadvHugepage,
                    ClientFileRangeProperty.PropertyNoHugepage => MadvNohugepage,
                    _ => throw new StateioException($"invalid property: {(long)setting.Property}", Errno.EINVAL),
                };
                int r = Posix.Madvise(mapping.Addr + (nint)setting.FileRange.Start, setting.FileRange.Length(), advice);
                if (r < 0)
                {
                    // Log the failure but continue.
                    string perf = advice == MadvHugepage ? "PERF: " : "";
                    Log.Warningf($"{perf}stateipc.FileServer: madvise failed: {((Errno)(uint)(-r)).Message()}");
                }
            }
        }
        else if (req.Settings is { Length: > 0 })
        {
            throw new StateioException($"invalid FileRange given size=0: {FormatRange(req.Settings[0].FileRange)}", Errno.EINVAL);
        }

        lock (FilesMu)
        {
            if (!_files.TryGetValue(req.Handle, out OpenFile? f))
            {
                throw new StateioException($"invalid server file handle: {req.Handle}", Errno.EINVAL);
            }
            uint handle = f.RegisterClientFD(req, fd, mapping);
            cu.Release();
            return new RegisterClientFileResponse { Handle = handle };
        }
    }

    internal static bool IsValidFileRange(FileRange fr, ulong mapLen) => fr.WellFormed() && fr.Length() > 0 && fr.End <= mapLen;

    // fmt %v of memmap.FileRange: "[start, end)" in hex.
    internal static string FormatRange(FileRange fr) => $"[0x{fr.Start:x}, 0x{fr.End:x})";
}

/// <summary>A host mapping: address and length.</summary>
internal readonly record struct HostSlice(nint Addr, ulong Len)
{
    public bool IsNull => Addr == 0;

    public Iovec Iovec(FileRange fr) => new() { Base = Addr + (nint)fr.Start, Len = fr.Length() };

    public void Unmap()
    {
        if (Addr != 0)
        {
            Posix.Munmap(Addr, Len);
        }
    }
}

/// <summary>A registered client file and its mapping (Go: destinationFile and sourceFile).</summary>
internal sealed class ClientFile(object? file, HostSlice mapping)
{
    public readonly object? File = file;
    public readonly HostSlice Mapping = mapping;

    public void Destroy() => Mapping.Unmap();
}

/// <summary>
/// A map from sequentially assigned handles to registered files with
/// lock-free loads (Go: destinationFileAtomicPtrMap with the identity hasher).
/// </summary>
internal sealed class HandleTable
{
    private readonly Lock _mu = new();
    private ClientFile?[] _slots = new ClientFile?[8];

    public ClientFile? Load(uint h)
    {
        ClientFile?[] s = Volatile.Read(ref _slots);
        return h < (uint)s.Length ? Volatile.Read(ref s[h]) : null;
    }

    /// <summary>Stores v at h if h is empty; returns the previous value otherwise.</summary>
    public ClientFile? StoreIfEmpty(uint h, ClientFile v)
    {
        lock (_mu)
        {
            ClientFile?[] s = _slots;
            if (h >= (uint)s.Length)
            {
                var grown = new ClientFile?[Math.Max(s.Length * 2, (int)h + 1)];
                s.CopyTo(grown, 0);
                Volatile.Write(ref _slots, grown);
                s = grown;
            }
            if (s[h] is { } old)
            {
                return old;
            }
            Volatile.Write(ref s[h], v);
            return null;
        }
    }

    public IEnumerable<ClientFile> All() => Volatile.Read(ref _slots).Where(f => f is not null)!;
}

/// <summary>The slices passed to AddReadv or AddWritev (Go: asyncIOSlices).</summary>
internal struct AsyncIOSlices
{
    public FileRange[]? Frs;
    public Iovec[]? Iovecs;
}

/// <summary>An opened server file (Go: openFile, readFile, writeFile).</summary>
internal abstract class OpenFile
{
    public readonly AsyncFileServer Server;
    public readonly string Path;
    public readonly uint MaxIOBytes;
    public readonly uint MaxRanges;
    public readonly uint MaxParallel;

    // Set once Ioep.Destroy has run; protected by Server.FilesMu.
    public bool Destroyed;

    public Errno CloseErr;

    public readonly IOEndpoint Ioep = new();

    // In-use request IDs; exclusive to the serving thread.
    protected readonly ulong[] Ids;

    // The slices each in-use ID uses, and a stack of reusable ones.
    protected readonly AsyncIOSlices[] SlicesUsed;
    private readonly Dictionary<uint, Stack<AsyncIOSlices>> _slicesUnused = [];

    protected readonly HandleTable ClientFiles = new();
    protected uint NextClientFileHandle;

    // Reused completion list; exclusive to the serving thread.
    protected readonly List<Completion> Cs = [];

    private readonly ManualResetEventSlim _done = new(true);

    protected OpenFile(AsyncFileServer server, string path, ulong maxIOBytes, int maxRanges, int maxParallel)
    {
        Server = server;
        Path = path;
        MaxIOBytes = (uint)Math.Min(maxIOBytes, uint.MaxValue);
        MaxRanges = (uint)Math.Min(maxRanges, (int)Stateipc.MaxMaxRanges);
        MaxParallel = (uint)Math.Min(maxParallel, (int)Stateipc.MaxMaxParallel);
        SlicesUsed = new AsyncIOSlices[MaxParallel];
        Ids = new ulong[(MaxParallel + 63) / 64];
    }

    public void StartRunning() => _done.Reset();

    public void WaitDone() => _done.Wait();

    protected void MarkDone() => _done.Set();

    public abstract void StartServing(uint handle);

    public abstract uint RegisterClientFD(RegisterClientFileRequest req, int fd, HostSlice mapping);

    // idsSet.
    protected void SetId(uint id) => Ids[id / 64] |= 1UL << (int)(id % 64);

    protected void ClearId(uint id) => Ids[id / 64] &= ~(1UL << (int)(id % 64));

    protected bool IsSet(uint id) => (Ids[id / 64] & (1UL << (int)(id % 64))) != 0;

    internal uint CountIds()
    {
        uint total = 0;
        foreach (ulong w in Ids)
        {
            total += (uint)BitOperations.PopCount(w);
        }
        return total;
    }

    protected AsyncIOSlices GetSlices(uint numRanges)
    {
        // Go reslices pooled arrays of capacity MaxRanges. The stateio
        // interfaces take exact-length arrays, so the port pools per length.
        if (_slicesUnused.TryGetValue(numRanges, out Stack<AsyncIOSlices>? st) && st.TryPop(out AsyncIOSlices s))
        {
            return s;
        }
        return new AsyncIOSlices { Frs = new FileRange[numRanges], Iovecs = new Iovec[numRanges] };
    }

    protected void PutSlices(AsyncIOSlices slices)
    {
        if (slices.Frs is not null)
        {
            uint n = (uint)slices.Frs.Length;
            if (!_slicesUnused.TryGetValue(n, out Stack<AsyncIOSlices>? st))
            {
                st = new Stack<AsyncIOSlices>();
                _slicesUnused[n] = st;
            }
            st.Push(slices);
        }
    }

    protected static void AppendErrnoCompletion(List<Completion> cs, uint id, Errno errno) => cs.Add(new Completion((int)id, 0, errno));

    protected void Finish(Func<Errno> close)
    {
        CloseErr = close();
        lock (Server.FilesMu)
        {
            Ioep.Destroy();
            Destroyed = true;
        }
        // Allow AsyncFileServer.Close to return.
        MarkDone();
        foreach (ClientFile f in ClientFiles.All())
        {
            f.Destroy();
        }
    }

    protected uint Register(object? file, HostSlice mapping, string kind)
    {
        uint handle = NextClientFileHandle++;
        if (ClientFiles.StoreIfEmpty(handle, new ClientFile(file, mapping)) is not null)
        {
            // Only possible after wraparound.
            Log.Warningf($"stateipc.{Kind}({Path}): {kind} file handle reuse at handle {handle}");
            throw new StateioException($"all {kind} file handles in use", Errno.EBUSY);
        }
        return handle;
    }

    protected abstract string Kind { get; }

    // Validates one submission's ranges and builds its iovecs. Returns false
    // after appending an EINVAL completion.
    protected bool CheckRanges(List<Completion> cs, uint id, ClientFile cf, uint handle, uint numRanges, string dir, out FileRange single, out AsyncIOSlices slices, out ulong total)
    {
        single = default;
        slices = default;
        total = 0;
        if (numRanges == 1)
        {
            Span<FileRange> one = stackalloc FileRange[1];
            Ioep.ScanFileRanges(1, one);
            FileRange fr = one[0];
            if (!AsyncFileServer.IsValidFileRange(fr, cf.Mapping.Len))
            {
                Log.Warningf($"stateipc.{Kind}({Path}): invalid {dir} file range {AsyncFileServer.FormatRange(fr)} for {dir} handle {handle}, file size {cf.Mapping.Len}");
                AppendErrnoCompletion(cs, id, Errno.EINVAL);
                return false;
            }
            if (fr.Length() > MaxIOBytes)
            {
                Log.Warningf($"stateipc.{Kind}({Path}): oversize {Op} ({fr.Length()} bytes) after {dir} file range {AsyncFileServer.FormatRange(fr)}");
                AppendErrnoCompletion(cs, id, Errno.EINVAL);
                return false;
            }
            single = fr;
            total = fr.Length();
            return true;
        }
        slices = GetSlices(numRanges);
        Ioep.ScanFileRanges(numRanges, slices.Frs);
        for (int i = 0; i < slices.Frs!.Length; i++)
        {
            FileRange fr = slices.Frs[i];
            if (!AsyncFileServer.IsValidFileRange(fr, cf.Mapping.Len))
            {
                Log.Warningf($"stateipc.{Kind}({Path}): invalid {dir} file range {AsyncFileServer.FormatRange(fr)} for {dir} file size {cf.Mapping.Len}");
                PutSlices(slices);
                AppendErrnoCompletion(cs, id, Errno.EINVAL);
                return false;
            }
            ulong newTotal = total + fr.Length();
            if (newTotal > MaxIOBytes || newTotal < total)
            {
                Log.Warningf($"stateipc.{Kind}({Path}): oversize {Op} ({newTotal} bytes or overflow) after {dir} file range {AsyncFileServer.FormatRange(fr)}");
                PutSlices(slices);
                AppendErrnoCompletion(cs, id, Errno.EINVAL);
                return false;
            }
            total = newTotal;
            slices.Iovecs![i] = cf.Mapping.Iovec(fr);
        }
        return true;
    }

    protected abstract string Op { get; }

    // Checks the ID, client file handle, and range count of a submission.
    protected bool CheckSubmission(List<Completion> cs, uint id, uint handle, uint numRanges, string dir, out ClientFile? cf)
    {
        cf = null;
        if (id >= MaxParallel)
        {
            Log.Warningf($"stateipc.{Kind}({Path}): invalid ID {id}");
            AppendErrnoCompletion(cs, id, Errno.EINVAL);
            return false;
        }
        if (IsSet(id))
        {
            Log.Warningf($"stateipc.{Kind}({Path}): reuse of inflight ID {id}");
            AppendErrnoCompletion(cs, id, Errno.EINVAL);
            return false;
        }
        cf = ClientFiles.Load(handle);
        if (cf is null)
        {
            Log.Warningf($"stateipc.{Kind}({Path}): invalid {dir} file handle {handle}");
            AppendErrnoCompletion(cs, id, Errno.EINVAL);
            return false;
        }
        if (numRanges == 0 || numRanges > MaxRanges)
        {
            Log.Warningf($"stateipc.{Kind}({Path}): invalid NumRanges {numRanges} (max {MaxRanges})");
            AppendErrnoCompletion(cs, id, Errno.EINVAL);
            return false;
        }
        return true;
    }

    // Writes the completions of a Wait into the response and frees their IDs.
    protected uint Respond(Errno waitErr)
    {
        uint numCompletions = (uint)Cs.Count;
        Ioep.ResetForCompletions();
        Ioep.ResponseErrno = Stateipc.IOErrnoFromError(waitErr, "wait");
        foreach (Completion c in Cs)
        {
            Ioep.WriteCompletion((uint)c.ID, (uint)c.N, Stateipc.IOErrnoFromError(c.Err, Op));
            ClearId((uint)c.ID);
            PutSlices(SlicesUsed[c.ID]);
        }
        return numCompletions;
    }
}

/// <summary>A server file opened for reading (Go: readFile).</summary>
internal sealed class ReadFile(AsyncFileServer server, string path, IAsyncReader ar)
    : OpenFile(server, path, ar.MaxReadBytes(), ar.MaxRanges(), ar.MaxParallel())
{
    protected override string Kind => "readFile";

    protected override string Op => "read";

    public override void StartServing(uint handle)
    {
        if (Log.IsLogging(LogLevel.Debug))
        {
            Log.Debugf($"stateipc.readFile({Path}): opened with handle {handle}");
        }
        new Thread(ReaderMain) { IsBackground = true, Name = "stateipc-reader" }.Start();
    }

    private void ReaderMain()
    {
        try
        {
            GoError? recvErr = Ioep.Ep.RecvFirst(out uint numSubmissions);
            uint numCompletions;
            while (recvErr is null)
            {
                if (numSubmissions > MaxParallel)
                {
                    Log.Warningf($"stateipc.readFile({Path}): got {numSubmissions} submissions (max {MaxParallel})");
                    Ioep.Ep.Shutdown();
                    return;
                }
                Ioep.ResetForReadSubmissions();
                for (uint i = 0; i < numSubmissions; i++)
                {
                    HandleReadSubmission();
                }
                int minCompletions = Math.Max((int)Ioep.ReadMinCompletions - Cs.Count, 0);
                Errno err = ar.Wait(Cs, minCompletions);
                numCompletions = Respond(err);
                Cs.Clear();
                if (err != Errno.NOERRNO)
                {
                    Log.Warningf($"stateipc.readFile({Path}): AsyncReader.Wait error: {err.Message()}");
                    Ioep.Ep.SendLast(numCompletions);
                    return;
                }
                recvErr = Ioep.Ep.SendRecv(numCompletions, out numSubmissions);
            }
            // AsyncFileServer.Close shuts down the endpoint; do not log that.
            if (recvErr is not ShutdownError)
            {
                Log.Warningf($"stateipc.readFile({Path}): receive error: {recvErr.Message}");
            }
        }
        finally
        {
            Finish(ar.Close);
        }
    }

    private void HandleReadSubmission()
    {
        Ioep.ScanReadSubmissionHeader(out uint id, out long offset, out uint dfh, out uint numRanges);
        if (!CheckSubmission(Cs, id, dfh, numRanges, "destination", out ClientFile? df))
        {
            return;
        }
        if (!CheckRanges(Cs, id, df!, dfh, numRanges, "destination", out FileRange single, out AsyncIOSlices slices, out ulong total))
        {
            return;
        }
        if (numRanges == 1)
        {
            ar.AddRead((int)id, offset, df!.File, single, df.Mapping.Iovec(single));
            SetId(id);
            SlicesUsed[id] = default;
            return;
        }
        ar.AddReadv((int)id, offset, total, df!.File, slices.Frs, slices.Iovecs!);
        SetId(id);
        SlicesUsed[id] = slices;
    }

    public override uint RegisterClientFD(RegisterClientFileRequest req, int fd, HostSlice mapping)
    {
        if (!req.Writable)
        {
            throw new StateioException("client file must be writable for readable server file", Errno.EINVAL);
        }
        Errno e = ar.RegisterDestinationFD(fd, req.Size, req.Settings, out object? df);
        if (e != Errno.NOERRNO)
        {
            throw new StateioException($"failed to register destination FD: {e.Message()}", e);
        }
        uint handle = Register(df, mapping, "destination");
        if (Log.IsLogging(LogLevel.Debug))
        {
            Log.Debugf($"stateipc.readFile({Path}): registered destination file handle {handle}, size {req.Size}");
        }
        return handle;
    }
}

/// <summary>A server file opened for writing (Go: writeFile).</summary>
internal sealed class WriteFile(AsyncFileServer server, string path, IAsyncWriter aw)
    : OpenFile(server, path, aw.MaxWriteBytes(), aw.MaxRanges(), aw.MaxParallel())
{
    private int _numInflight;
    private ulong _maxReserve;

    protected override string Kind => "writeFile";

    protected override string Op => "write";

    public override void StartServing(uint handle)
    {
        if (Log.IsLogging(LogLevel.Debug))
        {
            Log.Debugf($"stateipc.writeFile({Path}): opened with handle {handle}");
        }
        new Thread(WriterMain) { IsBackground = true, Name = "stateipc-writer" }.Start();
    }

    private void WriterMain()
    {
        try
        {
            GoError? recvErr = Ioep.Ep.RecvFirst(out uint numSubmissions);
            while (recvErr is null)
            {
                Ioep.ReadWriteRequestHeader(out uint minCompletionsReq, out uint finalize, out ulong reserve);
                if (finalize != 0)
                {
                    Errno ferr;
                    if (numSubmissions != 0)
                    {
                        Log.Warningf($"stateipc.writeFile({Path}): Finalize called with {numSubmissions} write submissions");
                        ferr = Errno.EINVAL;
                    }
                    else if (_numInflight != 0)
                    {
                        Log.Warningf($"stateipc.writeFile({Path}): Finalize called with {_numInflight} writes inflight");
                        ferr = Errno.EINVAL;
                    }
                    else
                    {
                        ferr = aw.Finalize();
                    }
                    Ioep.ResponseErrno = Stateipc.IOErrnoFromError(ferr, "finalize");
                    Ioep.Ep.SendLast(0);
                    return;
                }
                if (reserve != 0)
                {
                    if (reserve < _maxReserve)
                    {
                        Log.Warningf($"stateipc.writeFile({Path}): ignoring reservation decrease from {_maxReserve} to {reserve}");
                    }
                    else
                    {
                        aw.Reserve(reserve);
                        _maxReserve = reserve;
                    }
                }
                if (numSubmissions > MaxParallel)
                {
                    Log.Warningf($"stateipc.writeFile({Path}): got {numSubmissions} submissions (max {MaxParallel})");
                    Ioep.Ep.Shutdown();
                    return;
                }
                Ioep.ResetForWriteSubmissions();
                for (uint i = 0; i < numSubmissions; i++)
                {
                    HandleWriteSubmission();
                }
                int minCompletions = Math.Max((int)minCompletionsReq - Cs.Count, 0);
                Errno err = aw.Wait(Cs, minCompletions);
                uint numCompletions = Respond(err);
                _numInflight -= Cs.Count;
                Cs.Clear();
                if (err != Errno.NOERRNO)
                {
                    Log.Warningf($"stateipc.writeFile({Path}): AsyncReader.Wait error: {err.Message()}");
                    Ioep.Ep.SendLast(numCompletions);
                    return;
                }
                recvErr = Ioep.Ep.SendRecv(numCompletions, out numSubmissions);
            }
            if (recvErr is not ShutdownError)
            {
                Log.Warningf($"stateipc.writeFile({Path}): receive error: {recvErr.Message}");
            }
        }
        finally
        {
            Finish(aw.Close);
        }
    }

    private void HandleWriteSubmission()
    {
        Ioep.ScanWriteSubmissionHeader(out uint id, out uint sfh, out uint numRanges);
        if (!CheckSubmission(Cs, id, sfh, numRanges, "source", out ClientFile? sf))
        {
            return;
        }
        if (!CheckRanges(Cs, id, sf!, sfh, numRanges, "source", out FileRange single, out AsyncIOSlices slices, out ulong total))
        {
            return;
        }
        if (numRanges == 1)
        {
            aw.AddWrite((int)id, sf!.File, single, sf.Mapping.Iovec(single));
            SetId(id);
            SlicesUsed[id] = default;
            _numInflight++;
            return;
        }
        aw.AddWritev((int)id, total, sf!.File, slices.Frs, slices.Iovecs!);
        SetId(id);
        SlicesUsed[id] = slices;
        _numInflight++;
    }

    public override uint RegisterClientFD(RegisterClientFileRequest req, int fd, HostSlice mapping)
    {
        Errno e = aw.RegisterSourceFD(fd, req.Size, req.Settings, out object? sf);
        if (e != Errno.NOERRNO)
        {
            throw new StateioException($"failed to register source FD: {e.Message()}", e);
        }
        uint handle = Register(sf, mapping, "source");
        if (Log.IsLogging(LogLevel.Debug))
        {
            Log.Debugf($"stateipc.writeFile({Path}): registered source file handle {handle}, size {req.Size}");
        }
        return handle;
    }
}
