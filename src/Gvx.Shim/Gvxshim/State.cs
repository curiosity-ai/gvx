// Ports the record and delete parts of internal/gvxshim: readRecord,
// publishRecord, admitDelete, revalidateAdmission (state.go), and
// requestIndependentStop, requireAbsent, cleanTransient, deleteInstance,
// cleanupResponse (stop.go).

using Google.Protobuf.WellKnownTypes;
using Gvx.Interop;
using Gvx.Runsc;
using Gvx.Specs;
using DeleteResponseV2 = Gvx.Containerd.Runtime.Task.V2.Proto.DeleteResponse;

namespace Gvx.Internal.Gvxshim;

/// <summary>An admitted delete (Go: deleteAdmission).</summary>
public sealed class DeleteAdmission
{
    public HostPaths Paths = null!;
    public PathSnapshot Snapshot = new();
    public StateRecord? Record;
    public OwnedEntry? RecordFile;

    /// <summary>Go: deleteAdmission.Close.</summary>
    public Exception? Close() => Paths.Close();
}

/// <summary>State record and delete functions of internal/gvxshim.</summary>
public static class ShimState
{
    /// <summary>The clock of cleanupResponse; tests replace it.</summary>
    internal static Func<DateTime> Now { get; set; } = static () => DateTime.UtcNow;

    private static bool Eq(StateRecord? a, StateRecord? b) => a is null ? b is null : a.DeepEquals(b);

    /// <summary>Go: readRecord. Returns null when no record exists.</summary>
    public static (StateRecord? Record, OwnedEntry? Ref) ReadRecord(HostPaths paths)
    {
        if (paths.State is null)
        {
            return (null, null);
        }
        GoFile file;
        try
        {
            file = Platform.OpenPrivateFile(paths.State, "state.json", Platform.ORdonly, 0);
        }
        catch (Exception e) when (Platform.IsNotExist(e))
        {
            return (null, null);
        }
        return Defer.Run<(StateRecord?, OwnedEntry?)>(() =>
        {
            FileIdentity id = Platform.ValidateFile(file.Fd, "state.json", EntryKind.Regular, true);
            byte[] data = ReadLimited(file.Fd, Gvxshim.MaxPrivateFrame + 1);
            if (data.Length > Gvxshim.MaxPrivateFrame)
            {
                throw ShimErrors.Wrap(ShimErrors.InvalidState);
            }
            var record = new StateRecord();
            try
            {
                Gvxshim.DecodeJson(data, record);
            }
            catch (RunscException e)
            {
                throw ShimErrors.Join(ShimErrors.InvalidState, e)!;
            }
            Gvxshim.ValidateRecord(paths.View, record, Gvxshim.HostIsWindows);
            OwnedEntry r = Platform.InspectEntry(paths.State, "state.json", EntryKind.Regular);
            if (!Platform.Same(r.Identity, id))
            {
                throw ShimErrors.Wrap(ShimErrors.Conflict);
            }
            return (record, r);
        }, () => Platform.CloseFile(file));
    }

    private static byte[] ReadLimited(int fd, int limit)
    {
        var buf = new MemoryStream();
        byte[] chunk = new byte[4096];
        while (buf.Length < limit)
        {
            Span<byte> part = chunk.AsSpan(0, (int)Math.Min(chunk.Length, limit - buf.Length));
            if (OperatingSystem.IsWindows())
            {
                int err = Win32.Read(fd, part, out int done);
                // ReadFile reports the end of a pipe as ERROR_BROKEN_PIPE.
                if (err != 0 && err != 109)
                {
                    throw new WinPathError("read", "state.json", (uint)err);
                }
                if (done == 0)
                {
                    break;
                }
                buf.Write(chunk, 0, done);
                continue;
            }
            long n = Posix.Read(fd, part);
            if (n < 0)
            {
                Gvx.Errors.Errno e = Gvx.Host.HostErrno.FromResult(n);
                if (e == Gvx.Errors.Errno.EINTR)
                {
                    continue;
                }
                throw new GoPathError("read", "state.json", e);
            }
            if (n == 0)
            {
                break;
            }
            buf.Write(chunk, 0, (int)n);
        }
        return buf.ToArray();
    }

    /// <summary>Go: publishRecord.</summary>
    public static OwnedEntry PublishRecord(HostPaths paths, StateRecord record)
    {
        paths.Revalidate(paths.Snapshot);
        Gvxshim.ValidateRecord(paths.View, record, Gvxshim.HostIsWindows);
        // Validate an existing record before atomic replacement; do not replace an unsafe entry.
        (StateRecord? existing, OwnedEntry? existingRef) = ReadRecord(paths);
        if (existing is not null && (existing.Generation != record.Generation || existing.Phase != RecordPhase.Prepared || record.Phase != RecordPhase.Ready))
        {
            throw ShimErrors.Wrap(ShimErrors.Conflict);
        }
        byte[] data = SpecJson.Marshal(record);
        (GoFile file, OwnedEntry temporary) = Platform.CreateRecordTemp(paths.State!);
        bool closed = false;
        return Defer.Run(() =>
        {
            WriteAll(file.Fd, data, temporary.Name);
            Sync(file.Fd, temporary.Name);
            file.Dispose();
            closed = true;
            paths.Revalidate(paths.Snapshot);
            (StateRecord? current, OwnedEntry? currentRef) = ReadRecord(paths);
            if (!Eq(current, existing) || !Platform.Same(currentRef, existingRef))
            {
                throw ShimErrors.Wrap(ShimErrors.Conflict);
            }
            Rename(paths.State!, temporary.Name, "state.json");
            OwnedEntry published = temporary.DeepCopy<OwnedEntry>();
            published.Name = "state.json";
            return published;
        }, () => Defer.Combine(closed ? null : Platform.CloseFile(file), Platform.TryRemoveOwned(paths.State, temporary)));
    }

    // File.Sync: fsync, or FlushFileBuffers on Windows.
    private static void Sync(int fd, string name)
    {
        if (OperatingSystem.IsWindows())
        {
            int err = Win32Hostfs.FlushFileBuffers(fd);
            if (err != 0)
            {
                throw new WinPathError("sync", name, (uint)err);
            }
            return;
        }
        int r = Posix.Fsync(fd);
        if (r < 0)
        {
            throw new GoPathError("sync", name, Gvx.Host.HostErrno.FromResult(r));
        }
    }

    // Root.Rename within one pinned directory.
    private static void Rename(PinnedDir dir, string oldName, string newName)
    {
        if (OperatingSystem.IsWindows())
        {
            WinRoot.Rename(dir.Root, oldName, newName);
            return;
        }
        int r = ShimAbi.Renameat(dir.Root, GoOs.CString(oldName), dir.Root, GoOs.CString(newName));
        if (r < 0)
        {
            throw new GoLinkError("renameat", oldName, newName, Gvx.Host.HostErrno.FromResult(r));
        }
    }

    internal static void WriteAll(int fd, ReadOnlySpan<byte> data, string name)
    {
        if (OperatingSystem.IsWindows())
        {
            while (!data.IsEmpty)
            {
                int err = Win32.Write(fd, data, out int done);
                if (err != 0)
                {
                    throw new WinPathError("write", name, (uint)err);
                }
                data = data[done..];
            }
            return;
        }
        while (!data.IsEmpty)
        {
            long n = Posix.Write(fd, data);
            if (n < 0)
            {
                Gvx.Errors.Errno e = Gvx.Host.HostErrno.FromResult(n);
                if (e == Gvx.Errors.Errno.EINTR)
                {
                    continue;
                }
                throw new GoPathError("write", name, e);
            }
            data = data[(int)n..];
        }
    }

    /// <summary>Go: admitDelete.</summary>
    public static DeleteAdmission AdmitDelete(ShimContext ctx, InstanceIdentity id)
    {
        HostPaths paths = Platform.OpenPaths(ctx, id, create: false);
        try
        {
            (StateRecord? record, OwnedEntry? r) = ReadRecord(paths);
            paths.Revalidate(paths.Snapshot);
            return new DeleteAdmission { Paths = paths, Snapshot = paths.Snapshot.DeepCopy<PathSnapshot>(), Record = record, RecordFile = r };
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw ShimErrors.Join(e, paths.Close())!;
        }
    }

    /// <summary>Go: revalidateAdmission.</summary>
    public static void RevalidateAdmission(DeleteAdmission a)
    {
        a.Paths.Revalidate(a.Snapshot);
        (StateRecord? record, OwnedEntry? r) = ReadRecord(a.Paths);
        if (a.Record is null)
        {
            if (record is not null)
            {
                throw ShimErrors.Wrap(ShimErrors.Conflict);
            }
            return;
        }
        if (record is null)
        {
            return;
        }
        if (!Eq(record, a.Record) || !Platform.Same(r, a.RecordFile))
        {
            throw ShimErrors.Wrap(ShimErrors.Conflict);
        }
    }

    /// <summary>Go: requestIndependentStop.</summary>
    public static void RequestIndependentStop(ShimContext ctx, StateRecord record)
    {
        byte[] token = Gvxshim.DecodeGeneration(record.Generation);
        using ShimConn conn = Platform.DialLocal(ctx, record.Stop.Address);
        if (!ctx.HasDeadline)
        {
            throw ShimErrors.Wrap(ShimErrors.InvalidState);
        }
        var c = new DeadlineConn(conn, ctx.DeadlineTimestamp);
        c.Write(token);
        Span<byte> ack = stackalloc byte[1];
        c.ReadFull(ack);
        if (ack[0] != 1)
        {
            throw ShimErrors.Wrap(ShimErrors.Conflict);
        }
    }

    /// <summary>Go: requireAbsent.</summary>
    public static void RequireAbsent(PinnedDir? dir, string name)
    {
        if (dir is null)
        {
            return;
        }
        if (Platform.RootExists(dir, name))
        {
            throw ShimErrors.Wrapf($"unexpected {name}", ShimErrors.Conflict);
        }
    }

    /// <summary>Go: cleanTransient.</summary>
    public static void CleanTransient(HostPaths paths, StateRecord? record, OwnedEntry? recordFile)
    {
        paths.Revalidate(paths.Snapshot);
        if (record is null)
        {
            Exception? e = ShimErrors.Join(
                Platform.Try(() => RequireAbsent(paths.State, "diagnostics.log")),
                Platform.Try(() => RequireAbsent(paths.State, "state.json")),
                Platform.Try(() => Platform.AbsentEndpoints(paths)));
            if (e is not null)
            {
                throw e;
            }
            return;
        }
        Exception? result = null;
        foreach (EndpointRef endpoint in new[] { record.Task, record.Stop })
        {
            if (endpoint.Socket is null)
            {
                if (paths.UnixEndpointDir is not null)
                {
                    string name = endpoint.Address == paths.StopAddress ? "stop" : "task";
                    result = ShimErrors.Join(result, Platform.Try(() => RequireAbsent(paths.UnixEndpointDir, name)));
                }
                continue;
            }
            if (paths.UnixEndpointDir is not null)
            {
                result = ShimErrors.Join(result, Platform.TryRemoveOwned(paths.UnixEndpointDir, endpoint.Socket));
            }
        }
        result = ShimErrors.Join(result, Platform.TryRemoveOwned(paths.State, record.Log));
        if (result is not null)
        {
            throw result;
        }
        if (record.Paths.UnixEndpointDir is not null && paths.UnixEndpointDir is not null)
        {
            Platform.RemoveEndpointDir(paths, record.Paths.UnixEndpointDir);
        }
        if (recordFile is not null)
        {
            Platform.RemoveOwned(paths.State, recordFile);
        }
    }

    /// <summary>Go: deleteInstance.</summary>
    public static DeleteResponseV2 DeleteInstance(ShimContext ctx, DeleteAdmission admission)
    {
        HostPaths paths = admission.Paths;
        if (paths.State is null)
        {
            RevalidateAdmission(admission);
            CleanTransient(paths, null, null);
            return CleanupResponse();
        }
        OwnedLock command = Platform.OpenLock(paths, lease: false);
        return Defer.Run(() =>
        {
            Platform.Lock(ctx, command);
            return Defer.Run(() =>
            {
                RevalidateAdmission(admission);
                OwnedLock lease = Platform.OpenLock(paths, lease: true);
                return Defer.Run(() =>
                {
                    try
                    {
                        Platform.TryLock(lease);
                    }
                    catch (RunscException e) when (JoinError.Is(e, ShimErrors.LockBusy))
                    {
                        if (admission.Record is null)
                        {
                            throw ShimErrors.Wrap(ShimErrors.Conflict);
                        }
                        Exception? stopErr = Platform.Try(() => RequestIndependentStop(ctx, admission.Record));
                        try
                        {
                            Platform.Lock(ctx, lease);
                        }
                        catch (Exception le) when (Defer.IsGoError(le))
                        {
                            throw ShimErrors.Join(le, stopErr)!;
                        }
                    }
                    return Defer.Run(() =>
                    {
                        RevalidateAdmission(admission);
                        CleanTransient(paths, admission.Record, admission.RecordFile);
                        return CleanupResponse();
                    }, () => Platform.Unlock(lease));
                }, lease.Close);
            }, () => Platform.Unlock(command));
        }, command.Close);
    }

    /// <summary>Go: cleanupResponse.</summary>
    public static DeleteResponseV2 CleanupResponse() => new() { Pid = 0, ExitStatus = 0, ExitedAt = Timestamp.FromDateTime(Now()) };
}

/// <summary>A socket whose reads and writes end at a deadline (Go: net.Conn with SetDeadline).</summary>
internal sealed class DeadlineConn(ShimConn socket, long deadline)
{
    public long Deadline = deadline;

    private int TimeoutMs()
    {
        if (Deadline == long.MaxValue)
        {
            return 0;
        }
        double ms = System.Diagnostics.Stopwatch.GetElapsedTime(System.Diagnostics.Stopwatch.GetTimestamp(), Deadline).TotalMilliseconds;
        if (ms <= 0)
        {
            throw new RunscException("i/o timeout");
        }
        return Math.Max(1, (int)Math.Ceiling(ms));
    }

    // Waits for readiness until the deadline; a zero timeout waits without end.
    private void Wait(System.Net.Sockets.SelectMode mode)
    {
        while (true)
        {
            int ms = TimeoutMs();
            int slice = ms == 0 || ms > 50 ? 50 : ms;
            if (socket.Poll(slice * 1000, mode))
            {
                return;
            }
        }
    }

    public void Write(ReadOnlySpan<byte> p)
    {
        while (!p.IsEmpty)
        {
            Wait(System.Net.Sockets.SelectMode.SelectWrite);
            p = p[socket.Send(p)..];
        }
    }

    public int Read(Span<byte> p)
    {
        Wait(System.Net.Sockets.SelectMode.SelectRead);
        return socket.Receive(p);
    }

    public void ReadFull(Span<byte> p)
    {
        int got = 0;
        while (got < p.Length)
        {
            int n = Read(p[got..]);
            if (n <= 0)
            {
                throw new RunscException(got == 0 ? "EOF" : "unexpected EOF");
            }
            got += n;
        }
    }
}
