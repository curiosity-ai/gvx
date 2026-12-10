// Port of pkg/sentry/control/tpu_control.go: the hooks that ask libtpu
// threads to checkpoint and restore their TPU state over the pipes named by
// their thread names.

using System.Buffers.Binary;
using Google.Protobuf;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Vfs;
using Gvx.Sync;
using Gvx.Usermem;
using Gvx.Waiter;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using TpuPb = Gvx.Sentry.Control.Proto;
using VfioPkg = Gvx.Sentry.Devices.Tpuproxy.Vfio.Vfio;

namespace Gvx.Sentry.Control;

public static partial class StateControl
{
    // Go: tpuTasksStateKey, tpuThreadNamePrefix, libtpuResponseTimeout.
    internal const string TpuTasksStateKey = "tpu-tasks";
    internal const string TpuThreadNamePrefix = "libtpu";
    private const long LibtpuResponseTimeout = 3 * 60 * 1_000_000_000L;

    // Go: tpuTaskInfo.
    private sealed record TpuTaskInfo(KTask Task, int ReqWriteFd, int RspReadFd);

    // Go: preSaveTPU.
    private static void PreSaveTPU(KernelT k)
    {
        List<TpuTaskInfo> tpuTasks = FindTPUTasks(k);
        if (tpuTasks.Count == 0)
        {
            return;
        }
        k.AddStateToCheckpoint(TpuTasksStateKey, tpuTasks.Select(i => i.Task).ToList());
        if (ControlTPUTasks(k, TpuPb.ControlAction.ActionCheckpoint, tpuTasks) is { } err)
        {
            throw new InvalidOperationException($"TPU checkpoint failed: {err.Message}", err);
        }
    }

    // Go: postRestoreTPU.
    private static void PostRestoreTPU(KernelT k) => PostResumeTPU(k);

    // Go: postResumeTPU.
    private static void PostResumeTPU(KernelT k)
    {
        List<TpuTaskInfo> tpuTasks;
        if (k.PopCheckpointState(TpuTasksStateKey) is List<KTask> tasks)
        {
            tpuTasks = [];
            foreach (KTask t in tasks)
            {
                string name = t.Name();
                if (!name.StartsWith(TpuThreadNamePrefix, StringComparison.Ordinal))
                {
                    t.Warningf($"TPU task: {GoText.Quote(name)} doesn't have a TPU prefix");
                    continue;
                }
                try
                {
                    tpuTasks.Add(ExtractTPUTaskInfo(t, name[TpuThreadNamePrefix.Length..]));
                }
                catch (FormatException e)
                {
                    Log.Warningf($"Failed to extract TPU task info for task {t.ThreadID().Value}: {e.Message}");
                }
            }
        }
        else
        {
            tpuTasks = FindTPUTasks(k);
        }
        if (tpuTasks.Count == 0)
        {
            return;
        }
        if (ControlTPUTasks(k, TpuPb.ControlAction.ActionRestore, tpuTasks) is { } err)
        {
            throw new InvalidOperationException($"TPU restore failed: {err.Message}", err);
        }
    }

    // Go: findTPUTasks. Callers must not hold a thread-group leader's
    // Task.mu.
    private static List<TpuTaskInfo> FindTPUTasks(KernelT k)
    {
        var infos = new List<TpuTaskInfo>();
        IContext sctx = k.SupervisorContext();
        k.TaskSet()!.ForEachThreadGroup((tg, tgLeader) =>
        {
            bool hasTPU = false;
            tgLeader?.WithMuLocked(t => t.FDTable()?.ForEach(sctx, (_, file, _) =>
            {
                if (IsTPUDevice(file))
                {
                    hasTPU = true;
                    return false;
                }
                return true;
            }));
            if (!hasTPU)
            {
                return;
            }
            tg.ForEachTaskLocked(t =>
            {
                string name = t.Name();
                if (!name.StartsWith(TpuThreadNamePrefix, StringComparison.Ordinal))
                {
                    return true;
                }
                string hexFd = name[TpuThreadNamePrefix.Length..];
                try
                {
                    infos.Add(ExtractTPUTaskInfo(t, hexFd));
                }
                catch (FormatException e)
                {
                    t.Warningf($"Failed to extract TPU task info for thread {GoText.Quote(TpuThreadNamePrefix + hexFd)}: {e.Message}");
                }
                return true;
            });
        });
        return infos;
    }

    // Go: controlTPUTasks. Returns the joined errors, or null. Like Go, an
    // FD lookup failure returns at once, without waiting for the requests
    // already sent.
    private static Exception? ControlTPUTasks(KernelT k, TpuPb.ControlAction action, List<TpuTaskInfo> tpuTasks)
    {
        IContext sctx = k.SupervisorContext();
        if (tpuTasks.Count == 0)
        {
            return null;
        }
        Log.Infof($"Found {tpuTasks.Count} TPU tasks, sending action {ActionName(action)}");
        var threads = new List<Thread>();
        var errs = new List<Exception>();
        foreach (TpuTaskInfo info in tpuTasks)
        {
            KTask t = info.Task;
            FDTable? fdTable = t.FDTable();
            if (fdTable is null)
            {
                return new InvalidOperationException($"task {t.ThreadID().Value} has no FD table");
            }
            FileDescription? reqFile = fdTable.Get(info.ReqWriteFd, out _);
            if (reqFile is null)
            {
                return new InvalidOperationException($"failed to get reqWriteFd {info.ReqWriteFd} for task {t.ThreadID().Value}");
            }
            FileDescription? rspFile = fdTable.Get(info.RspReadFd, out _);
            if (rspFile is null)
            {
                reqFile.DecRef(sctx);
                return new InvalidOperationException($"failed to get rspReadFd {info.RspReadFd} for task {t.ThreadID().Value}");
            }
            var th = new Thread(() =>
            {
                try
                {
                    ControlTPUTask(sctx, info, action, reqFile, rspFile);
                }
                catch (InvalidOperationException e)
                {
                    lock (errs)
                    {
                        errs.Add(e);
                    }
                }
                finally
                {
                    rspFile.DecRef(sctx);
                    reqFile.DecRef(sctx);
                }
            })
            {
                IsBackground = true,
                Name = "tpu-control",
            };
            th.Start();
            threads.Add(th);
        }
        foreach (Thread th in threads)
        {
            th.Join();
        }
        return errs.Count > 0 ? JoinErrors(errs) : null;
    }

    // The Go enum name of action, as %v prints it.
    private static string ActionName(TpuPb.ControlAction action) =>
        TpuPb.TpuControlReflection.Descriptor.EnumTypes.First(e => e.ClrType == typeof(TpuPb.ControlAction)).FindValueByNumber((int)action)?.Name ?? ((int)action).ToString(System.Globalization.CultureInfo.InvariantCulture);

    // Go: controlTPUTask. Throws InvalidOperationException with Go's message.
    private static void ControlTPUTask(IContext sctx, TpuTaskInfo info, TpuPb.ControlAction action, FileDescription reqFile, FileDescription rspFile)
    {
        KTask t = info.Task;
        var req = new TpuPb.ControlRequest { Action = action, TimeoutSecs = (int)(LibtpuResponseTimeout / 1_000_000_000L) };
        Log.Debugf($"Writing request {req} to FD {info.ReqWriteFd} of task {t.ThreadID().Value}");
        try
        {
            WriteDelimitedProto(sctx, reqFile, req);
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"failed to write request to reqWriteFd {info.ReqWriteFd} for task {t.ThreadID().Value}: {e.Message}", e);
        }
        Log.Debugf($"Waiting for response on FD {info.RspReadFd} of task {t.ThreadID().Value}");
        TpuPb.ControlResponse resp;
        try
        {
            resp = ReadDelimitedProto(sctx, rspFile, LibtpuResponseTimeout);
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"failed to read response from rspReadFd {info.RspReadFd} for task {t.ThreadID().Value}: {e.Message}", e);
        }
        Log.Infof($"TPU task {t.ThreadID().Value} responded: {resp}");
        if (!resp.Success)
        {
            throw new InvalidOperationException($"TPU task {t.ThreadID().Value} failed: {resp.ErrorMessage}");
        }
    }

    // Go: writeDelimitedProto: a big-endian 4-byte length, then the message.
    private static void WriteDelimitedProto(IContext sctx, FileDescription file, IMessage msg)
    {
        byte[] bytes = msg.ToByteArray();
        byte[] buf = new byte[4 + bytes.Length];
        BinaryPrimitives.WriteUInt32BigEndian(buf, (uint)bytes.Length);
        bytes.CopyTo(buf, 4);
        Errno err = file.Write(sctx, IOSequence.OfBytes(buf), default, out long n);
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException(err.Message());
        }
        if (n != buf.Length)
        {
            throw new InvalidOperationException($"partial write: wrote {n} bytes, expected {buf.Length}");
        }
    }

    // Go: readExactly. It waits for readability while the file would block,
    // up to timeout nanoseconds in all.
    private static void ReadExactly(IContext sctx, FileDescription file, byte[] buf, long timeout)
    {
        Entry? entry = null;
        Notification? ch = null;
        long deadline = Environment.TickCount64 + (timeout / 1_000_000);
        try
        {
            int readBytes = 0;
            while (readBytes < buf.Length)
            {
                Errno err = file.Read(sctx, IOSequence.OfBytes(buf).DropFirst(readBytes), default, out long rn);
                if (err == Errno.EWOULDBLOCK)
                {
                    if (ch is null)
                    {
                        entry = Entry.NewChannelEntry(EventMask.ReadableEvents | EventMask.EventHUp | EventMask.EventErr, out ch);
                        file.EventRegister(entry);
                    }
                    long left = deadline - Environment.TickCount64;
                    if (left <= 0 || !ch.Receive((int)Math.Min(left, int.MaxValue)))
                    {
                        throw new InvalidOperationException($"timeout waiting for read (timeout {new Gvx.Time.Duration(timeout)})");
                    }
                    continue;
                }
                if (err != Errno.NOERRNO)
                {
                    throw new InvalidOperationException(err.Message());
                }
                if (rn == 0)
                {
                    throw new InvalidOperationException("EOF");
                }
                readBytes += (int)rn;
            }
        }
        finally
        {
            if (entry is not null)
            {
                file.EventUnregister(entry);
            }
        }
    }

    // Go: readDelimitedProto.
    private static TpuPb.ControlResponse ReadDelimitedProto(IContext sctx, FileDescription file, long timeout)
    {
        byte[] sizeBuf = new byte[4];
        ReadExactly(sctx, file, sizeBuf, timeout);
        uint size = BinaryPrimitives.ReadUInt32BigEndian(sizeBuf);
        if (size > 1024 * 1024)
        {
            // Sanity check: 1 MiB.
            throw new InvalidOperationException($"proto size too large: {size}");
        }
        byte[] protoBuf = new byte[size];
        ReadExactly(sctx, file, protoBuf, timeout);
        try
        {
            return TpuPb.ControlResponse.Parser.ParseFrom(protoBuf);
        }
        catch (InvalidProtocolBufferException e)
        {
            throw new InvalidOperationException(e.Message, e);
        }
    }

    // Go: isTPUDevice.
    private static bool IsTPUDevice(FileDescription file) => file.Impl() is { } impl && VfioPkg.IsVFIOFD(impl);

    // Go: extractTPUTaskInfo. Throws FormatException with Go's message.
    private static TpuTaskInfo ExtractTPUTaskInfo(KTask t, string hexFd)
    {
        if (hexFd.Length != 8)
        {
            throw new FormatException($"invalid TPU thread name suffix {GoText.Quote(hexFd)}");
        }
        long reqWriteFd;
        try
        {
            reqWriteFd = GoText.ParseInt(hexFd[..4], 16, 32);
        }
        catch (GoNumError e)
        {
            throw new FormatException($"failed to parse reqWriteFd {hexFd[..4]}: {e.Message}", e);
        }
        long rspReadFd;
        try
        {
            rspReadFd = GoText.ParseInt(hexFd[4..], 16, 32);
        }
        catch (GoNumError e)
        {
            throw new FormatException($"failed to parse rspReadFd {hexFd[4..]}: {e.Message}", e);
        }
        return new TpuTaskInfo(t, (int)reqWriteFd, (int)rspReadFd);
    }
}
