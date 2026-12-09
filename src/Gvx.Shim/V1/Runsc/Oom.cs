// Port of pkg/shim/v1/runsc/epoll.go and oom_v2.go: the OOM pollers of
// cgroup v1 (eventfd through epoll) and cgroup v2 (memory.events watches
// plus a synchronous count at exit).

using System.Threading.Channels;
using Gvx.Containerd;
using Gvx.Containerd.Events.Proto;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Internal.Gvxshim;
using Gvx.Interop;
using Gvx.Runsc;
using Gvx.Shim.V1.Proc;

namespace Gvx.Shim.V1.Runsc;

/// <summary>Whether a container was OOM-killed and whether that kill is published (Go: oomStatus).</summary>
public enum OomStatus
{
    /// <summary>No OOM kill was found.</summary>
    NotKilled,

    /// <summary>OOM-killed, and the watcher already published a TaskOOM.</summary>
    KilledPublished,

    /// <summary>OOM-killed, and no TaskOOM was published for it yet.</summary>
    KilledUnpublished,
}

/// <summary>Monitors cgroups for OOM kills (Go: oomPoller).</summary>
internal interface IOomPoller
{
    void Close();

    /// <summary>Adds a cgroup: a Cgroup1 in v1, a CgroupV2 in v2. Throws on failure.</summary>
    void Add(string id, object cg);

    /// <summary>Delivers OOM events until ctx ends.</summary>
    void Run(ShimContext ctx);

    /// <summary>Reports the container's OOM state at exit and forgets it.</summary>
    OomStatus IsOOM(string id);
}

/// <summary>The cgroup v1 OOM poller (Go: epoller).</summary>
internal sealed class OomEpoller : IOomPoller
{
    private readonly int _fd;
    private readonly IPublisher _publisher;
    private readonly Lock _mu = new();
    private readonly Dictionary<int, (string Id, Cgroup1 Cg)> _set = [];

    private OomEpoller(int fd, IPublisher publisher)
    {
        _fd = fd;
        _publisher = publisher;
    }

    /// <summary>Go: newOOMEpoller.</summary>
    public static OomEpoller New(IPublisher publisher)
    {
        int fd = Posix.EpollCreate1(0x80000 /* EPOLL_CLOEXEC */);
        if (fd < 0)
        {
            throw new GoSyscallError(HostErrno.FromResult(fd));
        }
        return new OomEpoller(fd, publisher);
    }

    public void Close() => Posix.Close(_fd);

    public void Run(ShimContext ctx)
    {
        byte[] events = new byte[128 * Posix.EpollEventSize];
        while (true)
        {
            if (ctx.Err() is not null)
            {
                Close();
                return;
            }
            int n = Posix.EpollPwait(_fd, events, -1);
            if (n < 0)
            {
                Errno e = HostErrno.FromResult(n);
                if (e is Errno.EINTR or Errno.EAGAIN)
                {
                    continue;
                }
                Gvx.Log.Warningf($"cgroups: epoll wait failed, no longer reporting OOM events: {e.HostMessage()}");
                return;
            }
            for (int i = 0; i < n; i++)
            {
                Posix.EpollEventAt(events, i, out _, out ulong data);
                Process(ctx, (int)(uint)data);
            }
        }
    }

    public void Add(string id, object cgx)
    {
        lock (_mu)
        {
            if (cgx is not Cgroup1 cg)
            {
                throw new RunscException($"expected cgroups.Cgroup, got: {cgx.GetType()}");
            }
            int fd = cg.OOMEventFD();
            _set[fd] = (id, cg);
            int r = Posix.EpollCtl(_fd, 1 /* EPOLL_CTL_ADD */, fd, 0x10 | 0x1 | 0x8 /* EPOLLHUP|EPOLLIN|EPOLLERR */, (ulong)(uint)fd);
            if (r < 0)
            {
                throw new GoSyscallError(HostErrno.FromResult(r));
            }
        }
    }

    public OomStatus IsOOM(string id) => OomStatus.NotKilled;

    private void Process(ShimContext ctx, int fd)
    {
        Span<byte> buf = stackalloc byte[8];
        _ = Posix.Read(fd, buf);
        (string Id, Cgroup1 Cg) i;
        lock (_mu)
        {
            if (!_set.TryGetValue(fd, out i))
            {
                return;
            }
        }
        if (i.Cg.State() == Cgroup1State.Deleted)
        {
            lock (_mu)
            {
                _set.Remove(fd);
            }
            Posix.Close(fd);
            return;
        }
        try
        {
            _publisher.Publish(ctx, Topics.TaskOOM, new TaskOOM { ContainerId = i.Id });
        }
        catch (Exception e) when (Init.IsErr(e))
        {
            Gvx.Log.Warningf($"Failed to publish OOM event, id: {GoText.Quote(i.Id)}: {e.Message}");
        }
    }
}

/// <summary>A cgroup v2 group to watch (Go: cgroupV2).</summary>
internal sealed record CgroupV2(Cgroup2Manager? Mgr, string Path, bool PodParent);

// Go: cgroupV2Entry.
internal sealed class CgroupV2Entry
{
    public string Path = "";
    public ulong Base;
    public string ParentPath = "";
    public ulong ParentBase;
}

/// <summary>The cgroup v2 OOM poller (Go: watcherV2).</summary>
internal sealed class WatcherV2 : IOomPoller
{
    private const string UnifiedMountpoint = "/sys/fs/cgroup";

    private readonly Channel<(string Id, Cgroup2Event Ev, Exception? Err)> _itemCh = Channel.CreateUnbounded<(string, Cgroup2Event, Exception?)>();
    private readonly IPublisher _publisher;
    private readonly Lock _mu = new();

    /// <summary>Reads the oom_kill count of a group path (Go: statPath); tests replace it.</summary>
    internal Func<string, ulong> StatPath = ReadOOMKill;

    internal readonly Dictionary<string, CgroupV2Entry> Cgroups = new(StringComparer.Ordinal);
    internal readonly Dictionary<string, ulong> LastOOM = new(StringComparer.Ordinal);

    internal WatcherV2(IPublisher publisher) => _publisher = publisher;

    /// <summary>The lock that guards Cgroups and LastOOM.</summary>
    internal Lock Mu => _mu;

    // Go: readOOMKill.
    internal static ulong ReadOOMKill(string groupPath)
    {
        string name = GoPath.Join(UnifiedMountpoint, groupPath, "memory.events");
        byte[] data = GoOs.ReadFile(name);
        return ParseOOMKill(System.Text.Encoding.UTF8.GetString(data), name);
    }

    // Go: parseOOMKill.
    internal static ulong ParseOOMKill(string text, string name)
    {
        foreach (string line in text.Split('\n'))
        {
            string[] fields = line.Split([' ', '\t', '\r', '\v', '\f'], StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length != 2 || fields[0] != "oom_kill")
            {
                continue;
            }
            if (!GoText.TryParseUint(fields[1], 10, 64, out ulong count, out string? err))
            {
                throw new RunscException($"parse oom_kill in {name}: {err}");
            }
            return count;
        }
        throw new RunscException($"no oom_kill entry in {name}");
    }

    // Go: cgroupGone.
    private static bool CgroupGone(Exception e) => RunscException.ErrnoOf(e) is Errno.ENOENT or Errno.ENODEV;

    public void Close()
    {
    }

    public void Run(ShimContext ctx)
    {
        ChannelReader<(string Id, Cgroup2Event Ev, Exception? Err)> r = _itemCh.Reader;
        while (true)
        {
            (string Id, Cgroup2Event Ev, Exception? Err) i;
            try
            {
                i = r.ReadAsync(ctx.Token).AsTask().GetAwaiter().GetResult();
            }
            catch (OperationCanceledException)
            {
                Close();
                return;
            }
            Handle(ctx, i.Id, i.Ev, i.Err);
        }
    }

    // One iteration of Go's run loop.
    internal void Handle(ShimContext ctx, string id, Cgroup2Event ev, Exception? err)
    {
        if (err is not null)
        {
            Gvx.Log.Debugf($"Error listening for OOM, id: {GoText.Quote(id)}: {err.Message}");
            return;
        }
        Gvx.Log.Debugf($"Received OOM event, id: {GoText.Quote(id)}, event: {{Low:{ev.Low} High:{ev.High} Max:{ev.Max} OOM:{ev.OOM} OOMKill:{ev.OOMKill}}}");
        bool shouldPublish;
        lock (_mu)
        {
            bool tracked = LastOOM.TryGetValue(id, out ulong last);
            shouldPublish = tracked && ev.OOMKill > last;
            if (shouldPublish)
            {
                LastOOM[id] = ev.OOMKill;
            }
        }
        if (shouldPublish)
        {
            try
            {
                _publisher.Publish(ctx, Topics.TaskOOM, new TaskOOM { ContainerId = id });
            }
            catch (Exception e) when (Init.IsErr(e))
            {
                Gvx.Log.Warningf($"Publish OOM event: {e.Message}");
            }
        }
    }

    public OomStatus IsOOM(string id)
    {
        CgroupV2Entry? entry;
        ulong lastOOM;
        lock (_mu)
        {
            Cgroups.Remove(id, out entry);
            LastOOM.Remove(id, out lastOOM);
        }
        if (entry is null)
        {
            return OomStatus.NotKilled;
        }
        bool ok = CountOOMKills(id, entry, out ulong oomKill);
        if (ok && oomKill > lastOOM)
        {
            return OomStatus.KilledUnpublished;
        }
        if ((ok && oomKill > entry.Base) || lastOOM > entry.Base)
        {
            return OomStatus.KilledPublished;
        }
        return OomStatus.NotKilled;
    }

    // Go: countOOMKills.
    private bool CountOOMKills(string id, CgroupV2Entry entry, out ulong count)
    {
        count = 0;
        try
        {
            count = StatPath(entry.Path);
            return true;
        }
        catch (Exception err) when (Init.IsErr(err))
        {
            if (!CgroupGone(err))
            {
                Gvx.Log.Warningf($"Failed to read OOM kill count for OOM check, id: {GoText.Quote(id)}: {err.Message}");
                return false;
            }
            if (entry.ParentPath.Length == 0)
            {
                Gvx.Log.Warningf($"Cgroup is gone and no pod cgroup to fall back to for OOM check, id: {GoText.Quote(id)}: {err.Message}");
                return false;
            }
        }
        ulong parentKill;
        try
        {
            parentKill = StatPath(entry.ParentPath);
        }
        catch (Exception err) when (Init.IsErr(err))
        {
            Gvx.Log.Warningf($"Failed to read pod cgroup {GoText.Quote(entry.ParentPath)} OOM kill count for OOM check, id: {GoText.Quote(id)}: {err.Message}");
            return false;
        }
        count = parentKill > entry.ParentBase ? entry.Base + (parentKill - entry.ParentBase) : entry.Base;
        return true;
    }

    public void Add(string id, object cgx)
    {
        if (cgx is not CgroupV2 cg)
        {
            throw new RunscException($"expected *cgroupV2, got: {cgx.GetType()}");
        }
        AddEntry(id, cg);
        if (cg.Mgr is null)
        {
            return;
        }
        var (events, errors) = cg.Mgr.EventChan();
        var t = new Thread(() =>
        {
            // Go selects between the two channels; the event reader drains
            // first, then the error ends the relay.
            Task<bool> ev = events.WaitToReadAsync().AsTask();
            Task<bool> er = errors.WaitToReadAsync().AsTask();
            while (true)
            {
                Task.WaitAny(ev, er);
                if (ev.IsCompleted)
                {
                    if (!ev.Result)
                    {
                        ev = new TaskCompletionSource<bool>().Task;
                    }
                    else
                    {
                        while (events.TryRead(out Cgroup2Event e))
                        {
                            _itemCh.Writer.TryWrite((id, e, null));
                        }
                        ev = events.WaitToReadAsync().AsTask();
                    }
                    continue;
                }
                if (er.Result && errors.TryRead(out Exception? err))
                {
                    _itemCh.Writer.TryWrite((id, default, err));
                    Gvx.Log.Warningf($"error from eventChan: {err.Message}");
                }
                return;
            }
        })
        { IsBackground = true, Name = "oom-v2-relay" };
        t.Start();
    }

    // The bookkeeping half of Go's add.
    internal void AddEntry(string id, CgroupV2 cg)
    {
        var entry = new CgroupV2Entry { Path = cg.Path };
        try
        {
            entry.Base = StatPath(cg.Path);
        }
        catch (Exception e) when (Init.IsErr(e))
        {
            Gvx.Log.Warningf($"Failed to read OOM kill count for {GoText.Quote(cg.Path)}; earlier kills in the pod may be attributed to this container, id: {GoText.Quote(id)}: {e.Message}");
        }
        string parent = GoPath.Dir(cg.Path);
        if (!cg.PodParent)
        {
            Gvx.Log.Debugf($"Parent cgroup {GoText.Quote(parent)} is not the pod cgroup; cannot fall back to it once {GoText.Quote(cg.Path)} is removed, id: {GoText.Quote(id)}");
        }
        else
        {
            try
            {
                entry.ParentBase = StatPath(parent);
                entry.ParentPath = parent;
            }
            catch (Exception e) when (Init.IsErr(e))
            {
                Gvx.Log.Warningf($"Failed to read pod cgroup {GoText.Quote(parent)}; cannot fall back to it once {GoText.Quote(cg.Path)} is removed, id: {GoText.Quote(id)}: {e.Message}");
            }
        }
        lock (_mu)
        {
            Cgroups[id] = entry;
            LastOOM[id] = entry.Base;
        }
    }
}
