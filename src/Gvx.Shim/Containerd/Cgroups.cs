// The parts of github.com/containerd/cgroups/v3 that the runsc shim uses:
// Mode (utils.go); cgroup2 PidGroupPath, VerifyGroupPath, Load, and
// EventChan (paths.go, utils.go, manager.go); and the memory OOM event fd of
// cgroup1 (cgroup1/utils.go, memory.go), limited to the memory controller.

using System.Threading.Channels;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Runsc;

namespace Gvx.Containerd;

/// <summary>Go: cgroups.CGMode.</summary>
public enum CGMode
{
    Unavailable,
    Legacy,
    Hybrid,
    Unified,
}

/// <summary>Go: package cgroups (Mode).</summary>
public static class CgroupHost
{
    private const long Cgroup2SuperMagic = 0x63677270;
    private static readonly Lazy<CGMode> s_mode = new(DetectMode);

    /// <summary>The cgroup mode of the host, read once (Go: Mode).</summary>
    public static CGMode Mode() => s_mode.Value;

    private static CGMode DetectMode()
    {
        Span<byte> st = stackalloc byte[128];
        if (Posix.Statfs(GoOs.CString("/sys/fs/cgroup"), st) < 0)
        {
            return CGMode.Unavailable;
        }
        if (BitConverter.ToInt64(st) == Cgroup2SuperMagic)
        {
            return CGMode.Unified;
        }
        if (Posix.Statfs(GoOs.CString("/sys/fs/cgroup/unified"), st) == 0 && BitConverter.ToInt64(st) == Cgroup2SuperMagic)
        {
            return CGMode.Hybrid;
        }
        return CGMode.Legacy;
    }
}

/// <summary>A memory.events change (Go: cgroup2.Event).</summary>
public readonly record struct Cgroup2Event(ulong Low, ulong High, ulong Max, ulong OOM, ulong OOMKill);

/// <summary>A cgroup v2 group (Go: cgroup2.Manager).</summary>
public sealed class Cgroup2Manager
{
    /// <summary>Go: cgroup2.ErrInvalidGroupPath.</summary>
    public static readonly RunscException ErrInvalidGroupPath = new("cgroups: invalid group path");

    private Cgroup2Manager(string path) => Path = path;

    /// <summary>The group's directory under the unified mount.</summary>
    public string Path { get; }

    /// <summary>The unified group path of pid (Go: PidGroupPath). Throws on failure.</summary>
    public static string PidGroupPath(long pid)
    {
        byte[] data = GoOs.ReadFile($"/proc/{pid}/cgroup");
        foreach (string text in System.Text.Encoding.UTF8.GetString(data).Split('\n'))
        {
            if (text.Length == 0)
            {
                continue;
            }
            string[] parts = text.Split(':', 3);
            if (parts.Length < 3)
            {
                throw new RunscException($"invalid cgroup entry: {GoText.Quote(text)}");
            }
            if (parts[0] == "0" && parts[1].Length == 0)
            {
                return parts[2];
            }
        }
        throw new RunscException("cgroup path not found");
    }

    /// <summary>Go: VerifyGroupPath. Throws ErrInvalidGroupPath.</summary>
    public static void VerifyGroupPath(string g)
    {
        if (!g.StartsWith('/') || GoPath.Clean(g) != g || g.StartsWith("/sys/fs/cgroup", StringComparison.Ordinal))
        {
            throw ErrInvalidGroupPath;
        }
    }

    /// <summary>Go: Load(group) with the default mount point.</summary>
    public static Cgroup2Manager Load(string group) => LoadAt("/sys/fs/cgroup", group);

    /// <summary>Go: Load(group, WithMountpoint(mountpoint)).</summary>
    public static Cgroup2Manager LoadAt(string mountpoint, string group)
    {
        VerifyGroupPath(group);
        return new Cgroup2Manager(GoPath.Join(mountpoint, group));
    }

    /// <summary>
    /// Watches memory.events and reports each change until the group empties
    /// or an error ends the watch (Go: EventChan). The error channel receives
    /// at most one error and then completes.
    /// </summary>
    public (ChannelReader<Cgroup2Event> Events, ChannelReader<Exception> Errors) EventChan()
    {
        var ec = Channel.CreateUnbounded<Cgroup2Event>();
        var errCh = Channel.CreateBounded<Exception>(1);
        var t = new Thread(() => WaitForEvents(ec.Writer, errCh.Writer)) { IsBackground = true, Name = "cgroup2-events" };
        t.Start();
        return (ec.Reader, errCh.Reader);
    }

    private void WaitForEvents(ChannelWriter<Cgroup2Event> ec, ChannelWriter<Exception> errCh)
    {
        try
        {
            int fd = MemoryEventFD();
            try
            {
                byte[] buffer = new byte[16 * 10];
                while (true)
                {
                    long n = Posix.Read(fd, buffer);
                    if (n == -(long)Errno.EINTR)
                    {
                        continue;
                    }
                    if (n < 0)
                    {
                        errCh.TryWrite(new GoSyscallError(HostErrno.FromResult(n)));
                        return;
                    }
                    if (n < 16)
                    {
                        continue;
                    }
                    Dictionary<string, ulong> kv;
                    try
                    {
                        kv = ReadKV(GoPath.Join(Path, "memory.events"));
                    }
                    catch (Exception e) when (e is IOException or RunscException)
                    {
                        if (GoOs.TryStat(GoPath.Join(Path, "memory.events"), out _, follow: false) != Errno.ENOENT)
                        {
                            errCh.TryWrite(e);
                        }
                        return;
                    }
                    ec.TryWrite(new Cgroup2Event(kv.GetValueOrDefault("low"), kv.GetValueOrDefault("high"), kv.GetValueOrDefault("max"),
                        kv.GetValueOrDefault("oom"), kv.GetValueOrDefault("oom_kill")));
                    if (IsEmpty())
                    {
                        return;
                    }
                }
            }
            finally
            {
                Posix.Close(fd);
            }
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            errCh.TryWrite(e);
        }
        finally
        {
            errCh.TryComplete();
        }
    }

    // Go: MemoryEventFD. Returns an inotify descriptor watching memory.events
    // and cgroup.events.
    private int MemoryEventFD()
    {
        long fd = Posix.Syscall6(Sysno.InotifyInit1, 0x80000 /* IN_CLOEXEC */, 0, 0, 0, 0, 0);
        if (fd < 0)
        {
            throw new RunscException($"failed to create inotify fd: {HostErrno.FromResult(fd).HostMessage()}");
        }
        foreach (string name in (ReadOnlySpan<string>)["memory.events", "cgroup.events"])
        {
            string p = GoPath.Join(Path, name);
            byte[] cp = GoOs.CString(p);
            long r = Posix.SyscallPtr2(Sysno.InotifyAddWatch, (ulong)fd, cp, 2 /* IN_MODIFY */);
            if (r < 0)
            {
                Posix.Close((int)fd);
                throw new RunscException($"failed to add inotify watch for {GoText.Quote(p)}: {HostErrno.FromResult(r).HostMessage()}");
            }
        }
        return (int)fd;
    }

    private bool IsEmpty()
    {
        try
        {
            return ReadKV(GoPath.Join(Path, "cgroup.events")).GetValueOrDefault("populated") == 0;
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            return false;
        }
    }

    // Go: readKVStatsFile.
    internal static Dictionary<string, ulong> ReadKV(string path)
    {
        var kv = new Dictionary<string, ulong>(StringComparer.Ordinal);
        foreach (string line in System.Text.Encoding.UTF8.GetString(GoOs.ReadFile(path)).Split('\n'))
        {
            string[] f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (f.Length == 2 && ulong.TryParse(f[1], System.Globalization.CultureInfo.InvariantCulture, out ulong v))
            {
                kv[f[0]] = v;
            }
        }
        return kv;
    }
}

/// <summary>Go: cgroup1.State.</summary>
public enum Cgroup1State
{
    Unknown,
    Thawed,
    Frozen,
    Freezing,
    Deleted,
}

/// <summary>
/// A cgroup v1 group, reduced to its memory controller (Go: cgroup1.Cgroup
/// as the OOM epoller uses it: OOMEventFD and State).
/// </summary>
public sealed class Cgroup1
{
    private readonly string _memory;

    private Cgroup1(string memory) => _memory = memory;

    /// <summary>
    /// Loads the cgroup of pid from /proc/pid/cgroup (Go:
    /// cgroup1.Load(cgroup1.PidPath(pid))). Throws when it has no memory controller.
    /// </summary>
    public static Cgroup1 LoadPid(long pid)
    {
        byte[] data = GoOs.ReadFile($"/proc/{pid}/cgroup");
        foreach (string text in System.Text.Encoding.UTF8.GetString(data).Split('\n'))
        {
            string[] parts = text.Split(':', 3);
            if (parts.Length == 3 && parts[1].Split(',').Contains("memory"))
            {
                return new Cgroup1(GoPath.Join("/sys/fs/cgroup/memory", parts[2]));
            }
        }
        throw new RunscException("cgroups: cgroup mountpoint does not exist");
    }

    /// <summary>
    /// Registers an eventfd for OOM notifications of the memory controller
    /// (Go: OOMEventFD). Returns the eventfd. Throws on failure.
    /// </summary>
    public int OOMEventFD()
    {
        long efd = Posix.Syscall6(Sysno.Eventfd2, 0, 0x80000 /* EFD_CLOEXEC */, 0, 0, 0, 0);
        if (efd < 0)
        {
            throw new GoSyscallError(HostErrno.FromResult(efd));
        }
        try
        {
            using GoFile f = GoOs.OpenFile(GoPath.Join(_memory, "memory.oom_control"), 0, 0);
            GoOs.WriteFile(GoPath.Join(_memory, "cgroup.event_control"), System.Text.Encoding.ASCII.GetBytes($"{efd} {f.Fd}"), 0x1B0 /* 0660 */);
        }
        catch
        {
            Posix.Close((int)efd);
            throw;
        }
        return (int)efd;
    }

    /// <summary>Deleted once the memory directory is gone (Go: State).</summary>
    public Cgroup1State State() => GoOs.TryStat(_memory, out _) == Errno.ENOENT ? Cgroup1State.Deleted : Cgroup1State.Thawed;
}
