// Port of pkg/sentry/seccheck/metadata.go, metadata_amd64.go,
// metadata_arm64.go, and syscall.go: the registry of points and sinks.

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Sentry.Seccheck.Sinks.Null;
using Gvx.Sentry.Seccheck.Sinks.Remote;

namespace Gvx.Sentry.Seccheck;

/// <summary>The kind of a syscall point (Go: SyscallType).</summary>
public enum SyscallType : long
{
    /// <summary>Schematized enter.</summary>
    Enter = 0,
    /// <summary>Schematized exit.</summary>
    Exit,
    /// <summary>Raw enter.</summary>
    RawEnter,
    /// <summary>Raw exit.</summary>
    RawExit,
}

/// <summary>Notified when syscall point enablement may have changed.</summary>
public interface ISyscallFlagListener
{
    /// <summary>Called with the State lock held; must be fast and not re-enter State.</summary>
    void UpdateSecCheck(State state);
}

/// <summary>An optional or context field that a point can collect.</summary>
public readonly record struct FieldDesc(Field ID, string Name);

/// <summary>A Point that can be configured.</summary>
public sealed record PointDesc(Point ID, string Name, FieldDesc[]? OptionalFields, FieldDesc[]? ContextFields);

/// <summary>Sink setup, run outside the sandbox; may return an endpoint to donate to the sink.</summary>
public delegate GoError? SinkSetup(Dictionary<string, object?>? config, out ISinkEndpoint? endpoint);

/// <summary>Creates a sink from its opaque JSON config and the endpoint from Setup.</summary>
public delegate GoError? SinkNew(Dictionary<string, object?>? config, ISinkEndpoint? endpoint, out ISink? sink);

/// <summary>A sink that can be configured.</summary>
public sealed record SinkDesc(string Name, SinkSetup? Setup, SinkNew New);

/// <summary>
/// The endpoint a sink writes to (Go: the *fd.FD or *os.File that Setup
/// returns). Host socket I/O stays behind this interface.
/// </summary>
public interface ISinkEndpoint : IDisposable
{
    /// <summary>
    /// Sends one message without blocking (sendmsg with MSG_DONTWAIT and
    /// MSG_NOSIGNAL). Returns EAGAIN when the peer cannot take it now.
    /// </summary>
    Errno Send(ReadOnlySpan<byte> message);
}

/// <summary>Package-level functions and state of pkg/sentry/seccheck.</summary>
public static partial class Seccheck
{
    internal const int PointLengthBeforeSyscalls = 6;
    internal const int SyscallTypesCount = 4;
    internal const int SyscallPoints = (Gvx.Abi.Sentry.Sentry.MaxSyscallNum + 1) * SyscallTypesCount;

    /// <summary>The global state that every checkpoint consults (Go: Global).</summary>
    public static readonly State Global = new();

    /// <summary>
    /// All trace points available, keyed by name. Empty until Initialize runs.
    /// Guard writes with <see cref="RegistryLock"/>.
    /// </summary>
    public static readonly Dictionary<string, PointDesc> Points = [];

    /// <summary>
    /// All registered sinks. The null and remote sinks are always registered,
    /// as if their Go packages were imported.
    /// </summary>
    public static readonly Dictionary<string, SinkDesc> Sinks = new()
    {
        [NullSink.SinkName] = NullSink.Desc,
        [RemoteSink.SinkName] = RemoteSink.Desc,
    };

    private static readonly Lock RegistryLock = new();
    private static bool s_initialized;

    private static bool s_arm64;

    /// <summary>GetPointForSyscall: the Point for a syscall number and type.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Point GetPointForSyscall(SyscallType typ, ulong sysno) =>
        (Point)(sysno * SyscallTypesCount + (ulong)typ + PointLengthBeforeSyscalls);

    /// <summary>Registers a sink. Throws if the name is taken.</summary>
    public static void RegisterSink(SinkDesc sink)
    {
        if (!Sinks.TryAdd(sink.Name, sink))
        {
            throw new InvalidOperationException($"Sink {GoText.Quote(sink.Name)} already registered");
        }
    }

    /// <summary>Fills Points with every trace point of the host architecture, once.</summary>
    public static void Initialize() => Initialize(RuntimeInformation.ProcessArchitecture == Architecture.Arm64);

    /// <summary>
    /// Fills Points with the trace points of one architecture, once. Go
    /// registers the build architecture's syscall points; tests replaying
    /// amd64 goldens pick amd64 on every host. Returns whether the registry
    /// holds the requested architecture's points.
    /// </summary>
    internal static bool Initialize(bool arm64)
    {
        lock (RegistryLock)
        {
            if (s_initialized)
            {
                return s_arm64 == arm64;
            }
            foreach (PointDesc p in BuildPoints(arm64))
            {
                RegisterPoint(Points, p);
            }
            s_arm64 = arm64;
            s_initialized = true;
            return true;
        }
    }

    internal static readonly FieldDesc[] DefaultContextFields =
    [
        new(Field.CtxtTime, "time"),
        new(Field.CtxtThreadID, "thread_id"),
        new(Field.CtxtThreadStartTime, "task_start_time"),
        new(Field.CtxtThreadGroupID, "group_id"),
        new(Field.CtxtThreadGroupStartTime, "thread_group_start_time"),
        new(Field.CtxtContainerID, "container_id"),
        new(Field.CtxtCredentials, "credentials"),
        new(Field.CtxtCwd, "cwd"),
        new(Field.CtxtProcessName, "process_name"),
        new(Field.CtxtParentThreadGroupID, "parent_thread_group_id"),
        new(Field.CtxtIsExecSession, "is_exec_session"),
    ];

    private static readonly FieldDesc[] FdPath = [new(Field.SyscallPath, "fd_path")];
    private static readonly FieldDesc[] Envv = [new(Field.SyscallExecveEnvv, "envv")];
    private static readonly FieldDesc[] FdPathEnvv = [new(Field.SyscallPath, "fd_path"), new(Field.SyscallExecveEnvv, "envv")];

    private const int LastSyscallInTable = 471;

    // metadata_amd64.go, in registration order.
    private static readonly (int Sysno, string Name, FieldDesc[]? Fields)[] Amd64Syscalls =
    [
        (0, "read", FdPath), (1, "write", FdPath), (2, "open", null), (3, "close", FdPath),
        (9, "mmap", FdPath), (17, "pread64", FdPath), (18, "pwrite64", FdPath), (19, "readv", FdPath),
        (20, "writev", FdPath), (22, "pipe", null), (32, "dup", FdPath), (33, "dup2", FdPath),
        (41, "socket", null), (42, "connect", FdPath), (43, "accept", FdPath), (49, "bind", FdPath),
        (50, "listen", FdPath), (53, "socketpair", null), (56, "clone", null), (57, "fork", null),
        (58, "vfork", null), (59, "execve", Envv), (72, "fcntl", FdPath), (85, "creat", FdPath),
        (80, "chdir", null), (81, "fchdir", FdPath), (101, "ptrace", null), (105, "setuid", null),
        (106, "setgid", null), (112, "setsid", null), (117, "setresuid", null), (119, "setresgid", null),
        (161, "chroot", null), (253, "inotify_init", null), (254, "inotify_add_watch", FdPath), (255, "inotify_rm_watch", FdPath),
        (257, "openat", FdPath), (282, "signalfd", FdPath), (283, "timerfd_create", null), (284, "eventfd", null),
        (286, "timerfd_settime", FdPath), (287, "timerfd_gettime", FdPath), (288, "accept4", FdPath), (289, "signalfd4", FdPath),
        (290, "eventfd2", null), (292, "dup3", FdPath), (293, "pipe2", null), (294, "inotify_init1", null),
        (295, "preadv", FdPath), (296, "pwritev", FdPath), (302, "prlimit64", null), (322, "execveat", FdPathEnvv),
        (327, "preadv2", FdPath), (328, "pwritev2", FdPath),
    ];

    // metadata_arm64.go, in registration order.
    private static readonly (int Sysno, string Name, FieldDesc[]? Fields)[] Arm64Syscalls =
    [
        (19, "eventfd2", null), (23, "dup", FdPath), (24, "dup3", FdPath), (25, "fcntl", FdPath),
        (26, "inotify_init1", null), (27, "inotify_add_watch", FdPath), (28, "inotify_rm_watch", FdPath), (49, "chdir", null),
        (50, "fchdir", FdPath), (51, "chroot", null), (56, "openat", FdPath), (57, "close", FdPath),
        (59, "pipe2", null), (63, "read", FdPath), (64, "write", FdPath), (65, "readv", FdPath),
        (66, "writev", FdPath), (67, "pread64", FdPath), (68, "pwrite64", FdPath), (69, "preadv", FdPath),
        (70, "pwritev", FdPath), (74, "signalfd4", FdPath), (85, "timerfd_create", null), (86, "timerfd_settime", FdPath),
        (87, "timerfd_gettime", FdPath), (117, "ptrace", null), (144, "setgid", null), (146, "setuid", null),
        (147, "setresuid", null), (149, "setresgid", null), (157, "setsid", null), (198, "socket", null),
        (199, "socketpair", null), (200, "bind", FdPath), (201, "listen", FdPath), (202, "accept", FdPath),
        (203, "connect", FdPath), (220, "clone", null), (221, "execve", Envv), (222, "mmap", FdPath),
        (242, "accept4", FdPath), (261, "prlimit64", null), (281, "execveat", FdPathEnvv), (286, "preadv2", FdPath),
        (287, "pwritev2", FdPath),
    ];

    /// <summary>Every point of one architecture, in Go registration order (genericInit, then archInit).</summary>
    internal static List<PointDesc> BuildPoints(bool arm64)
    {
        var pts = new List<PointDesc>
        {
            new(Point.ContainerStart, "container/start", [new(Field.ContainerStartEnv, "env")], DefaultContextFields),
            new(Point.Clone, "sentry/clone", null, DefaultContextFields),
            new(Point.Execve, "sentry/execve",
            [
                new(Field.SentryExecveBinaryInfo, "binary_info"),
                new(Field.SentryExecveBinarySHA256, "binary_sha256"),
                new(Field.SentryExecveBinarySHA1, "binary_sha1"),
                new(Field.SentryExecveFdInfo, "fd_info"),
                new(Field.SentryExecvePipeProcInfo, "pipe_proc_info"),
            ], DefaultContextFields),
            new(Point.ExitNotifyParent, "sentry/exit_notify_parent", null,
            [
                new(Field.CtxtTime, "time"),
                new(Field.CtxtThreadID, "thread_id"),
                new(Field.CtxtThreadStartTime, "task_start_time"),
                new(Field.CtxtThreadGroupID, "group_id"),
                new(Field.CtxtThreadGroupStartTime, "thread_group_start_time"),
                new(Field.CtxtContainerID, "container_id"),
                new(Field.CtxtCredentials, "credentials"),
                new(Field.CtxtProcessName, "process_name"),
                new(Field.CtxtParentThreadGroupID, "parent_thread_group_id"),
            ]),
            new(Point.TaskExit, "sentry/task_exit", null, DefaultContextFields),
            new(Point.Mmap, "sentry/mmap", null, DefaultContextFields),
        };
        foreach (var (sysno, name, fields) in arm64 ? Arm64Syscalls : Amd64Syscalls)
        {
            AddSyscallPoint(pts, SyscallType.Enter, (ulong)sysno, name, fields);
        }
        for (int i = 0; i <= LastSyscallInTable; i++)
        {
            AddSyscallPoint(pts, SyscallType.RawEnter, (ulong)i, "sysno/" + i.ToString(System.Globalization.CultureInfo.InvariantCulture), null);
        }
        return pts;
    }

    private static void AddSyscallPoint(List<PointDesc> pts, SyscallType typ, ulong sysno, string name, FieldDesc[]? fields)
    {
        // path.Join("syscall", name, "enter"): names here are clean relative paths.
        pts.Add(new PointDesc(GetPointForSyscall(typ, sysno), "syscall/" + name + "/enter", fields, DefaultContextFields));
        pts.Add(new PointDesc(GetPointForSyscall(typ + 1, sysno), "syscall/" + name + "/exit", fields, DefaultContextFields));
    }

    private static void RegisterPoint(Dictionary<string, PointDesc> points, PointDesc pt)
    {
        if (points.ContainsKey(pt.Name))
        {
            throw new InvalidOperationException($"Point {GoText.Quote(pt.Name)} already registered");
        }
        GoError? err = ValidateFields(pt.OptionalFields) ?? ValidateFields(pt.ContextFields);
        if (err is not null)
        {
            throw new InvalidOperationException(err.Message);
        }
        points[pt.Name] = pt;
    }

    /// <summary>Checks that fields have unique names and IDs.</summary>
    internal static GoError? ValidateFields(FieldDesc[]? fields)
    {
        if (fields is null)
        {
            return null;
        }
        for (int i = 0; i < fields.Length; i++)
        {
            FieldDesc f = fields[i];
            for (int j = 0; j < i; j++)
            {
                if (f.Name == fields[j].Name)
                {
                    return new GoError($"field {GoText.Quote(f.Name)} has repeated name with field {GoText.Quote(fields[j].Name)}");
                }
            }
            for (int j = 0; j < i; j++)
            {
                if (f.ID == fields[j].ID)
                {
                    return new GoError($"field {GoText.Quote(f.Name)} has repeated ID ({(ulong)f.ID}) with field {GoText.Quote(fields[j].Name)}");
                }
            }
        }
        return null;
    }
}
