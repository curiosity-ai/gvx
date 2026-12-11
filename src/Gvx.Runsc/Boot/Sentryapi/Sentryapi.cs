// Port of runsc/boot/sentryapi: sentryapi.go, cgroups.go, debug.go, fs.go,
// logging.go, metrics.go, pprof.go, usage.go (method names), loader.go,
// fscheckpoint.go, restore.go, seccheck.go, and vfs.go.
//
// The package is the API that runsc uses to talk to the sentry process over
// the urpc control socket.

using System.Text;
using System.Text.Json;
using Gvx.Errors;
using Gvx.Sentry.Seccheck;
using Gvx.Specs;
using Gvx.State.Statefile;
using Gvx.Tcpip;
using SpecUtil = Gvx.Runsc.Specutils.Specutils;

namespace Gvx.Runsc.Boot.Sentryapi;

/// <summary>The runtime state of a container (Go: ContainerRuntimeState).</summary>
public enum ContainerRuntimeState : long
{
    /// <summary>Used in case of error.</summary>
    RuntimeStateInvalid,

    /// <summary>The container is being created but has not started.</summary>
    RuntimeStateCreating,

    /// <summary>The container is running.</summary>
    RuntimeStateRunning,

    /// <summary>The container has stopped.</summary>
    RuntimeStateStopped,
}

/// <summary>
/// A mapping from a guest to a host file descriptor that does not imply
/// ownership (Go: FDMapping).
/// </summary>
public struct FDMapping
{
    public long Guest;
    public long Host;
}

/// <summary>Package constants and functions of runsc/boot/sentryapi.</summary>
public static partial class Sentryapi
{
    // cgroups.go
    public const string CgroupsReadControlFiles = "Cgroups.ReadControlFiles";
    public const string CgroupsWriteControlFiles = "Cgroups.WriteControlFiles";

    // debug.go
    public const string DebugStacks = "debug.Stacks";

    // fs.go
    public const string FsTarRootfsUpperLayer = "Fs.TarRootfsUpperLayer";
    public const string FsRead = "Fs.Read";

    // logging.go
    public const string LoggingChange = "Logging.Change";

    // metrics.go
    public const string MetricsGetRegistered = "Metrics.GetRegisteredMetrics";
    public const string MetricsExport = "Metrics.Export";

    // pprof.go
    public const string ProfileCPU = "Profile.CPU";
    public const string ProfileHeap = "Profile.Heap";
    public const string ProfileGoroutine = "Profile.Goroutine";
    public const string ProfileBlock = "Profile.Block";
    public const string ProfileMutex = "Profile.Mutex";
    public const string ProfileTrace = "Profile.Trace";

    // usage.go
    public const string UsageCollect = "Usage.Collect";
    public const string UsageUsageFD = "Usage.UsageFD";

    // events.go
    public const string ContMgrEvent = "containerManager.Event";

    // network.go
    public const string NetworkCreateLinksAndRoutes = "Network.CreateLinksAndRoutes";
    public const string NetworkInitPluginStack = "Network.InitPluginStack";

    // controller.go
    public const string ContMgrRootContainerStart = "containerManager.StartRoot";
    public const string ContMgrProcesses = "containerManager.Processes";
    public const string ContMgrCreateSubcontainer = "containerManager.CreateSubcontainer";
    public const string ContMgrStartSubcontainer = "containerManager.StartSubcontainer";
    public const string ContMgrDestroySubcontainer = "containerManager.DestroySubcontainer";
    public const string ContMgrExecuteAsync = "containerManager.ExecuteAsync";
    public const string ContMgrCheckpoint = "containerManager.Checkpoint";
    public const string ContMgrPortForward = "containerManager.PortForward";
    public const string ContMgrRestore = "containerManager.Restore";
    public const string ContMgrRestoreSubcontainer = "containerManager.RestoreSubcontainer";
    public const string ContMgrPause = "containerManager.Pause";
    public const string ContMgrResume = "containerManager.Resume";
    public const string ContMgrWait = "containerManager.Wait";
    public const string ContMgrWaitPID = "containerManager.WaitPID";
    public const string ContMgrWaitCheckpoint = "containerManager.WaitCheckpoint";
    public const string ContMgrWaitRestore = "containerManager.WaitRestore";
    public const string ContMgrWaitFSCheckpoint = "containerManager.WaitFSCheckpoint";
    public const string ContMgrWaitFSRestore = "containerManager.WaitFSRestore";
    public const string ContMgrSignal = "containerManager.Signal";
    public const string ContMgrCreateTraceSession = "containerManager.CreateTraceSession";
    public const string ContMgrDeleteTraceSession = "containerManager.DeleteTraceSession";
    public const string ContMgrListTraceSessions = "containerManager.ListTraceSessions";
    public const string ContMgrProcfsDump = "containerManager.ProcfsDump";
    public const string ContMgrDrainDentryCache = "containerManager.DrainDentryCache";
    public const string ContMgrMount = "containerManager.Mount";
    public const string ContMgrContainerRuntimeState = "containerManager.ContainerRuntimeState";
    public const string ContMgrFSSave = "containerManager.FSSave";
    public const string ContMgrGetSavings = "containerManager.GetSavings";
    public const string ContMgrSetNetworkArgs = "containerManager.SetNetworkArgs";
    public const string ContMgrGetNetworkConfig = "containerManager.GetNetworkConfig";

    // vfs.go: supported filesystems that map to different internal filesystems.
    public const string Bind = "bind";
    public const string Nonefs = "none";

    // fscheckpoint.go
    public const string AnnotationFSCheckpointPrefix = "dev.gvisor.internal.fscheckpoint.";

    /// <summary>The directory for filesystem checkpoint files triggered from inside the sandbox.</summary>
    public const string AnnotationFSCheckpointPath = AnnotationFSCheckpointPrefix + "path";

    /// <summary>Whether filesystem checkpoint I/O triggered through /proc/gvisor uses O_DIRECT.</summary>
    public const string AnnotationFSCheckpointDirect = AnnotationFSCheckpointPrefix + "direct";

    /// <summary>A comma-separated list of paths inside the containers to save.</summary>
    public const string AnnotationFSCheckpointPaths = AnnotationFSCheckpointPrefix + "paths";

    // restore.go

    /// <summary>The save metadata key for the sandbox's CPU features.</summary>
    public const string CPUFeaturesKey = "cpu_features";

    public const string AnnotationCheckpointPrefix = "dev.gvisor.internal.checkpoint.";

    /// <summary>The directory for checkpoint files triggered from inside the sandbox.</summary>
    public const string AnnotationCheckpointPath = AnnotationCheckpointPrefix + "path";

    /// <summary>The checkpoint compression; defaults to best speed.</summary>
    public const string AnnotationCheckpointCompression = AnnotationCheckpointPrefix + "compression";

    /// <summary>Whether checkpoint I/O uses O_DIRECT; defaults to false.</summary>
    public const string AnnotationCheckpointDirect = AnnotationCheckpointPrefix + "direct";

    /// <summary>Returns the filesystem checkpoint path annotation, or "" (Go: GetAnnotationFSCheckpointPath).</summary>
    public static string GetAnnotationFSCheckpointPath(Spec spec) => Annotation(spec, AnnotationFSCheckpointPath);

    /// <summary>Reports whether filesystem checkpoint I/O uses O_DIRECT (Go: GetAnnotationFSCheckpointDirect).</summary>
    public static bool GetAnnotationFSCheckpointDirect(Spec spec) => SpecUtil.AnnotationToBool(spec, AnnotationFSCheckpointDirect);

    /// <summary>Returns the filesystem checkpoint target paths, or null (Go: GetAnnotationFSCheckpointPaths).</summary>
    public static string[]? GetAnnotationFSCheckpointPaths(Spec spec)
    {
        string annot = Annotation(spec, AnnotationFSCheckpointPaths);
        return annot.Length == 0 ? null : annot.Split(',');
    }

    /// <summary>
    /// Returns the checkpoint path annotation, or "" (Go:
    /// GetAnnotationCheckpointPath). Throws when autosave is also set.
    /// </summary>
    public static string GetAnnotationCheckpointPath(Config conf, Spec spec)
    {
        string path = Annotation(spec, AnnotationCheckpointPath);
        if (path.Length != 0 && conf.TestOnlyAutosaveImagePath.Length != 0)
        {
            throw new InvalidOperationException($"autosave is not supported with {GoText.Quote(AnnotationCheckpointPath)} annotation");
        }
        return path;
    }

    /// <summary>Returns the checkpoint compression annotation (Go: GetAnnotationCheckpointCompression).</summary>
    public static CompressionLevel GetAnnotationCheckpointCompression(Spec spec) =>
        Statefile.CompressionLevelFromString(Annotation(spec, AnnotationCheckpointCompression));

    /// <summary>Reports whether checkpoint I/O uses O_DIRECT (Go: GetAnnotationCheckpointDirect).</summary>
    public static bool GetAnnotationCheckpointDirect(Spec spec) => SpecUtil.AnnotationToBool(spec, AnnotationCheckpointDirect);

    private static string Annotation(Spec spec, string key) =>
        spec.Annotations is not null && spec.Annotations.TryGetValue(key, out string? v) ? v : "";

    /// <summary>
    /// Returns the path of the self filestore file of a mount for a sandbox
    /// (Go: SelfFilestorePath).
    /// </summary>
    public static string SelfFilestorePath(string mountSrc, string sandboxID) => GoPath.Join(mountSrc, SelfFilestoreName(sandboxID));

    /// <summary>Returns the name of the self filestore file for a sandbox (Go: SelfFilestoreName).</summary>
    public static string SelfFilestoreName(string sandboxID) => Gvx.Fsutil.Fsutil.SelfFilestorePrefix + sandboxID;

    /// <summary>Loads an InitConfig from a JSON file (Go: LoadInitConfig).</summary>
    public static InitConfig LoadInitConfig(string path) => ReadInitConfig(File.ReadAllBytes(path));

    /// <summary>
    /// Decodes an InitConfig with unknown fields disallowed (Go:
    /// ReadInitConfig). Throws with Go's error text.
    /// </summary>
    public static InitConfig ReadInitConfig(ReadOnlySpan<byte> json) => InitConfig.Decode(json);

    // net.IP helpers.

    /// <summary>net.IP.String: dotted quad for IPv4 and IPv4-mapped addresses, RFC 5952 for IPv6, "&lt;nil&gt;" for nil.</summary>
    public static string IPString(byte[]? ip)
    {
        if (ip is null || ip.Length == 0)
        {
            return "";
        }
        if (ip.Length == 16 && IsV4Mapped(ip))
        {
            return Address.AddrFrom4Slice(ip.AsSpan(12, 4)).ToString();
        }
        if (ip.Length is 4 or 16)
        {
            return Address.AddrFromSlice(ip).ToString();
        }
        return "?" + Convert.ToHexStringLower(ip);
    }

    /// <summary>net.IP.String as fmt prints it: "&lt;nil&gt;" for an empty address.</summary>
    public static string IPFormat(byte[]? ip) => ip is null || ip.Length == 0 ? "<nil>" : IPString(ip);

    private static bool IsV4Mapped(ReadOnlySpan<byte> ip) =>
        ip[..10].IndexOfAnyExcept((byte)0) < 0 && ip[10] == 0xff && ip[11] == 0xff;

    /// <summary>net.ParseIP: 16 bytes for IPv4 and IPv6, or null.</summary>
    public static byte[]? ParseIP(string s)
    {
        if (s.Contains('%') || !System.Net.IPAddress.TryParse(s, out System.Net.IPAddress? a))
        {
            return null;
        }
        if (a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            // Go accepts only canonical dotted quads.
            string[] parts = s.Split('.');
            if (parts.Length != 4 || parts.Any(p => p.Length == 0 || p.Length > 3 || (p.Length > 1 && p[0] == '0') || !p.All(char.IsAsciiDigit)))
            {
                return null;
            }
            byte[] v4 = a.GetAddressBytes();
            return [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, v4[0], v4[1], v4[2], v4[3]];
        }
        return a.GetAddressBytes();
    }

    internal static ReadOnlySpan<byte> Raw(JsonDocument doc)
    {
        var buf = new System.Buffers.ArrayBufferWriter<byte>();
        using (var w = new Utf8JsonWriter(buf))
        {
            doc.WriteTo(w);
        }
        return buf.WrittenSpan;
    }

    /// <summary>
    /// The default loopback link: 127.0.0.1/8 and ::1/128 on "lo", with
    /// routes for 127.0.0.0/8 and ::1/128 (Go: DefaultLoopbackLink).
    /// </summary>
    public static LoopbackLink DefaultLoopbackLink => new()
    {
        Name = "lo",
        Addresses =
        [
            new IPWithPrefix { Address = [0x7f, 0, 0, 1], PrefixLen = 8 },
            new IPWithPrefix { Address = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], PrefixLen = 128 },
        ],
        Routes =
        [
            new Route { Destination = new IPNet { IP = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0x7f, 0, 0, 0], Mask = [0xff, 0, 0, 0] } },
            new Route
            {
                Destination = new IPNet
                {
                    IP = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                    Mask = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                },
            },
        ],
    };
}

/// <summary>
/// The configuration applied at pod creation: for now, a seccheck session
/// (Go: InitConfig).
/// </summary>
public sealed class InitConfig
{
    /// <summary>The trace session to set up (JSON "trace_session").</summary>
    public SessionConfig TraceSession { get; set; } = new();

    internal static InitConfig Decode(ReadOnlySpan<byte> json)
    {
        var init = new InitConfig();
        var r = new Utf8JsonReader(json);
        try
        {
            if (!r.Read())
            {
                throw new InvalidOperationException("EOF");
            }
            if (r.TokenType == JsonTokenType.Null)
            {
                return init;
            }
            if (r.TokenType != JsonTokenType.StartObject)
            {
                throw new InvalidOperationException("json: cannot unmarshal into Go value of type sentryapi.InitConfig");
            }
            while (r.Read() && r.TokenType != JsonTokenType.EndObject)
            {
                string key = r.GetString()!;
                r.Read();
                if (!string.Equals(key, "trace_session", StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException($"json: unknown field {GoText.Quote(key)}");
                }
                long start = r.TokenStartIndex;
                r.Skip();
                ReadOnlySpan<byte> raw = json[(int)start..(int)r.BytesConsumed];
                if (SessionConfig.Decode(raw, out SessionConfig c) is { } err)
                {
                    throw new InvalidOperationException(err.Message);
                }
                init.TraceSession = c;
            }
        }
        catch (JsonException e)
        {
            throw new InvalidOperationException("invalid JSON: " + e.Message, e);
        }
        return init;
    }

    /// <summary>
    /// Performs the actions of the configuration: sets up the seccheck
    /// sinks and returns their endpoints (Go: Setup).
    /// </summary>
    public List<ISinkEndpoint?>? Setup()
    {
        if (Seccheck.SetupSinks(TraceSession.Sinks, out List<ISinkEndpoint?>? files) is { } err)
        {
            throw new InvalidOperationException(err.Message);
        }
        return files;
    }
}
