// Ports pkg/gvx/control/types.go: RPC method and capability names, policy
// filtering, and the JSON message types of the control protocol.

using Gvx.Runsc;
using Gvx.Specs;
using Gvx.Time;

namespace Gvx.GvxControl;

/// <summary>RPC method names dispatched in REQUEST envelopes.</summary>
public static class Method
{
    public const string Ping = "system.ping";
    public const string Inspect = "sandbox.inspect";
    public const string Stats = "sandbox.stats";
    public const string Events = "sandbox.events";
    public const string Pause = "lifecycle.pause";
    public const string Unpause = "lifecycle.unpause";
    public const string Stop = "lifecycle.stop";
    public const string Checkpoint = "lifecycle.checkpoint";
    public const string CheckpointStream = "lifecycle.checkpoint_stream";
    public const string ExecStart = "exec.start";
    public const string FSStat = "fs.stat";
    public const string FSExport = "fs.export";
    public const string FSImport = "fs.import";
    public const string ResourceUpdate = "resource.update";
    public const string PortList = "port.list";
    public const string PortAdd = "port.add";
    public const string PortRemove = "port.remove";
    public const string NetDial = "net.dial";
    public const string NATPolicyGet = "net.policy_get";
    public const string NATPolicySet = "net.policy_set";

    /// <summary>The C#-only HTTP egress proxy policy (docs/port/http-proxy.md).</summary>
    public const string HttpPolicyGet = "net.http_policy_get";

    /// <summary>Replaces the C#-only HTTP egress proxy policy.</summary>
    public const string HttpPolicySet = "net.http_policy_set";
    public const string UnixForward = "net.unix_forward";
    public const string UnixAccept = "net.unix_accept";
    public const string MountList = "mount.list";
    public const string MountAdd = "mount.add";
    public const string MountRemount = "mount.remount";
    public const string MountRemove = "mount.remove";
    public const string MountServe = "mount.serve";
    public const string ProcList = "proc.list";
    public const string ProcSignal = "proc.signal";
    public const string KernelLog = "kernel.log";
    public const string DebugLogLevel = "debug.log_level";
}

/// <summary>Capability identifiers advertised in HelloResponse.Capabilities.</summary>
public static class Cap
{
    public const string Ping = "system.ping";
    public const string Inspect = "sandbox.inspect";
    public const string Stats = "sandbox.stats";
    public const string Events = "sandbox.events";
    public const string Pause = "lifecycle.pause";
    public const string Stop = "lifecycle.stop";
    public const string CheckpointLocal = "checkpoint.local";
    public const string CheckpointStream = "checkpoint.stream";
    public const string Exec = "exec";
    public const string ExecTTY = "exec.tty";
    public const string FSExport = "fs.export";
    public const string FSImport = "fs.import";
    public const string ResourceMemory = "resource.memory";
    public const string ResourceCPU = "resource.cpu";
    public const string ResourcePids = "resource.pids";
    public const string ResourceNetwork = "resource.network";
    public const string ResourceTuning = "resource.tuning";
    public const string PortList = "port.list";
    public const string PortRemove = "port.remove";
    public const string PortDynamicLoopback = "port.dynamic_loopback";
    public const string PortDynamicAny = "port.dynamic_any";
    public const string PortAnyBind = "port.any_bind";
    public const string NetDial = "net.dial";
    public const string NATPolicyRead = "net.policy.read";
    public const string NATPolicyWrite = "net.policy.write";

    /// <summary>Advertised only when the C#-only HTTP proxy runs; derived from NATPolicyRead.</summary>
    public const string HttpPolicyRead = "net.http_policy.read";

    /// <summary>Advertised only when the C#-only HTTP proxy runs; derived from NATPolicyWrite.</summary>
    public const string HttpPolicyWrite = "net.http_policy.write";
    public const string UnixForward = "net.unix_forward";
    public const string MountList = "mount.list";
    public const string MountTmpfs = "mount.tmpfs";
    public const string MountRemount = "mount.remount";
    public const string MountRemove = "mount.remove";
    public const string MountVolumeAttach = "mount.volume_attach";
    public const string MountBindAttach = "mount.bind_attach";
    public const string MountBind = "mount.bind";
    public const string MountServe = "mount.serve";
    public const string ProcList = "proc.list";
    public const string ProcSignal = "proc.signal";
    public const string KernelLog = "kernel.log";
    public const string KernelLogClear = "kernel.log_clear";
    public const string Debug = "debug";
}

/// <summary>Baseline control capability sets (Go: Policy).</summary>
public static class Policy
{
    /// <summary>Every capability compatible with host lockdown.</summary>
    public const string Default = "default";

    /// <summary>Only observation and read-only export operations.</summary>
    public const string ReadOnly = "readonly";

    /// <summary>Only ping, inspect, and checkpoint operations.</summary>
    public const string CheckpointOnly = "checkpoint-only";
}

public static partial class ControlProtocol
{
    /// <summary>FeatureNetQoS advertises NAT bandwidth fields in resource updates.</summary>
    public const string FeatureNetQoS = "net_qos";

    internal static readonly string[] AllKnownCapabilities =
    [
        Cap.Ping, Cap.Inspect, Cap.Stats, Cap.Events, Cap.Pause, Cap.Stop, Cap.CheckpointLocal, Cap.CheckpointStream,
        Cap.Exec, Cap.ExecTTY, Cap.FSExport, Cap.FSImport, Cap.ResourceMemory, Cap.ResourceCPU, Cap.ResourcePids,
        Cap.ResourceNetwork, Cap.ResourceTuning, Cap.PortList, Cap.PortRemove, Cap.PortDynamicLoopback,
        Cap.PortDynamicAny, Cap.PortAnyBind, Cap.NetDial, Cap.NATPolicyRead, Cap.NATPolicyWrite, Cap.UnixForward,
        Cap.MountList, Cap.MountTmpfs, Cap.MountRemount, Cap.MountRemove, Cap.MountVolumeAttach, Cap.MountBindAttach,
        Cap.MountBind, Cap.MountServe, Cap.ProcList, Cap.ProcSignal, Cap.KernelLog, Cap.KernelLogClear, Cap.Debug,
    ];

    private static readonly HashSet<string> s_readOnly =
    [
        Cap.Ping, Cap.Inspect, Cap.Stats, Cap.Events, Cap.FSExport, Cap.PortList, Cap.NATPolicyRead, Cap.MountList,
        Cap.ProcList, Cap.KernelLog,
    ];

    private static readonly HashSet<string> s_checkpointOnly = [Cap.Ping, Cap.Inspect, Cap.CheckpointLocal, Cap.CheckpointStream];

    private static readonly Dictionary<string, string> s_methodRequiredCap = new(StringComparer.Ordinal)
    {
        [Method.Ping] = Cap.Ping,
        [Method.Inspect] = Cap.Inspect,
        [Method.Stats] = Cap.Stats,
        [Method.Events] = Cap.Events,
        [Method.Pause] = Cap.Pause,
        [Method.Unpause] = Cap.Pause,
        [Method.Stop] = Cap.Stop,
        [Method.Checkpoint] = Cap.CheckpointLocal,
        [Method.CheckpointStream] = Cap.CheckpointStream,
        [Method.ExecStart] = Cap.Exec,
        [Method.FSStat] = Cap.FSExport,
        [Method.FSExport] = Cap.FSExport,
        [Method.FSImport] = Cap.FSImport,
        [Method.ResourceUpdate] = Cap.ResourceMemory,
        [Method.PortList] = Cap.PortList,
        [Method.PortAdd] = Cap.PortDynamicLoopback,
        [Method.PortRemove] = Cap.PortRemove,
        [Method.NetDial] = Cap.NetDial,
        [Method.NATPolicyGet] = Cap.NATPolicyRead,
        [Method.NATPolicySet] = Cap.NATPolicyWrite,
        [Method.HttpPolicyGet] = Cap.HttpPolicyRead,
        [Method.HttpPolicySet] = Cap.HttpPolicyWrite,
        [Method.UnixForward] = Cap.UnixForward,
        [Method.UnixAccept] = Cap.UnixForward,
        [Method.MountList] = Cap.MountList,
        [Method.MountAdd] = Cap.MountTmpfs,
        [Method.MountRemount] = Cap.MountRemount,
        [Method.MountRemove] = Cap.MountRemove,
        [Method.MountServe] = Cap.MountServe,
        [Method.ProcList] = Cap.ProcList,
        [Method.ProcSignal] = Cap.ProcSignal,
        [Method.KernelLog] = Cap.KernelLog,
        [Method.DebugLogLevel] = Cap.Debug,
    };

    // strings.ToLower and strings.TrimSpace over Go's Unicode tables.
    private static string Norm(string raw) => GoText.TrimSpace(raw).ToLowerInvariant();

    /// <summary>
    /// ValidateDisableList: every entry must name a known capability or a
    /// capability group prefix.
    /// </summary>
    public static void ValidateDisableList(IEnumerable<string>? disabled)
    {
        foreach (string raw in disabled ?? [])
        {
            string d = Norm(raw);
            if (d.Length == 0)
            {
                continue;
            }
            bool matched = false;
            foreach (string capName in AllKnownCapabilities)
            {
                if (capName == d || capName.StartsWith(d + ".", StringComparison.Ordinal))
                {
                    matched = true;
                    break;
                }
            }
            if (!matched)
            {
                throw new RunscException($"unknown control capability or group {GoText.Quote(raw)} in disable list");
            }
        }
    }

    /// <summary>ParsePolicy: an empty string selects the default policy.</summary>
    public static string ParsePolicy(string raw)
    {
        string p = Norm(raw);
        return p switch
        {
            "" or Policy.Default => Policy.Default,
            Policy.ReadOnly or Policy.CheckpointOnly => p,
            _ => throw new RunscException($"unsupported control policy {GoText.Quote(raw)} (want default, readonly, or checkpoint-only)"),
        };
    }

    /// <summary>
    /// FilterCapabilities: intersects available capabilities with the policy
    /// and the disable entries (exact names or group prefixes). The result is
    /// sorted without duplicates.
    /// </summary>
    public static List<string> FilterCapabilities(IReadOnlyList<string>? available, string policy, IReadOnlyList<string>? disabled)
    {
        if (policy.Length == 0)
        {
            policy = Policy.Default;
        }
        var outList = new List<string>(available?.Count ?? 0);
        foreach (string capName in available ?? [])
        {
            if (policy == Policy.ReadOnly && !s_readOnly.Contains(capName))
            {
                continue;
            }
            if (policy == Policy.CheckpointOnly && !s_checkpointOnly.Contains(capName))
            {
                continue;
            }
            if (CapDisabled(capName, disabled))
            {
                continue;
            }
            outList.Add(capName);
        }
        // slices.Sort orders strings by bytes; UTF-16 ordinal order matches it
        // outside surrogates, and Compact needs only equal runs.
        outList.Sort(GoText.CompareUtf8);
        for (int i = outList.Count - 1; i > 0; i--)
        {
            if (outList[i] == outList[i - 1])
            {
                outList.RemoveAt(i);
            }
        }
        return outList;
    }

    internal static bool CapDisabled(string capName, IReadOnlyList<string>? disabled)
    {
        foreach (string raw in disabled ?? [])
        {
            string d = Norm(raw);
            if (d.Length == 0)
            {
                continue;
            }
            if (capName == d || capName.StartsWith(d + ".", StringComparison.Ordinal))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>MethodAllowed reports whether method is permitted under caps.</summary>
    public static bool MethodAllowed(string method, IReadOnlyList<string>? caps)
    {
        caps ??= [];
        if (method == Method.ResourceUpdate)
        {
            return caps.Contains(Cap.ResourceMemory) || caps.Contains(Cap.ResourceCPU) || caps.Contains(Cap.ResourcePids) ||
                caps.Contains(Cap.ResourceNetwork) || caps.Contains(Cap.ResourceTuning);
        }
        if (method == Method.PortAdd)
        {
            return caps.Contains(Cap.PortDynamicLoopback) || caps.Contains(Cap.PortDynamicAny) || caps.Contains(Cap.PortAnyBind);
        }
        if (method == Method.MountAdd)
        {
            return caps.Contains(Cap.MountTmpfs) || caps.Contains(Cap.MountVolumeAttach) || caps.Contains(Cap.MountBindAttach) ||
                caps.Contains(Cap.MountBind);
        }
        return s_methodRequiredCap.TryGetValue(method, out string? req) && caps.Contains(req);
    }
}

/// <summary>Canonical Linux values that rpcfs payloads carry across host OSes.</summary>
public static class LinuxWire
{
    public const uint OExcl = 0x80; // 0o200
    public const uint SIFMT = 0xF000; // 0o170000
    public const uint SIFDIR = 0x4000; // 0o040000
    public const uint SIFREG = 0x8000; // 0o100000
    public const uint SIFLNK = 0xA000; // 0o120000

    public const uint InModify = 0x00000002;
    public const uint InAttrib = 0x00000004;
    public const uint InMovedFrom = 0x00000040;
    public const uint InMovedTo = 0x00000080;
    public const uint InCreate = 0x00000100;
    public const uint InDelete = 0x00000200;
    public const uint InDeleteSelf = 0x00000400;
    public const uint InIsDir = 0x40000000;

    public const int EPERM = 1;
    public const int ENOENT = 2;
    public const int EIO = 5;
    public const int EACCES = 13;
    public const int EBUSY = 16;
    public const int EEXIST = 17;
    public const int EXDEV = 18;
    public const int ENOTDIR = 20;
    public const int EISDIR = 21;
    public const int EINVAL = 22;
    public const int ENOSPC = 28;
    public const int EROFS = 30;
    public const int ENAMETOOLONG = 36;
    public const int ENOTEMPTY = 39;
    public const int ELOOP = 40;
    public const int EOPNOTSUPP = 95;
}

[GoName("control.HelloRequest")]
public sealed class HelloRequest : GoStruct
{
    [Json("version")]
    [GoType("int")]
    public long Version;

    [Json("token", omitEmpty: true)]
    public string Token = "";

    [Json("client", omitEmpty: true)]
    public string Client = "";

    [Json("features", omitEmpty: true)]
    public List<string>? Features;
}

[GoName("control.HelloResponse")]
public sealed class HelloResponse : GoStruct
{
    [Json("ok")]
    public bool OK;

    [Json("version")]
    [GoType("int")]
    public long Version;

    [Json("sandbox_id", omitEmpty: true)]
    public string SandboxID = "";

    [Json("max_frame_bytes", omitEmpty: true)]
    [GoType("int")]
    public long MaxFrameBytes;

    [Json("capabilities", omitEmpty: true)]
    public List<string>? Capabilities;

    [Json("features", omitEmpty: true)]
    public List<string>? Features;

    [Json("error", omitEmpty: true)]
    public ProtoError? Error;
}

[GoName("control.RequestEnvelope")]
public sealed class RequestEnvelope : GoStruct
{
    [Json("method")]
    public string Method = "";

    [Json("params", omitEmpty: true)]
    [GoType("json.RawMessage")]
    public byte[]? Params;
}

[GoName("control.ResponseEnvelope")]
public sealed class ResponseEnvelope : GoStruct
{
    [Json("ok")]
    public bool OK;

    [Json("result", omitEmpty: true)]
    [GoType("json.RawMessage")]
    public byte[]? Result;

    [Json("error", omitEmpty: true)]
    public ProtoError? Error;
}

[GoName("control.EventEnvelope")]
public sealed class EventEnvelope : GoStruct
{
    [Json("type")]
    public string Type = "";

    [Json("data", omitEmpty: true)]
    [GoType("json.RawMessage")]
    public byte[]? Data;
}

[GoName("control.LegacyCheckpointRequest")]
public sealed class LegacyCheckpointRequest : GoStruct
{
    [Json("dir", omitEmpty: true)]
    public string Dir = "";

    [Json("leave_running", omitEmpty: true)]
    public bool LeaveRunning;

    [Json("token", omitEmpty: true)]
    public string Token = "";
}

[GoName("control.LegacyCheckpointResponse")]
public sealed class LegacyCheckpointResponse : GoStruct
{
    [Json("ok")]
    public bool OK;

    [Json("error", omitEmpty: true)]
    public string Error = "";
}

[GoName("control.PingResponse")]
public sealed class PingResponse : GoStruct
{
    [Json("version")]
    [GoType("int")]
    public long Version;

    [Json("sandbox_id")]
    public string SandboxID = "";

    [Json("state")]
    public string State = "";

    [Json("uptime_ns")]
    public long UptimeNanos;

    [Json("capabilities")]
    public List<string>? Capabilities;
}

[GoName("control.PauseRequest")]
public sealed class PauseRequest : GoStruct
{
    [Json("quiesce_net", omitEmpty: true)]
    public bool? QuiesceNet;
}

[GoName("control.StopRequest")]
public sealed class StopRequest : GoStruct
{
    [Json("signal", omitEmpty: true)]
    public string Signal = "";

    [Json("timeout_ms", omitEmpty: true)]
    public long? TimeoutMS;
}

[GoName("control.StopResponse")]
public sealed class StopResponse : GoStruct
{
    [Json("signaled")]
    public string Signaled = "";

    [Json("killed", omitEmpty: true)]
    public bool Killed;
}

[GoName("control.CheckpointRequest")]
public sealed class CheckpointRequest : GoStruct
{
    [Json("dir", omitEmpty: true)]
    public string Dir = "";

    [Json("leave_running", omitEmpty: true)]
    public bool LeaveRunning;

    [Json("force", omitEmpty: true)]
    public bool Force;
}

[GoName("control.CheckpointStreamRequest")]
public sealed class CheckpointStreamRequest : GoStruct
{
    [Json("leave_running", omitEmpty: true)]
    public bool LeaveRunning;

    [Json("force", omitEmpty: true)]
    public bool Force;

    [Json("compress", omitEmpty: true)]
    public bool Compress;
}

[GoName("control.CheckpointStreamResponse")]
public sealed class CheckpointStreamResponse : GoStruct
{
    [Json("files")]
    public List<string>? Files;
}

[GoName("control.ExecStartRequest")]
public sealed class ExecStartRequest : GoStruct
{
    [Json("argv")]
    public List<string>? Argv;

    [Json("env", omitEmpty: true)]
    public List<string>? Env;

    [Json("workdir", omitEmpty: true)]
    public string WorkDir = "";

    [Json("user", omitEmpty: true)]
    public string User = "";

    [Json("stdin", omitEmpty: true)]
    public bool Stdin;

    [Json("tty", omitEmpty: true)]
    public bool TTY;

    [Json("rows", omitEmpty: true)]
    public ushort Rows;

    [Json("cols", omitEmpty: true)]
    public ushort Cols;

    [Json("detach", omitEmpty: true)]
    public bool Detach;

    [Json("privileged", omitEmpty: true)]
    public bool? Privileged;
}

[GoName("control.ExecStartResponse")]
public sealed class ExecStartResponse : GoStruct
{
    [Json("pid")]
    public int PID;
}

[GoName("control.ExecResizeEvent")]
public sealed class ExecResizeEvent : GoStruct
{
    [Json("rows")]
    public ushort Rows;

    [Json("cols")]
    public ushort Cols;
}

[GoName("control.ExecSignalEvent")]
public sealed class ExecSignalEvent : GoStruct
{
    [Json("signal")]
    public string Signal = "";
}

[GoName("control.ExecExitEvent")]
public sealed class ExecExitEvent : GoStruct
{
    [Json("exit_code")]
    [GoType("int")]
    public long ExitCode;

    [Json("signal", omitEmpty: true)]
    public int Signal;
}

[GoName("control.FSStatRequest")]
public sealed class FSStatRequest : GoStruct
{
    [Json("path")]
    public string Path = "";

    [Json("follow_link", omitEmpty: true)]
    public bool FollowLink;
}

[GoName("control.FSStatResponse")]
public sealed class FSStatResponse : GoStruct
{
    [Json("path")]
    public string Path = "";

    [Json("exists")]
    public bool Exists;

    [Json("type", omitEmpty: true)]
    public string Type = "";

    [Json("size")]
    public long Size;

    [Json("mode")]
    public uint Mode;

    [Json("uid")]
    public uint UID;

    [Json("gid")]
    public uint GID;

    [Json("mtime_ns")]
    public long MtimeNanos;

    [Json("link_target", omitEmpty: true)]
    public string LinkTarget = "";
}

[GoName("control.FSExportRequest")]
public sealed class FSExportRequest : GoStruct
{
    [Json("path")]
    public string Path = "";

    [Json("follow_link", omitEmpty: true)]
    public bool FollowLink;

    [Json("compress", omitEmpty: true)]
    public bool Compress;

    [Json("upper_only", omitEmpty: true)]
    public bool UpperOnly;
}

[GoName("control.FSExportResponse")]
public sealed class FSExportResponse : GoStruct
{
    [Json("stat")]
    public FSStatResponse Stat = new();
}

[GoName("control.FSImportRequest")]
public sealed class FSImportRequest : GoStruct
{
    [Json("dest_path")]
    public string DestPath = "";

    [Json("archive", omitEmpty: true)]
    public bool Archive;

    [Json("no_overwrite_dir", omitEmpty: true)]
    public bool NoOverwriteDir;

    [Json("user", omitEmpty: true)]
    public string User = "";

    [Json("compress", omitEmpty: true)]
    public bool Compress;
}

[GoName("control.FSImportResponse")]
public sealed class FSImportResponse : GoStruct
{
    [Json("files_written")]
    [GoType("int")]
    public long FilesWritten;

    [Json("bytes_written")]
    public long BytesWritten;
}

[GoName("control.ResourceUpdateRequest")]
public sealed class ResourceUpdateRequest : GoStruct
{
    [Json("memory_bytes", omitEmpty: true)]
    public long? MemoryBytes;

    [Json("force_memory", omitEmpty: true)]
    public bool ForceMemory;

    [Json("cpu_millis", omitEmpty: true)]
    public long? CPUMillis;

    [Json("cpu_quota_usec", omitEmpty: true)]
    public long? CPUQuotaUSec;

    [Json("cpu_period_usec", omitEmpty: true)]
    public long? CPUPeriodUSec;

    [Json("pids_limit", omitEmpty: true)]
    public long? PidsLimit;

    [Json("isolate_lan", omitEmpty: true)]
    public bool? IsolateLAN;

    [Json("net_tx_bps", omitEmpty: true)]
    public ulong? NetTXBPS;

    [Json("net_rx_bps", omitEmpty: true)]
    public ulong? NetRXBPS;

    [Json("tuning", omitEmpty: true)]
    public Dictionary<string, string>? Tuning;
}

[GoName("control.ResourceSnapshot")]
public sealed class ResourceSnapshot : GoStruct
{
    [Json("memory_bytes")]
    public long MemoryBytes;

    [Json("cpu_millis")]
    public long CPUMillis;

    [Json("cpu_quota_usec")]
    public long CPUQuotaUSec;

    [Json("cpu_period_usec")]
    public long CPUPeriodUSec;

    [Json("guest_cpus")]
    [GoType("int")]
    public long GuestCPUs;

    [Json("pids_limit")]
    public long PidsLimit;

    [Json("isolate_lan")]
    public bool IsolateLAN;

    [Json("net_tx_bps")]
    public ulong NetTXBPS;

    [Json("net_rx_bps")]
    public ulong NetRXBPS;

    [Json("tuning", omitEmpty: true)]
    public Dictionary<string, string>? Tuning;
}

[GoName("control.PortRuleInfo")]
public sealed class PortRuleInfo : GoStruct
{
    [Json("proto")]
    public string Proto = "";

    [Json("host_ip", omitEmpty: true)]
    public string HostIP = "";

    [Json("host_port", omitEmpty: true)]
    public ushort HostPort;

    [Json("host_socket", omitEmpty: true)]
    public string HostSocket = "";

    [Json("guest_ip", omitEmpty: true)]
    public string GuestIP = "";

    [Json("guest_port", omitEmpty: true)]
    public ushort GuestPort;

    [Json("guest_socket", omitEmpty: true)]
    public string GuestSocket = "";

    [Json("source")]
    public string Source = "";
}

[GoName("control.PortListResponse")]
public sealed class PortListResponse : GoStruct
{
    [Json("ports")]
    public List<PortRuleInfo>? Ports;
}

[GoName("control.PortAddRequest")]
public sealed class PortAddRequest : GoStruct
{
    [Json("specs")]
    public List<string>? Specs;

    [Json("replace", omitEmpty: true)]
    public bool Replace;
}

[GoName("control.PortAddResponse")]
public sealed class PortAddResponse : GoStruct
{
    [Json("ports")]
    public List<PortRuleInfo>? Ports;
}

[GoName("control.PortRemoveRequest")]
public sealed class PortRemoveRequest : GoStruct
{
    [Json("specs", omitEmpty: true)]
    public List<string>? Specs;

    [Json("all_dynamic", omitEmpty: true)]
    public bool AllDynamic;

    [Json("force", omitEmpty: true)]
    public bool Force;
}

[GoName("control.PortRemoveResponse")]
public sealed class PortRemoveResponse : GoStruct
{
    [Json("removed")]
    public List<PortRuleInfo>? Removed;
}

[GoName("control.NetDialRequest")]
public sealed class NetDialRequest : GoStruct
{
    [Json("proto", omitEmpty: true)]
    public string Proto = "";

    [Json("guest_ip", omitEmpty: true)]
    public string GuestIP = "";

    [Json("guest_port")]
    public ushort GuestPort;

    [Json("loopback_fallback", omitEmpty: true)]
    public bool LoopbackFallback;
}

[GoName("control.NetDialResponse")]
public sealed class NetDialResponse : GoStruct
{
    [Json("remote_addr")]
    public string RemoteAddr = "";
}

[GoName("control.NATPolicyState")]
public sealed class NATPolicyState : GoStruct
{
    [Json("policy")]
    [GoType("json.RawMessage")]
    public byte[]? Policy;
}

[GoName("control.UnixForwardRequest")]
public sealed class UnixForwardRequest : GoStruct
{
    [Json("guest_path")]
    public string GuestPath = "";

    [Json("uid", omitEmpty: true)]
    public uint UID;

    [Json("gid", omitEmpty: true)]
    public uint GID;

    [Json("mode", omitEmpty: true)]
    public uint Mode;

    [Json("replace", omitEmpty: true)]
    public bool Replace;
}

[GoName("control.UnixForwardResponse")]
public sealed class UnixForwardResponse : GoStruct
{
    [Json("guest_path")]
    public string GuestPath = "";
}

[GoName("control.UnixAcceptEvent")]
public sealed class UnixAcceptEvent : GoStruct
{
    [Json("conn_id")]
    public ulong ConnID;
}

[GoName("control.UnixRejectEvent")]
public sealed class UnixRejectEvent : GoStruct
{
    [Json("conn_id")]
    public ulong ConnID;

    [Json("error", omitEmpty: true)]
    public string Error = "";
}

[GoName("control.UnixAcceptRequest")]
public sealed class UnixAcceptRequest : GoStruct
{
    [Json("conn_id")]
    public ulong ConnID;
}

[GoName("control.MountInfo")]
public sealed class MountInfo : GoStruct
{
    [Json("target")]
    public string Target = "";

    [Json("type")]
    public string Type = "";

    [Json("source")]
    public string Source = "";

    [Json("read_only")]
    public bool ReadOnly;

    [Json("mutable")]
    public bool Mutable;
}

[GoName("control.MountListResponse")]
public sealed class MountListResponse : GoStruct
{
    [Json("mounts")]
    public List<MountInfo>? Mounts;
}

[GoName("control.MountAddRequest")]
public sealed class MountAddRequest : GoStruct
{
    [Json("type")]
    public string Type = "";

    [Json("source", omitEmpty: true)]
    public string Source = "";

    [Json("target")]
    public string Target = "";

    [Json("read_only", omitEmpty: true)]
    public bool ReadOnly;

    [Json("tmpfs_size_bytes", omitEmpty: true)]
    public long TmpfsSizeBytes;

    [Json("single_file_name", omitEmpty: true)]
    public string SingleFileName = "";

    [Json("sandbox_token", omitEmpty: true)]
    public string SandboxToken = "";
}

[GoName("control.MountRemountRequest")]
public sealed class MountRemountRequest : GoStruct
{
    [Json("target")]
    public string Target = "";

    [Json("read_only")]
    public bool ReadOnly;
}

[GoName("control.MountRemoveRequest")]
public sealed class MountRemoveRequest : GoStruct
{
    [Json("target")]
    public string Target = "";

    [Json("detach", omitEmpty: true)]
    public bool Detach;
}

[GoName("control.MountServeRequest")]
public sealed class MountServeRequest : GoStruct
{
    [Json("target")]
    public string Target = "";

    [Json("read_only", omitEmpty: true)]
    public bool ReadOnly;

    [Json("label", omitEmpty: true)]
    public string Label = "";

    [Json("single_file", omitEmpty: true)]
    public bool SingleFile;
}

[GoName("control.MountServeResponse")]
public sealed class MountServeResponse : GoStruct
{
    [Json("target")]
    public string Target = "";
}

[GoName("control.RPCFSRequest")]
public sealed class RPCFSRequest : GoStruct
{
    [Json("id")]
    public ulong ID;

    [Json("op")]
    public string Op = "";

    [Json("path")]
    public string Path = "";

    [Json("new_path", omitEmpty: true)]
    public string NewPath = "";

    [Json("offset", omitEmpty: true)]
    public long Offset;

    [Json("length", omitEmpty: true)]
    public long Length;

    [Json("size", omitEmpty: true)]
    public long Size;

    [Json("mode", omitEmpty: true)]
    public uint Mode;

    [Json("flags", omitEmpty: true)]
    public uint Flags;

    [Json("data", omitEmpty: true)]
    public byte[]? Data;

    [Json("target", omitEmpty: true)]
    public string Target = "";

    [Json("atime_ns", omitEmpty: true)]
    public long AtimeNS;

    [Json("mtime_ns", omitEmpty: true)]
    public long MtimeNS;

    [Json("set_atime", omitEmpty: true)]
    public bool SetAtime;

    [Json("set_mtime", omitEmpty: true)]
    public bool SetMtime;
}

[GoName("control.RPCFSEntry")]
public sealed class RPCFSEntry : GoStruct
{
    [Json("name", omitEmpty: true)]
    public string Name = "";

    [Json("ino")]
    public ulong Ino;

    [Json("mode")]
    public uint Mode;

    [Json("size")]
    public long Size;

    [Json("nlink")]
    public uint Nlink;

    [Json("uid")]
    public uint UID;

    [Json("gid")]
    public uint GID;

    [Json("atime_ns")]
    public long AtimeNS;

    [Json("mtime_ns")]
    public long MtimeNS;

    [Json("ctime_ns")]
    public long CtimeNS;

    [Json("link_target", omitEmpty: true)]
    public string LinkTarget = "";
}

[GoName("control.RPCFSResponse")]
public sealed class RPCFSResponse : GoStruct
{
    [Json("id")]
    public ulong ID;

    [Json("errno", omitEmpty: true)]
    [GoType("int")]
    public long Errno;

    [Json("error", omitEmpty: true)]
    public string Error = "";

    [Json("entry", omitEmpty: true)]
    public RPCFSEntry? Entry;

    [Json("entries", omitEmpty: true)]
    public List<RPCFSEntry>? Entries;

    [Json("has_more", omitEmpty: true)]
    public bool HasMore;

    [Json("next_offset", omitEmpty: true)]
    public long NextOffset;

    [Json("data", omitEmpty: true)]
    public byte[]? Data;

    [Json("eof", omitEmpty: true)]
    public bool EOF;

    [Json("written", omitEmpty: true)]
    public long Written;
}

[GoName("control.RPCFSNotifyEvent")]
public sealed class RPCFSNotifyEvent : GoStruct
{
    [Json("path")]
    public string Path = "";

    [Json("name", omitEmpty: true)]
    public string Name = "";

    [Json("mask")]
    public uint Mask;

    [Json("cookie", omitEmpty: true)]
    public uint Cookie;
}

[GoName("control.ProcessInfo")]
public sealed class ProcessInfo : GoStruct
{
    [Json("pid")]
    public int PID;

    [Json("ppid")]
    public int PPID;

    [Json("pgid")]
    public int PGID;

    [Json("sid")]
    public int SID;

    [Json("uid")]
    public uint UID;

    [Json("gid")]
    public uint GID;

    [Json("state")]
    public string State = "";

    [Json("threads")]
    [GoType("int")]
    public long Threads;

    [Json("cpu_ns")]
    public long CPUNanos;

    [Json("rss_bytes")]
    public ulong RSSBytes;

    [Json("comm")]
    public string Comm = "";

    [Json("cmdline", omitEmpty: true)]
    public List<string>? Cmdline;
}

[GoName("control.ProcListResponse")]
public sealed class ProcListResponse : GoStruct
{
    [Json("processes")]
    public List<ProcessInfo>? Processes;
}

[GoName("control.ProcSignalRequest")]
public sealed class ProcSignalRequest : GoStruct
{
    [Json("signal")]
    public string Signal = "";

    [Json("pid", omitEmpty: true)]
    public int PID;

    [Json("all", omitEmpty: true)]
    public bool All;
}

[GoName("control.StatsRequest")]
public sealed class StatsRequest : GoStruct
{
    [Json("stream", omitEmpty: true)]
    public bool Stream;

    [Json("interval_ms", omitEmpty: true)]
    public long IntervalMS;
}

[GoName("control.CPUStatsSample")]
public sealed class CPUStatsSample : GoStruct
{
    [Json("user_ns")]
    public long UserNanos;

    [Json("sys_ns")]
    public long SystemNanos;

    [Json("periods", omitEmpty: true)]
    public ulong Periods;

    [Json("throttled", omitEmpty: true)]
    public ulong Throttled;

    [Json("throttled_ns", omitEmpty: true)]
    public long ThrottledNanos;
}

[GoName("control.MemoryStatsSample")]
public sealed class MemoryStatsSample : GoStruct
{
    [Json("total_bytes")]
    public ulong TotalBytes;

    [Json("anon_bytes")]
    public ulong AnonBytes;

    [Json("file_bytes")]
    public ulong FileBytes;

    [Json("tmpfs_bytes")]
    public ulong TmpfsBytes;

    [Json("limit_bytes")]
    public ulong LimitBytes;
}

[GoName("control.NetStatsSample")]
public sealed class NetStatsSample : GoStruct
{
    [Json("interface")]
    public string Interface = "";

    [Json("rx_bytes")]
    public ulong RxBytes;

    [Json("tx_bytes")]
    public ulong TxBytes;

    [Json("rx_packets")]
    public ulong RxPackets;

    [Json("tx_packets")]
    public ulong TxPackets;
}

[GoName("control.BlockStatsSample")]
public sealed class BlockStatsSample : GoStruct
{
    [Json("disk")]
    public string Disk = "";

    [Json("read_ops")]
    public ulong ReadOps;

    [Json("write_ops")]
    public ulong WriteOps;

    [Json("read_sectors")]
    public ulong ReadSectors;

    [Json("write_sectors")]
    public ulong WriteSectors;
}

[GoName("control.StatsSample")]
public sealed class StatsSample : GoStruct
{
    [Json("timestamp")]
    public GoTime Timestamp;

    [Json("cpu")]
    public CPUStatsSample CPU = new();

    [Json("memory")]
    public MemoryStatsSample Memory = new();

    [Json("network", omitEmpty: true)]
    public List<NetStatsSample>? Network;

    [Json("block_io", omitEmpty: true)]
    public List<BlockStatsSample>? BlockIO;

    [Json("pids")]
    [GoType("int")]
    public long PIDs;

    [Json("pids_limit")]
    public long PIDsLimit;

    [Json("extensions", omitEmpty: true)]
    [GoType("json.RawMessage")]
    public Dictionary<string, byte[]?>? Extensions;
}

[GoName("control.KernelLogRequest")]
public sealed class KernelLogRequest : GoStruct
{
    [Json("follow", omitEmpty: true)]
    public bool Follow;

    [Json("tail", omitEmpty: true)]
    [GoType("int")]
    public long Tail;

    [Json("max_level", omitEmpty: true)]
    [GoType("int")]
    public long MaxLevel;

    [Json("clear", omitEmpty: true)]
    public bool Clear;
}

[GoName("control.KernelLogRecord")]
public sealed class KernelLogRecord : GoStruct
{
    [Json("seq")]
    public ulong Seq;

    [Json("level")]
    [GoType("int")]
    public long Level;

    [Json("usec")]
    public long USec;

    [Json("text")]
    public string Text = "";
}

[GoName("control.KernelLogResponse")]
public sealed class KernelLogResponse : GoStruct
{
    [Json("records")]
    public List<KernelLogRecord>? Records;
}

[GoName("control.EventsRequest")]
public sealed class EventsRequest : GoStruct
{
    [Json("filters", omitEmpty: true)]
    public List<string>? Filters;
}

[GoName("control.SandboxEvent")]
public sealed class SandboxEvent : GoStruct
{
    [Json("timestamp")]
    public GoTime Timestamp;

    [Json("type")]
    public string Type = "";

    [Json("action")]
    public string Action = "";

    [Json("attributes", omitEmpty: true)]
    public Dictionary<string, string>? Attributes;
}

[GoName("control.DebugLogLevelRequest")]
public sealed class DebugLogLevelRequest : GoStruct
{
    [Json("level")]
    public string Level = "";
}

[GoName("control.InspectResponse")]
public sealed class InspectResponse : GoStruct
{
    [Json("id")]
    public string ID = "";

    [Json("name", omitEmpty: true)]
    public string Name = "";

    [Json("state")]
    public string State = "";

    [Json("platform")]
    public string Platform = "";

    [Json("architecture")]
    public string Architecture = "";

    [Json("syscall_isolation")]
    public string SyscallIsolation = "";

    [Json("lockdown_applied")]
    public bool LockdownApplied;

    [Json("network_mode")]
    public string NetworkMode = "";

    [Json("eth0_ip", omitEmpty: true)]
    public string Eth0IP = "";

    [Json("eth0_mtu", omitEmpty: true)]
    public uint Eth0MTU;

    [Json("resources")]
    public ResourceSnapshot Resources = new();

    [Json("memory_used_bytes")]
    public ulong MemoryUsedBytes;

    [Json("ports", omitEmpty: true)]
    public List<PortRuleInfo>? Ports;

    [Json("dynamic_bind_addrs", omitEmpty: true)]
    public List<string>? DynamicBindAddrs;

    [Json("auto_publish_addr", omitEmpty: true)]
    public string AutoPublishAddr = "";

    [Json("mounts", omitEmpty: true)]
    public List<MountInfo>? Mounts;

    [Json("active_exec_sessions")]
    [GoType("int")]
    public long ActiveExecSessions;

    [Json("pid_count")]
    [GoType("int")]
    public long PIDCount;

    [Json("capabilities")]
    public List<string>? Capabilities;

    [Json("extensions", omitEmpty: true)]
    [GoType("json.RawMessage")]
    public Dictionary<string, byte[]?>? Extensions;

    [Json("started_at")]
    public GoTime StartedAt;

    [Json("uptime_ns")]
    public long UptimeNanos;
}
