// Port of the OCI runtime spec types of
// github.com/opencontainers/runtime-spec v1.2.1 (specs-go/config.go,
// state.go, version.go), which runsc reads and writes as config.json.
//
// Fields follow Go order; see GoReflect.cs for how C# field types map to Go
// types. Use SpecJson to encode and decode them as Go does.

#pragma warning disable CA1051 // Fields mirror Go struct fields.
#pragma warning disable CA1720 // Field names match Go.

namespace Gvx.Specs;

/// <summary>Package-level declarations of specs-go.</summary>
public static class SpecsGo
{
    public const int VersionMajor = 1;
    public const int VersionMinor = 2;
    public const int VersionPatch = 1;
    public const string VersionDev = "";

    /// <summary>The specification version that the types support.</summary>
    public const string Version = "1.2.1";

    // LinuxNamespaceType values.
    public const string PIDNamespace = "pid";
    public const string NetworkNamespace = "network";
    public const string MountNamespace = "mount";
    public const string IPCNamespace = "ipc";
    public const string UTSNamespace = "uts";
    public const string UserNamespace = "user";
    public const string CgroupNamespace = "cgroup";
    public const string TimeNamespace = "time";

    // Arch values.
    public const string ArchX86 = "SCMP_ARCH_X86";
    public const string ArchX86_64 = "SCMP_ARCH_X86_64";
    public const string ArchX32 = "SCMP_ARCH_X32";
    public const string ArchARM = "SCMP_ARCH_ARM";
    public const string ArchAARCH64 = "SCMP_ARCH_AARCH64";

    // LinuxSeccompAction values.
    public const string ActKill = "SCMP_ACT_KILL";
    public const string ActKillProcess = "SCMP_ACT_KILL_PROCESS";
    public const string ActKillThread = "SCMP_ACT_KILL_THREAD";
    public const string ActTrap = "SCMP_ACT_TRAP";
    public const string ActErrno = "SCMP_ACT_ERRNO";
    public const string ActTrace = "SCMP_ACT_TRACE";
    public const string ActAllow = "SCMP_ACT_ALLOW";
    public const string ActLog = "SCMP_ACT_LOG";
    public const string ActNotify = "SCMP_ACT_NOTIFY";

    // LinuxSeccompOperator values.
    public const string OpNotEqual = "SCMP_CMP_NE";
    public const string OpLessThan = "SCMP_CMP_LT";
    public const string OpLessEqual = "SCMP_CMP_LE";
    public const string OpEqualTo = "SCMP_CMP_EQ";
    public const string OpGreaterEqual = "SCMP_CMP_GE";
    public const string OpGreaterThan = "SCMP_CMP_GT";
    public const string OpMaskedEqual = "SCMP_CMP_MASKED_EQ";

    // ContainerState values.
    public const string StateCreating = "creating";
    public const string StateCreated = "created";
    public const string StateRunning = "running";
    public const string StateStopped = "stopped";
}

[GoName("specs.Spec")]
public sealed class Spec : GoStruct
{
    [Json("ociVersion")] public string Version = "";
    [Json("process", true)] public Process? Process;
    [Json("root", true)] public Root? Root;
    [Json("hostname", true)] public string Hostname = "";
    [Json("domainname", true)] public string Domainname = "";
    [Json("mounts", true)] public List<Mount>? Mounts;
    [Json("hooks", true)] public Hooks? Hooks;
    [Json("annotations", true)] public Dictionary<string, string>? Annotations;
    [Json("linux", true)] public Linux? Linux;
    [Json("solaris", true)] public Solaris? Solaris;
    [Json("windows", true)] public Windows? Windows;
    [Json("vm", true)] public VM? VM;
    [Json("zos", true)] public ZOS? ZOS;
}

[GoName("specs.Scheduler")]
public sealed class Scheduler : GoStruct
{
    [Json("policy"), GoType("specs.LinuxSchedulerPolicy")] public string Policy = "";
    [Json("nice", true)] public int Nice;
    [Json("priority", true)] public int Priority;
    [Json("flags", true), GoType("specs.LinuxSchedulerFlag")] public List<string>? Flags;
    [Json("runtime", true)] public ulong Runtime;
    [Json("deadline", true)] public ulong Deadline;
    [Json("period", true)] public ulong Period;
}

[GoName("specs.Process")]
public sealed class Process : GoStruct
{
    [Json("terminal", true)] public bool Terminal;
    [Json("consoleSize", true)] public Box? ConsoleSize;
    [Json("user")] public User User = new();
    [Json("args", true)] public List<string>? Args;
    [Json("commandLine", true)] public string CommandLine = "";
    [Json("env", true)] public List<string>? Env;
    [Json("cwd")] public string Cwd = "";
    [Json("capabilities", true)] public LinuxCapabilities? Capabilities;
    [Json("rlimits", true)] public List<POSIXRlimit>? Rlimits;
    [Json("noNewPrivileges", true)] public bool NoNewPrivileges;
    [Json("apparmorProfile", true)] public string ApparmorProfile = "";
    [Json("oomScoreAdj", true), GoType("int")] public long? OOMScoreAdj;
    [Json("scheduler", true)] public Scheduler? Scheduler;
    [Json("selinuxLabel", true)] public string SelinuxLabel = "";
    [Json("ioPriority", true)] public LinuxIOPriority? IOPriority;
    [Json("execCPUAffinity", true)] public CPUAffinity? ExecCPUAffinity;
}

[GoName("specs.LinuxCapabilities")]
public sealed class LinuxCapabilities : GoStruct
{
    [Json("bounding", true)] public List<string>? Bounding;
    [Json("effective", true)] public List<string>? Effective;
    [Json("inheritable", true)] public List<string>? Inheritable;
    [Json("permitted", true)] public List<string>? Permitted;
    [Json("ambient", true)] public List<string>? Ambient;
}

[GoName("specs.LinuxIOPriority")]
public sealed class LinuxIOPriority : GoStruct
{
    [Json("class"), GoType("specs.IOPriorityClass")] public string Class = "";
    [Json("priority"), GoType("int")] public long Priority;
}

[GoName("specs.CPUAffinity")]
public sealed class CPUAffinity : GoStruct
{
    [Json("initial", true)] public string Initial = "";
    [Json("final", true)] public string Final = "";
}

[GoName("specs.Box")]
public sealed class Box : GoStruct
{
    [Json("height"), GoType("uint")] public ulong Height;
    [Json("width"), GoType("uint")] public ulong Width;
}

[GoName("specs.User")]
public sealed class User : GoStruct
{
    [Json("uid")] public uint UID;
    [Json("gid")] public uint GID;
    [Json("umask", true)] public uint? Umask;
    [Json("additionalGids", true)] public List<uint>? AdditionalGids;
    [Json("username", true)] public string Username = "";
}

[GoName("specs.Root")]
public sealed class Root : GoStruct
{
    [Json("path")] public string Path = "";
    [Json("readonly", true)] public bool Readonly;
}

[GoName("specs.Mount")]
public sealed class Mount : GoStruct
{
    [Json("destination")] public string Destination = "";
    [Json("type", true)] public string Type = "";
    [Json("source", true)] public string Source = "";
    [Json("options", true)] public List<string>? Options;
    [Json("uidMappings", true)] public List<LinuxIDMapping>? UIDMappings;
    [Json("gidMappings", true)] public List<LinuxIDMapping>? GIDMappings;
}

[GoName("specs.Hook")]
public sealed class Hook : GoStruct
{
    [Json("path")] public string Path = "";
    [Json("args", true)] public List<string>? Args;
    [Json("env", true)] public List<string>? Env;
    [Json("timeout", true), GoType("int")] public long? Timeout;
}

[GoName("specs.Hooks")]
public sealed class Hooks : GoStruct
{
    [Json("prestart", true)] public List<Hook>? Prestart;
    [Json("createRuntime", true)] public List<Hook>? CreateRuntime;
    [Json("createContainer", true)] public List<Hook>? CreateContainer;
    [Json("startContainer", true)] public List<Hook>? StartContainer;
    [Json("poststart", true)] public List<Hook>? Poststart;
    [Json("poststop", true)] public List<Hook>? Poststop;
}

[GoName("specs.Linux")]
public sealed class Linux : GoStruct
{
    [Json("uidMappings", true)] public List<LinuxIDMapping>? UIDMappings;
    [Json("gidMappings", true)] public List<LinuxIDMapping>? GIDMappings;
    [Json("sysctl", true)] public Dictionary<string, string>? Sysctl;
    [Json("resources", true)] public LinuxResources? Resources;
    [Json("cgroupsPath", true)] public string CgroupsPath = "";
    [Json("namespaces", true)] public List<LinuxNamespace>? Namespaces;
    [Json("devices", true)] public List<LinuxDevice>? Devices;
    [Json("seccomp", true)] public LinuxSeccomp? Seccomp;
    [Json("rootfsPropagation", true)] public string RootfsPropagation = "";
    [Json("maskedPaths", true)] public List<string>? MaskedPaths;
    [Json("readonlyPaths", true)] public List<string>? ReadonlyPaths;
    [Json("mountLabel", true)] public string MountLabel = "";
    [Json("intelRdt", true)] public LinuxIntelRdt? IntelRdt;
    [Json("personality", true)] public LinuxPersonality? Personality;
    [Json("timeOffsets", true)] public Dictionary<string, LinuxTimeOffset>? TimeOffsets;
}

[GoName("specs.LinuxNamespace")]
public sealed class LinuxNamespace : GoStruct
{
    [Json("type"), GoType("specs.LinuxNamespaceType")] public string Type = "";
    [Json("path", true)] public string Path = "";
}

[GoName("specs.LinuxIDMapping")]
public sealed class LinuxIDMapping : GoStruct
{
    [Json("containerID")] public uint ContainerID;
    [Json("hostID")] public uint HostID;
    [Json("size")] public uint Size;
}

[GoName("specs.LinuxTimeOffset")]
public sealed class LinuxTimeOffset : GoStruct
{
    [Json("secs", true)] public long Secs;
    [Json("nanosecs", true)] public uint Nanosecs;
}

[GoName("specs.POSIXRlimit")]
public sealed class POSIXRlimit : GoStruct
{
    [Json("type")] public string Type = "";
    [Json("hard")] public ulong Hard;
    [Json("soft")] public ulong Soft;
}

[GoName("specs.LinuxHugepageLimit")]
public sealed class LinuxHugepageLimit : GoStruct
{
    [Json("pageSize")] public string Pagesize = "";
    [Json("limit")] public ulong Limit;
}

[GoName("specs.LinuxInterfacePriority")]
public sealed class LinuxInterfacePriority : GoStruct
{
    [Json("name")] public string Name = "";
    [Json("priority")] public uint Priority;
}

[GoName("specs.LinuxBlockIODevice")]
public sealed class LinuxBlockIODevice : GoStruct
{
    [Json("major")] public long Major;
    [Json("minor")] public long Minor;
}

[GoName("specs.LinuxWeightDevice")]
public sealed class LinuxWeightDevice : GoStruct
{
    [Json(""), Embedded] public LinuxBlockIODevice LinuxBlockIODevice = new();
    [Json("weight", true)] public ushort? Weight;
    [Json("leafWeight", true)] public ushort? LeafWeight;

    public long Major { get => LinuxBlockIODevice.Major; set => LinuxBlockIODevice.Major = value; }

    public long Minor { get => LinuxBlockIODevice.Minor; set => LinuxBlockIODevice.Minor = value; }
}

[GoName("specs.LinuxThrottleDevice")]
public sealed class LinuxThrottleDevice : GoStruct
{
    [Json(""), Embedded] public LinuxBlockIODevice LinuxBlockIODevice = new();
    [Json("rate")] public ulong Rate;

    public long Major { get => LinuxBlockIODevice.Major; set => LinuxBlockIODevice.Major = value; }

    public long Minor { get => LinuxBlockIODevice.Minor; set => LinuxBlockIODevice.Minor = value; }
}

[GoName("specs.LinuxBlockIO")]
public sealed class LinuxBlockIO : GoStruct
{
    [Json("weight", true)] public ushort? Weight;
    [Json("leafWeight", true)] public ushort? LeafWeight;
    [Json("weightDevice", true)] public List<LinuxWeightDevice>? WeightDevice;
    [Json("throttleReadBpsDevice", true)] public List<LinuxThrottleDevice>? ThrottleReadBpsDevice;
    [Json("throttleWriteBpsDevice", true)] public List<LinuxThrottleDevice>? ThrottleWriteBpsDevice;
    [Json("throttleReadIOPSDevice", true)] public List<LinuxThrottleDevice>? ThrottleReadIOPSDevice;
    [Json("throttleWriteIOPSDevice", true)] public List<LinuxThrottleDevice>? ThrottleWriteIOPSDevice;
}

[GoName("specs.LinuxMemory")]
public sealed class LinuxMemory : GoStruct
{
    [Json("limit", true)] public long? Limit;
    [Json("reservation", true)] public long? Reservation;
    [Json("swap", true)] public long? Swap;
    [Json("kernel", true)] public long? Kernel;
    [Json("kernelTCP", true)] public long? KernelTCP;
    [Json("swappiness", true)] public ulong? Swappiness;
    [Json("disableOOMKiller", true)] public bool? DisableOOMKiller;
    [Json("useHierarchy", true)] public bool? UseHierarchy;
    [Json("checkBeforeUpdate", true)] public bool? CheckBeforeUpdate;
}

[GoName("specs.LinuxCPU")]
public sealed class LinuxCPU : GoStruct
{
    [Json("shares", true)] public ulong? Shares;
    [Json("quota", true)] public long? Quota;
    [Json("burst", true)] public ulong? Burst;
    [Json("period", true)] public ulong? Period;
    [Json("realtimeRuntime", true)] public long? RealtimeRuntime;
    [Json("realtimePeriod", true)] public ulong? RealtimePeriod;
    [Json("cpus", true)] public string Cpus = "";
    [Json("mems", true)] public string Mems = "";
    [Json("idle", true)] public long? Idle;
}

[GoName("specs.LinuxPids")]
public sealed class LinuxPids : GoStruct
{
    [Json("limit")] public long Limit;
}

[GoName("specs.LinuxNetwork")]
public sealed class LinuxNetwork : GoStruct
{
    [Json("classID", true)] public uint? ClassID;
    [Json("priorities", true)] public List<LinuxInterfacePriority>? Priorities;
}

[GoName("specs.LinuxRdma")]
public sealed class LinuxRdma : GoStruct
{
    [Json("hcaHandles", true)] public uint? HcaHandles;
    [Json("hcaObjects", true)] public uint? HcaObjects;
}

[GoName("specs.LinuxResources")]
public sealed class LinuxResources : GoStruct
{
    [Json("devices", true)] public List<LinuxDeviceCgroup>? Devices;
    [Json("memory", true)] public LinuxMemory? Memory;
    [Json("cpu", true)] public LinuxCPU? CPU;
    [Json("pids", true)] public LinuxPids? Pids;
    [Json("blockIO", true)] public LinuxBlockIO? BlockIO;
    [Json("hugepageLimits", true)] public List<LinuxHugepageLimit>? HugepageLimits;
    [Json("network", true)] public LinuxNetwork? Network;
    [Json("rdma", true)] public Dictionary<string, LinuxRdma>? Rdma;
    [Json("unified", true)] public Dictionary<string, string>? Unified;
}

[GoName("specs.LinuxDevice")]
public sealed class LinuxDevice : GoStruct
{
    [Json("path")] public string Path = "";
    [Json("type")] public string Type = "";
    [Json("major")] public long Major;
    [Json("minor")] public long Minor;
    [Json("fileMode", true), GoType("fs.FileMode")] public uint? FileMode;
    [Json("uid", true)] public uint? UID;
    [Json("gid", true)] public uint? GID;
}

[GoName("specs.LinuxDeviceCgroup")]
public sealed class LinuxDeviceCgroup : GoStruct
{
    [Json("allow")] public bool Allow;
    [Json("type", true)] public string Type = "";
    [Json("major", true)] public long? Major;
    [Json("minor", true)] public long? Minor;
    [Json("access", true)] public string Access = "";
}

[GoName("specs.LinuxPersonality")]
public sealed class LinuxPersonality : GoStruct
{
    [Json("domain"), GoType("specs.LinuxPersonalityDomain")] public string Domain = "";
    [Json("flags", true), GoType("specs.LinuxPersonalityFlag")] public List<string>? Flags;
}

[GoName("specs.Solaris")]
public sealed class Solaris : GoStruct
{
    [Json("milestone", true)] public string Milestone = "";
    [Json("limitpriv", true)] public string LimitPriv = "";
    [Json("maxShmMemory", true)] public string MaxShmMemory = "";
    [Json("anet", true)] public List<SolarisAnet>? Anet;
    [Json("cappedCPU", true)] public SolarisCappedCPU? CappedCPU;
    [Json("cappedMemory", true)] public SolarisCappedMemory? CappedMemory;
}

[GoName("specs.SolarisCappedCPU")]
public sealed class SolarisCappedCPU : GoStruct
{
    [Json("ncpus", true)] public string Ncpus = "";
}

[GoName("specs.SolarisCappedMemory")]
public sealed class SolarisCappedMemory : GoStruct
{
    [Json("physical", true)] public string Physical = "";
    [Json("swap", true)] public string Swap = "";
}

[GoName("specs.SolarisAnet")]
public sealed class SolarisAnet : GoStruct
{
    [Json("linkname", true)] public string Linkname = "";
    [Json("lowerLink", true)] public string Lowerlink = "";
    [Json("allowedAddress", true)] public string Allowedaddr = "";
    [Json("configureAllowedAddress", true)] public string Configallowedaddr = "";
    [Json("defrouter", true)] public string Defrouter = "";
    [Json("linkProtection", true)] public string Linkprotection = "";
    [Json("macAddress", true)] public string Macaddress = "";
}

[GoName("specs.Windows")]
public sealed class Windows : GoStruct
{
    [Json("layerFolders")] public List<string>? LayerFolders;
    [Json("devices", true)] public List<WindowsDevice>? Devices;
    [Json("resources", true)] public WindowsResources? Resources;
    [Json("credentialSpec", true)] public object? CredentialSpec;
    [Json("servicing", true)] public bool Servicing;
    [Json("ignoreFlushesDuringBoot", true)] public bool IgnoreFlushesDuringBoot;
    [Json("hyperv", true)] public WindowsHyperV? HyperV;
    [Json("network", true)] public WindowsNetwork? Network;
}

[GoName("specs.WindowsDevice")]
public sealed class WindowsDevice : GoStruct
{
    [Json("id")] public string ID = "";
    [Json("idType")] public string IDType = "";
}

[GoName("specs.WindowsResources")]
public sealed class WindowsResources : GoStruct
{
    [Json("memory", true)] public WindowsMemoryResources? Memory;
    [Json("cpu", true)] public WindowsCPUResources? CPU;
    [Json("storage", true)] public WindowsStorageResources? Storage;
}

[GoName("specs.WindowsMemoryResources")]
public sealed class WindowsMemoryResources : GoStruct
{
    [Json("limit", true)] public ulong? Limit;
}

[GoName("specs.WindowsCPUResources")]
public sealed class WindowsCPUResources : GoStruct
{
    [Json("count", true)] public ulong? Count;
    [Json("shares", true)] public ushort? Shares;
    [Json("maximum", true)] public ushort? Maximum;
    [Json("affinity", true)] public List<WindowsCPUGroupAffinity>? Affinity;
}

[GoName("specs.WindowsCPUGroupAffinity")]
public sealed class WindowsCPUGroupAffinity : GoStruct
{
    [Json("mask", true)] public ulong Mask;
    [Json("group", true)] public uint Group;
}

[GoName("specs.WindowsStorageResources")]
public sealed class WindowsStorageResources : GoStruct
{
    [Json("iops", true)] public ulong? Iops;
    [Json("bps", true)] public ulong? Bps;
    [Json("sandboxSize", true)] public ulong? SandboxSize;
}

[GoName("specs.WindowsNetwork")]
public sealed class WindowsNetwork : GoStruct
{
    [Json("endpointList", true)] public List<string>? EndpointList;
    [Json("allowUnqualifiedDNSQuery", true)] public bool AllowUnqualifiedDNSQuery;
    [Json("DNSSearchList", true)] public List<string>? DNSSearchList;
    [Json("networkSharedContainerName", true)] public string NetworkSharedContainerName = "";
    [Json("networkNamespace", true)] public string NetworkNamespace = "";
}

[GoName("specs.WindowsHyperV")]
public sealed class WindowsHyperV : GoStruct
{
    [Json("utilityVMPath", true)] public string UtilityVMPath = "";
}

[GoName("specs.VM")]
public sealed class VM : GoStruct
{
    [Json("hypervisor", true)] public VMHypervisor Hypervisor = new();
    [Json("kernel")] public VMKernel Kernel = new();
    [Json("image", true)] public VMImage Image = new();
}

[GoName("specs.VMHypervisor")]
public sealed class VMHypervisor : GoStruct
{
    [Json("path")] public string Path = "";
    [Json("parameters", true)] public List<string>? Parameters;
}

[GoName("specs.VMKernel")]
public sealed class VMKernel : GoStruct
{
    [Json("path")] public string Path = "";
    [Json("parameters", true)] public List<string>? Parameters;
    [Json("initrd", true)] public string InitRD = "";
}

[GoName("specs.VMImage")]
public sealed class VMImage : GoStruct
{
    [Json("path")] public string Path = "";
    [Json("format")] public string Format = "";
}

[GoName("specs.LinuxSeccomp")]
public sealed class LinuxSeccomp : GoStruct
{
    [Json("defaultAction"), GoType("specs.LinuxSeccompAction")] public string DefaultAction = "";
    [Json("defaultErrnoRet", true), GoType("uint")] public ulong? DefaultErrnoRet;
    [Json("architectures", true), GoType("specs.Arch")] public List<string>? Architectures;
    [Json("flags", true), GoType("specs.LinuxSeccompFlag")] public List<string>? Flags;
    [Json("listenerPath", true)] public string ListenerPath = "";
    [Json("listenerMetadata", true)] public string ListenerMetadata = "";
    [Json("syscalls", true)] public List<LinuxSyscall>? Syscalls;
}

[GoName("specs.LinuxSeccompArg")]
public sealed class LinuxSeccompArg : GoStruct
{
    [Json("index"), GoType("uint")] public ulong Index;
    [Json("value")] public ulong Value;
    [Json("valueTwo", true)] public ulong ValueTwo;
    [Json("op"), GoType("specs.LinuxSeccompOperator")] public string Op = "";
}

[GoName("specs.LinuxSyscall")]
public sealed class LinuxSyscall : GoStruct
{
    [Json("names")] public List<string>? Names;
    [Json("action"), GoType("specs.LinuxSeccompAction")] public string Action = "";
    [Json("errnoRet", true), GoType("uint")] public ulong? ErrnoRet;
    [Json("args", true)] public List<LinuxSeccompArg>? Args;
}

[GoName("specs.LinuxIntelRdt")]
public sealed class LinuxIntelRdt : GoStruct
{
    [Json("closID", true)] public string ClosID = "";
    [Json("l3CacheSchema", true)] public string L3CacheSchema = "";
    [Json("memBwSchema", true)] public string MemBwSchema = "";
    [Json("enableCMT", true)] public bool EnableCMT;
    [Json("enableMBM", true)] public bool EnableMBM;
}

[GoName("specs.ZOS")]
public sealed class ZOS : GoStruct
{
    [Json("namespaces", true)] public List<ZOSNamespace>? Namespaces;
}

[GoName("specs.ZOSNamespace")]
public sealed class ZOSNamespace : GoStruct
{
    [Json("type"), GoType("specs.ZOSNamespaceType")] public string Type = "";
    [Json("path", true)] public string Path = "";
}

/// <summary>The state of a container, as hooks receive it (Go: specs.State).</summary>
[GoName("specs.State")]
public sealed class SpecState : GoStruct
{
    [Json("ociVersion")] public string Version = "";
    [Json("id")] public string ID = "";
    [Json("status"), GoType("specs.ContainerState")] public string Status = "";
    [Json("pid", true), GoType("int")] public long Pid;
    [Json("bundle")] public string Bundle = "";
    [Json("annotations", true)] public Dictionary<string, string>? Annotations;
}

/// <summary>Runtime features (Go: features.Features).</summary>
[GoName("features.Features")]
public sealed class Features : GoStruct
{
    [Json("ociVersionMin", true)] public string OCIVersionMin = "";
    [Json("ociVersionMax", true)] public string OCIVersionMax = "";
    [Json("hooks", true)] public List<string>? Hooks;
    [Json("mountOptions", true)] public List<string>? MountOptions;
    [Json("linux", true)] public LinuxFeatures? Linux;
    [Json("annotations", true)] public Dictionary<string, string>? Annotations;
    [Json("potentiallyUnsafeConfigAnnotations", true)] public List<string>? PotentiallyUnsafeConfigAnnotations;
}

/// <summary>Go: features.Linux.</summary>
[GoName("features.Linux")]
public sealed class LinuxFeatures : GoStruct
{
    [Json("namespaces", true)] public List<string>? Namespaces;
    [Json("capabilities", true)] public List<string>? Capabilities;
    [Json("cgroup", true)] public CgroupFeatures? Cgroup;
    [Json("seccomp", true)] public SeccompFeatures? Seccomp;
    [Json("apparmor", true)] public EnabledFeature? Apparmor;
    [Json("selinux", true)] public EnabledFeature? Selinux;
    [Json("intelRdt", true)] public EnabledFeature? IntelRdt;
    [Json("mountExtensions", true)] public MountExtensionsFeatures? MountExtensions;
}

/// <summary>Go: features.Cgroup.</summary>
[GoName("features.Cgroup")]
public sealed class CgroupFeatures : GoStruct
{
    [Json("v1", true)] public bool? V1;
    [Json("v2", true)] public bool? V2;
    [Json("systemd", true)] public bool? Systemd;
    [Json("systemdUser", true)] public bool? SystemdUser;
    [Json("rdma", true)] public bool? Rdma;
}

/// <summary>Go: features.Seccomp.</summary>
[GoName("features.Seccomp")]
public sealed class SeccompFeatures : GoStruct
{
    [Json("enabled", true)] public bool? Enabled;
    [Json("actions", true)] public List<string>? Actions;
    [Json("operators", true)] public List<string>? Operators;
    [Json("archs", true)] public List<string>? Archs;
    [Json("knownFlags", true)] public List<string>? KnownFlags;
    [Json("supportedFlags", true)] public List<string>? SupportedFlags;
}

/// <summary>Go: features.Apparmor, features.Selinux, features.IntelRdt, and features.IDMap, which share one layout.</summary>
[GoName("features.Enabled")]
public sealed class EnabledFeature : GoStruct
{
    [Json("enabled", true)] public bool? Enabled;
}

/// <summary>Go: features.MountExtensions.</summary>
[GoName("features.MountExtensions")]
public sealed class MountExtensionsFeatures : GoStruct
{
    [Json("idmap", true)] public EnabledFeature? IDMap;
}
