// Port of runsc/cgroup/cgroup_v2.go and cgroup_v2_unsafe.go: cgroup v2
// management.
//
// Go iterates the controllers2 map and Unified resources in random order;
// the port walks controllers2 in sorted order and Unified in insertion order.

using System.Buffers.Binary;
using System.Numerics;
using System.Text;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Specs;
using Microsoft.Win32.SafeHandles;
using LinuxAbi = Gvx.Abi.Linux;

namespace Gvx.Runsc.Cgroup;

public static partial class Cgroup
{
    private const string SubtreeControl = "cgroup.subtree_control";
    private const string ControllersFile = "cgroup.controllers";
    internal const string Cgroup2Key = "cgroup2";
    private const string MemoryLimitCgroup = "memory.max";
    private const string CpuLimitCgroup = "cpu.max";
    internal const string MaxLimitStr = "max";

    /// <summary>The default CFS period in microseconds.</summary>
    public const ulong DefaultCPUPeriod = 100000;

    /// <summary>Go: ErrInvalidFormat.</summary>
    public static readonly RunscException ErrInvalidFormat = new("cgroup: parsing file with invalid format failed");

    /// <summary>Go: ErrInvalidGroupPath.</summary>
    public static readonly RunscException ErrInvalidGroupPath = new("cgroup: invalid group path");

    internal static readonly SortedDictionary<string, IControllerV2> s_controllers2 = new(StringComparer.Ordinal)
    {
        ["cpu"] = new Cpu2(),
        ["cpuset"] = new Cpuset2(),
        ["io"] = new Io2(),
        ["memory"] = new Memory2(),
        ["pids"] = new Pid2(),
        ["hugetlb"] = new HugeTLB2(),
    };

    /// <summary>Returns the v2 cgroup group under mountpoint, or its systemd form.</summary>
    public static ICgroup NewCgroupV2(string mountpoint, string group, bool useSystemd)
    {
        string data = Encoding.UTF8.GetString(GoOs.ReadFile(GoPath.Join(mountpoint, ControllersFile)));
        var cg = new CgroupV2
        {
            Mountpoint = mountpoint,
            Path = group,
            Controllers = [.. Fields(data)],
        };
        if (useSystemd)
        {
            return CgroupSystemd.New(cg);
        }
        return cg;
    }

    // readCPUQuotaAndPeriod reads cpu.max in path; a missing file gives -1, -1.
    private static (long Quota, long Period) ReadCPUQuotaAndPeriod(string path)
    {
        string cpuMax;
        try
        {
            cpuMax = GetValue(path, CpuLimitCgroup);
        }
        catch (GoPathError e) when (e.Err == Errno.ENOENT)
        {
            return (-1, -1);
        }
        return ParseCPUMax(cpuMax);
    }

    /// <summary>
    /// Parses the contents of cpu.max: a quota (or "max") and a period. A
    /// "max" quota gives -1. Throws with Go's message.
    /// </summary>
    public static (long Quota, long Period) ParseCPUMax(string cpuMax)
    {
        string[] data = SplitN(GoText.TrimSpace(cpuMax), ' ', 2);
        if (data.Length != 2)
        {
            throw new RunscException($"invalid cpu.max data {GoText.Quote(cpuMax)}");
        }
        if (!GoText.TryParseInt(Encoding.UTF8.GetBytes(data[1]), 10, 64, out long period, out string? err))
        {
            throw new RunscException(err!);
        }
        if (period <= 0)
        {
            throw new RunscException($"invalid cpu.max data {GoText.Quote(cpuMax)}");
        }
        if (data[0] == MaxLimitStr)
        {
            return (-1, period);
        }
        if (!GoText.TryParseInt(Encoding.UTF8.GetBytes(data[0]), 10, 64, out long quota, out err))
        {
            throw new RunscException(err!);
        }
        if (quota <= 0)
        {
            throw new RunscException($"invalid cpu.max data {GoText.Quote(cpuMax)}");
        }
        return (quota, period);
    }

    private static string GetMemoryLimit(string path) => GoText.TrimSpace(GetValue(path, MemoryLimitCgroup));

    /// <summary>Converts cgroup v1 CPU shares [2-262144] to a v2 weight [1-10000].</summary>
    public static ulong ConvertCPUSharesToCgroupV2Value(ulong cpuShares) =>
        cpuShares == 0 ? 0 : 1 + ((cpuShares - 2) * 9999 / 262142);

    /// <summary>
    /// Converts a v1 memory+swap limit to the v2 swap-only limit. Throws with
    /// Go's message for limits v2 cannot express.
    /// </summary>
    public static long ConvertMemorySwapToCgroupV2Value(long memorySwap, long memory)
    {
        // A swap limit without a memory limit is treated as no swap limit.
        if (memory == -1 && memorySwap == 0)
        {
            return -1;
        }
        if (memorySwap is -1 or 0)
        {
            // -1 is "max"; 0 is "unset".
            return memorySwap;
        }
        if (memory is 0 or -1)
        {
            throw new RunscException("unable to set swap limit without memory limit");
        }
        if (memory < 0)
        {
            throw new RunscException($"invalid memory value: {memory}");
        }
        if (memorySwap < memory)
        {
            throw new RunscException("memory+swap limit should be >= memory limit");
        }
        return memorySwap - memory;
    }

    /// <summary>Converts a v1 blkio weight [10-1000] to a v2 io weight [1-10000].</summary>
    public static ulong ConvertBlkIOToIOWeightValue(ushort blkIoWeight) =>
        blkIoWeight == 0 ? 0 : 1 + ((ulong)blkIoWeight - 10) * 9999 / 990;

    /// <summary>Formats a limit: 0 gives "", -1 gives "max".</summary>
    public static string NumToStr(long value) => value switch
    {
        0 => "",
        -1 => MaxLimitStr,
        _ => value.ToString(System.Globalization.CultureInfo.InvariantCulture),
    };

    /// <summary>Parses a "key value" line of a cgroup stat file. Throws with Go's message.</summary>
    public static (string Key, ulong Value) ParseKeyValue(string t)
    {
        string[] parts = SplitN(t, ' ', 3);
        if (parts.Length != 2)
        {
            throw new RunscException($"line {GoText.Quote(t)} is not in key value format");
        }
        return (parts[0], ParseUint(parts[1], 10, 64));
    }

    /// <summary>
    /// strconv.ParseUint that turns negative numbers into 0 instead of an
    /// error, as cgroup files may hold them. Throws with Go's message.
    /// </summary>
    public static ulong ParseUint(string s, int @base, int bitSize)
    {
        byte[] b = Encoding.UTF8.GetBytes(s);
        if (GoText.TryParseUint(b, @base, bitSize, out ulong value, out string? err))
        {
            return value;
        }
        GoText.TryParseInt(b, @base, bitSize, out long intValue, out string? intErr);
        if (intErr is null && intValue < 0)
        {
            return 0;
        }
        if (intErr is not null && intErr.EndsWith("value out of range", StringComparison.Ordinal) && intValue < 0)
        {
            return 0;
        }
        throw new RunscException(err!);
    }

    /// <summary>
    /// Converts a list of ranges such as "0-3,7" to the little-endian bit
    /// mask systemd's AllowedCPUs wants. Throws with Go's message.
    /// </summary>
    public static byte[] RangeToBits(string str)
    {
        BigInteger bits = BigInteger.Zero;
        foreach (string raw in str.Split(','))
        {
            string r = GoText.TrimSpace(raw);
            // Allow extra commas, as in "1,,2,".
            if (r.Length == 0)
            {
                continue;
            }
            string[] ranges = SplitN(r, '-', 2);
            if (ranges.Length > 1)
            {
                ulong start = ParseRangeUint(ranges[0]);
                ulong end = ParseRangeUint(ranges[1]);
                if (start > end)
                {
                    throw new RunscException("invalid range: " + r);
                }
                for (ulong i = start; i <= end; i++)
                {
                    bits |= BigInteger.One << (int)i;
                }
            }
            else
            {
                bits |= BigInteger.One << (int)ParseRangeUint(ranges[0]);
            }
        }
        byte[] ret = bits.IsZero ? [] : bits.ToByteArray(isUnsigned: true, isBigEndian: true);
        if (ret.Length == 0)
        {
            throw new RunscException("empty value");
        }
        // Go's big.Int.Bytes is big-endian; systemd wants little-endian.
        Array.Reverse(ret);
        return ret;
    }

    private static ulong ParseRangeUint(string s) =>
        GoText.TryParseUint(Encoding.UTF8.GetBytes(s), 10, 32, out ulong v, out string? err) ? v : throw new RunscException(err!);

    internal static void SetMemorySwap(LinuxResources? spec, string path)
    {
        if (spec?.Memory?.Swap is not { } swapSpec)
        {
            return;
        }
        if (spec.Memory.Limit is not { } limit)
        {
            throw new RunscException("cgroup: Memory.Swap is set without Memory.Limit");
        }
        long swap = ConvertMemorySwapToCgroupV2Value(swapSpec, limit);
        string swapStr = NumToStr(swap);
        // memory.swap.max of 0 disables swap; NumToStr skips 0.
        if (swapStr.Length == 0 && swap == 0 && swapSpec > 0)
        {
            swapStr = "0";
        }
        if (swapStr.Length != 0)
        {
            SetValue(path, "memory.swap.max", swapStr);
        }
    }

    // cannotCloneIntoCgroupReason probes clone3(CLONE_INTO_CGROUP) with an
    // invalid cgroup descriptor: EBADF means the call is available.
    private static readonly Lazy<string> s_cannotCloneIntoCgroupReason = new(() =>
    {
        // struct clone_args: flags, pidfd, child_tid, parent_tid, exit_signal,
        // stack, stack_size, tls, set_tid, set_tid_size, cgroup.
        Span<byte> args = stackalloc byte[88];
        args.Clear();
        BinaryPrimitives.WriteUInt64LittleEndian(args, (ulong)(LinuxAbi.CLONE_INTO_CGROUP | LinuxAbi.CLONE_VM));
        BinaryPrimitives.WriteUInt64LittleEndian(args[32..], 17 /* SIGCHLD */);
        BinaryPrimitives.WriteUInt64LittleEndian(args[80..], int.MaxValue);
        Errno errno = HostErrno.FromResult(Posix.RawClone3(args));
        return errno switch
        {
            Errno.ENOSYS => "clone3 syscall not implemented (kernel too old, or clone3 denied by container runtime policy)",
            Errno.EPERM => "clone3 syscall denied (perhaps by container runtime policy)",
            Errno.E2BIG => "kernel too old",
            Errno.EBADF => "",
            _ => $"clone3 probe returned errno {errno.SyscallMessage()}",
        };
    });

    internal static string CannotCloneIntoCgroupReason() => s_cannotCloneIntoCgroupReason.Value;
}

/// <summary>A cgroup v2 (Go: cgroupV2).</summary>
[GoName("cgroup.cgroupV2")]
public sealed class CgroupV2 : GoStruct, ICgroup
{
    /// <summary>The cgroup2 mount point.</summary>
    [Json("mountpoint")] public string Mountpoint = "";

    /// <summary>The cgroup path, relative to the mount point.</summary>
    [Json("path")] public string Path = "";

    /// <summary>The controllers the root offers.</summary>
    [Json("controllers")] public List<string>? Controllers;

    /// <summary>The cgroup paths Install created, outermost first.</summary>
    [Json("own")] public List<string>? Own;

    public override string ToString() => GoSyntax.VPtr(this, names: true);

    // createCgroupPaths creates each element of Path below the mount point
    // and enables the controllers in each parent. Returns whether it created
    // a directory.
    internal bool CreateCgroupPaths()
    {
        string val = "+" + string.Join(" +", Controllers ?? []);
        string[] elements = Path.Split('/');
        string current = Mountpoint;
        bool created = false;
        for (int i = 0; i < elements.Length; i++)
        {
            current = GoPath.Join(current, elements[i]);
            if (i > 0)
            {
                try
                {
                    GoOs.Mkdir(current, 0x1ed);
                    created = true;
                    (Own ??= []).Add(current);
                }
                catch (GoPathError e) when (e.Err == Errno.EEXIST)
                {
                }
            }
            // Enable the controllers for the children, but not in the leaf:
            // the kernel forbids processes in a cgroup with children.
            if (i < elements.Length - 1)
            {
                Cgroup.WriteFile(GoPath.Join(current, "cgroup.subtree_control"), Encoding.UTF8.GetBytes(val));
            }
        }
        return created;
    }

    public void Install(LinuxResources? res)
    {
        Log.Debugf($"Installing cgroup path {GoText.Quote(MakePath(""))}");
        bool ok = false;
        try
        {
            // A pre-existing cgroup belongs to someone else; set only the swap.
            if (CreateCgroupPaths())
            {
                Update(res);
            }
            else
            {
                Cgroup.SetMemorySwap(res, MakePath(""));
            }
            ok = true;
        }
        finally
        {
            if (!ok)
            {
                try
                {
                    Uninstall();
                }
                catch (Exception e) when (e is RunscException or IOException)
                {
                    // Go ignores the error of the cleanup.
                }
            }
        }
    }

    public void Update(LinuxResources? res)
    {
        string path = MakePath("");
        Log.Debugf($"Updating cgroup resources for {GoText.Quote(path)}");
        foreach ((string controllerName, IControllerV2 ctrlr) in Cgroup.s_controllers2)
        {
            if (Controllers?.Contains(controllerName) ?? false)
            {
                ctrlr.Set(res, path);
                continue;
            }
            if (ctrlr.Optional)
            {
                ctrlr.Skip(res);
            }
            else
            {
                throw new RunscException($"mandatory cgroup controller {GoText.Quote(controllerName)} is missing for {GoText.Quote(path)}");
            }
        }
        foreach ((string k, string v) in res?.Unified ?? [])
        {
            if (k.Contains('/', StringComparison.Ordinal))
            {
                throw new RunscException($"unified resource {GoText.Quote(k)} must be a file name (no slashes)");
            }
            try
            {
                Cgroup.SetValue(path, k, v);
            }
            catch (GoPathError e)
            {
                if (GoOs.IsPermission(e) || GoOs.IsNotExist(e))
                {
                    int dot = k.IndexOf('.');
                    if (dot < 0)
                    {
                        throw new RunscException($"unified resource {GoText.Quote(k)} must be in the form CONTROLLER.PARAMETER");
                    }
                    string controller = k[..dot];
                    if (!(Controllers?.Contains(controller) ?? false) && controller != "cgroup")
                    {
                        throw new RunscException($"unified resource {GoText.Quote(k)} can't be set: controller {GoText.Quote(controller)} not available");
                    }
                }
                throw new RunscException($"unable to set unified resource {GoText.Quote(k)}: {e.Message}", e);
            }
        }
    }

    public void Uninstall()
    {
        Log.Debugf($"Deleting cgroup {GoText.Quote(MakePath(""))}");
        // Remove the innermost directories first.
        for (int i = (Own?.Count ?? 0) - 1; i >= 0; i--)
        {
            string current = Own![i];
            Log.Debugf($"Removing cgroup for path={GoText.Quote(current)}");
            Cgroup.RetryFor5s(
                () => GoOs.Rmdir(current) is var e && e == Errno.ENOENT ? Errno.NOERRNO : e,
                e => new RunscException($"removing cgroup path {GoText.Quote(current)}: {e.SyscallMessage()}", new GoSyscallError(e)));
        }
    }

    public Action Join()
    {
        // Remember the current cgroup to restore it.
        Dictionary<string, string> paths = Cgroup.LoadPaths("self");
        string undoPath = GoPath.Join(Mountpoint, paths.TryGetValue(Cgroup.Cgroup2Key, out string? p) ? p : "");
        void Undo()
        {
            Log.Debugf($"Restoring cgroup {GoText.Quote(undoPath)}");
            try
            {
                Cgroup.SetValue(undoPath, "cgroup.procs", "0");
            }
            catch (GoPathError e)
            {
                Log.Warningf($"Error restoring cgroup {GoText.Quote(undoPath)}: {e.Message}");
            }
        }
        // "0" means the current process.
        Cgroup.SetValue(MakePath(""), "cgroup.procs", "0");
        return Undo;
    }

    public SafeFileHandle CloneIntoCgroup()
    {
        if (Cgroup.CannotCloneIntoCgroupReason() is { Length: > 0 } reason)
        {
            throw new RunscException($"clone3(CLONE_INTO_CGROUP) is unavailable: {reason}");
        }
        return new SafeFileHandle(GoOs.Open(MakePath(""), LinuxAbi.O_DIRECTORY, 0), ownsHandle: true);
    }

    public long CPUQuota()
    {
        (long quota, _) = ReadCPUQuotaAndPeriodOrThrow(MakePath(""));
        if (quota == -1)
        {
            // A child of a limited cgroup inherits the parent's quota.
            if (TryParentCPU(out long parentQuota, out _) && parentQuota != -1)
            {
                quota = parentQuota;
            }
        }
        return quota;
    }

    public long CPUPeriod()
    {
        (long quota, long period) = ReadCPUQuotaAndPeriodOrThrow(MakePath(""));
        if (quota == -1 && TryParentCPU(out _, out long parentPeriod) && parentPeriod != -1)
        {
            period = parentPeriod;
        }
        return period;
    }

    private static (long, long) ReadCPUQuotaAndPeriodOrThrow(string path)
    {
        string cpuMax;
        try
        {
            cpuMax = Cgroup.GetValue(path, "cpu.max");
        }
        catch (GoPathError e) when (e.Err == Errno.ENOENT)
        {
            return (-1, -1);
        }
        return Cgroup.ParseCPUMax(cpuMax);
    }

    // Reads the parent's cpu.max. A missing parent file is not an error.
    private bool TryParentCPU(out long quota, out long period)
    {
        string parent = GoPath.Dir(MakePath(""));
        string cpuMax;
        try
        {
            cpuMax = Cgroup.GetValue(parent, "cpu.max");
        }
        catch (GoPathError e) when (e.Err == Errno.ENOENT)
        {
            (quota, period) = (-1, -1);
            return true;
        }
        (quota, period) = Cgroup.ParseCPUMax(cpuMax);
        return true;
    }

    public ulong CPUUsage()
    {
        string cpuStat = Cgroup.GetValue(MakePath(""), "cpu.stat");
        foreach (string line in Cgroup.ScanLines(cpuStat))
        {
            (string key, ulong value) = Cgroup.ParseKeyValue(line);
            if (key == "usage_usec")
            {
                return value * 1000;
            }
        }
        return 0;
    }

    public long NumCPU() => Cgroup.CountCpuset(GoText.TrimSpace(Cgroup.GetValue(MakePath(""), "cpuset.cpus.effective")));

    public ulong MemoryLimit()
    {
        string limStr = GoText.TrimSpace(Cgroup.GetValue(MakePath(""), "memory.max"));
        if (limStr == Cgroup.MaxLimitStr)
        {
            // A child of a limited cgroup inherits the parent's limit.
            string parentLimStr = "";
            try
            {
                parentLimStr = GoText.TrimSpace(Cgroup.GetValue(GoPath.Dir(MakePath("")), "memory.max"));
            }
            catch (GoPathError e) when (e.Err == Errno.ENOENT)
            {
            }
            if (parentLimStr.Length != 0)
            {
                limStr = parentLimStr;
            }
            if (limStr == Cgroup.MaxLimitStr)
            {
                return ulong.MaxValue;
            }
        }
        return GoText.TryParseUint(Encoding.UTF8.GetBytes(limStr), 10, 64, out ulong v, out string? err) ? v : throw new RunscException(err!);
    }

    public string MakePath(string controllerName) => GoPath.Join(Mountpoint, Path);

    public void AllowDevices(List<DeviceRule> rules) => Devices.AllowDevicesV2(MakePath(""), rules);
}

/// <summary>A systemd unit property (Go: dbus.Property with a variant value).</summary>
/// <param name="Name">The property name, such as "CPUWeight".</param>
/// <param name="Value">A bool, string, ulong, uint[], or byte[].</param>
public readonly record struct DbusProperty(string Name, object Value);

/// <summary>A v2 controller (Go: controllerv2).</summary>
internal interface IControllerV2 : IController
{
    /// <summary>The systemd properties that apply the resources.</summary>
    List<DbusProperty>? GenerateProperties(LinuxResources? spec);
}

internal abstract class MandatoryV2 : IControllerV2
{
    public bool Optional => false;

    public void Skip(LinuxResources? spec) => throw new InvalidOperationException("cgroup controller is not optional");

    public abstract void Set(LinuxResources? spec, string path);

    public abstract List<DbusProperty>? GenerateProperties(LinuxResources? spec);
}

internal sealed class Cpu2 : MandatoryV2
{
    public override List<DbusProperty>? GenerateProperties(LinuxResources? spec)
    {
        var props = new List<DbusProperty>();
        if (spec?.CPU is not { } cpu)
        {
            return props;
        }
        if (cpu.Shares is { } shares)
        {
            ulong weight = Cgroup.ConvertCPUSharesToCgroupV2Value(shares);
            if (weight != 0)
            {
                props.Add(new("CPUWeight", weight));
            }
        }
        ulong period = cpu.Period ?? 0;
        long quota = cpu.Quota ?? 0;
        if (period != 0)
        {
            props.Add(new("CPUQuotaPeriodUSec", period));
        }
        if (quota != 0 || period != 0)
        {
            // systemd rounds the quota up to the next 10ms; do it here so the
            // cgroup holds the same value.
            ulong cpuQuotaPerSecUSec = ulong.MaxValue;
            if (quota > 0)
            {
                if (period == 0)
                {
                    period = Cgroup.DefaultCPUPeriod;
                }
                cpuQuotaPerSecUSec = (ulong)(quota * 1000000) / period;
                if (cpuQuotaPerSecUSec % 10000 != 0)
                {
                    cpuQuotaPerSecUSec = ((cpuQuotaPerSecUSec / 10000) + 1) * 10000;
                }
            }
            props.Add(new("CPUQuotaPerSecUSec", cpuQuotaPerSecUSec));
        }
        return props;
    }

    public override void Set(LinuxResources? spec, string path)
    {
        if (spec?.CPU is not { } cpu)
        {
            return;
        }
        if (cpu.Shares is { } shares)
        {
            ulong weight = Cgroup.ConvertCPUSharesToCgroupV2Value(shares);
            if (weight != 0)
            {
                Cgroup.SetValue(path, "cpu.weight", weight.ToString(System.Globalization.CultureInfo.InvariantCulture));
            }
        }
        if (cpu.Period is not null || cpu.Quota is not null)
        {
            string v = Cgroup.MaxLimitStr;
            if (cpu.Quota is { } q && q > 0)
            {
                v = q.ToString(System.Globalization.CultureInfo.InvariantCulture);
            }
            ulong period = cpu.Period is { } p && p != 0 ? p : Cgroup.DefaultCPUPeriod;
            v += " " + period.ToString(System.Globalization.CultureInfo.InvariantCulture);
            Cgroup.SetValue(path, "cpu.max", v);
        }
    }
}

internal sealed class Cpuset2 : MandatoryV2
{
    public override List<DbusProperty>? GenerateProperties(LinuxResources? spec)
    {
        var props = new List<DbusProperty>();
        if (spec?.CPU is not { } cpu)
        {
            return props;
        }
        if (cpu.Cpus.Length == 0 && cpu.Mems.Length == 0)
        {
            return props;
        }
        if (cpu.Cpus.Length != 0)
        {
            props.Add(new("AllowedCPUs", Bits(cpu.Cpus, "cpus")));
        }
        if (cpu.Mems.Length != 0)
        {
            props.Add(new("AllowedMemoryNodes", Bits(cpu.Mems, "mems")));
        }
        return props;
    }

    private static byte[] Bits(string s, string what)
    {
        try
        {
            return Cgroup.RangeToBits(s);
        }
        catch (RunscException e)
        {
            throw new RunscException($"{CgroupSystemd.ErrBadResourceSpec.Message}: {what}={GoText.Quote(s)} conversion error: {e.Message}", CgroupSystemd.ErrBadResourceSpec);
        }
    }

    public override void Set(LinuxResources? spec, string path)
    {
        if (spec?.CPU is not { } cpu)
        {
            return;
        }
        if (cpu.Cpus.Length != 0)
        {
            Cgroup.SetValue(path, "cpuset.cpus", cpu.Cpus);
        }
        if (cpu.Mems.Length != 0)
        {
            Cgroup.SetValue(path, "cpuset.mems", cpu.Mems);
        }
    }
}

internal sealed class Memory2 : MandatoryV2
{
    public override List<DbusProperty>? GenerateProperties(LinuxResources? spec)
    {
        var props = new List<DbusProperty>();
        if (spec?.Memory is not { } mem)
        {
            return props;
        }
        if (mem.Swap is { } swapSpec)
        {
            if (mem.Limit is not { } limit)
            {
                throw new RunscException(CgroupSystemd.ErrBadResourceSpec.Message, CgroupSystemd.ErrBadResourceSpec);
            }
            long swap = Cgroup.ConvertMemorySwapToCgroupV2Value(swapSpec, limit);
            props.Add(new("MemorySwapMax", (ulong)swap));
        }
        if (mem.Limit is { } l)
        {
            props.Add(new("MemoryMax", (ulong)l));
        }
        if (mem.Reservation is { } r)
        {
            props.Add(new("MemoryLow", (ulong)r));
        }
        return props;
    }

    public override void Set(LinuxResources? spec, string path)
    {
        if (spec?.Memory is not { } mem)
        {
            return;
        }
        Cgroup.SetMemorySwap(spec, path);
        if (mem.Limit is { } l && Cgroup.NumToStr(l) is { Length: > 0 } lv)
        {
            Cgroup.SetValue(path, "memory.max", lv);
        }
        if (mem.Reservation is { } r && Cgroup.NumToStr(r) is { Length: > 0 } rv)
        {
            Cgroup.SetValue(path, "memory.low", rv);
        }
    }
}

internal sealed class Pid2 : MandatoryV2
{
    public override List<DbusProperty>? GenerateProperties(LinuxResources? spec) =>
        spec?.Pids is { } p ? [new("TasksMax", (ulong)p.Limit)] : [];

    public override void Set(LinuxResources? spec, string path)
    {
        if (spec?.Pids is not { } p)
        {
            return;
        }
        if (Cgroup.NumToStr(p.Limit) is { Length: > 0 } val)
        {
            Cgroup.SetValue(path, "pids.max", val);
        }
    }
}

internal sealed class Io2 : MandatoryV2
{
    public override List<DbusProperty>? GenerateProperties(LinuxResources? spec) => null;

    public override void Set(LinuxResources? spec, string path)
    {
        if (spec?.BlockIO is not { } blkio)
        {
            return;
        }
        int bfq = -1;
        string bfqPath = GoPath.Join(path, "io.bfq.weight");
        try
        {
            if (blkio.Weight is not null || blkio.WeightDevice is { Count: > 0 })
            {
                try
                {
                    bfq = GoOs.Open(bfqPath, LinuxAbi.O_RDWR, 0);
                }
                catch (GoPathError e) when (e.Err == Errno.ENOENT)
                {
                }
            }

            // The BFQ scheduler takes v1 weights as they are; io.weight takes v2 weights.
            if (blkio.Weight is { } w && w != 0)
            {
                if (bfq >= 0)
                {
                    GoOs.WriteAll(bfq, bfqPath, Encoding.UTF8.GetBytes(w.ToString(System.Globalization.CultureInfo.InvariantCulture)));
                }
                else
                {
                    ulong ioWeight = Cgroup.ConvertBlkIOToIOWeightValue(w);
                    Cgroup.SetValue(path, "io.weight", ioWeight.ToString(System.Globalization.CultureInfo.InvariantCulture));
                }
            }

            if (BfqDeviceWeightSupported(bfq))
            {
                foreach (LinuxWeightDevice dev in blkio.WeightDevice ?? [])
                {
                    if (dev.Weight is { } dw)
                    {
                        string val = $"{dev.Major}:{dev.Minor} {dw}\n";
                        try
                        {
                            GoOs.WriteAll(bfq, bfqPath, Encoding.UTF8.GetBytes(val));
                        }
                        catch (GoPathError e)
                        {
                            throw new RunscException($"failed to set device weight {GoText.Quote(val)}: {e.Message}", e);
                        }
                    }
                }
            }

            SetThrottle2(path, "rbps", blkio.ThrottleReadBpsDevice);
            SetThrottle2(path, "wbps", blkio.ThrottleWriteBpsDevice);
            SetThrottle2(path, "riops", blkio.ThrottleReadIOPSDevice);
            SetThrottle2(path, "wiops", blkio.ThrottleWriteIOPSDevice);
        }
        finally
        {
            if (bfq >= 0)
            {
                Posix.Close(bfq);
            }
        }
    }

    private static void SetThrottle2(string path, string name, List<LinuxThrottleDevice>? devs)
    {
        foreach (LinuxThrottleDevice dev in devs ?? [])
        {
            Cgroup.SetValue(path, "io.max", $"{dev.Major}:{dev.Minor} {name}={dev.Rate}");
        }
    }

    // bfqDeviceWeightSupported reports whether io.bfq.weight takes per-device
    // weights: a file of one number does not.
    private static bool BfqDeviceWeightSupported(int bfq)
    {
        if (bfq < 0)
        {
            return false;
        }
        if (Posix.Lseek(bfq, 0, 0) < 0)
        {
            return false;
        }
        Span<byte> buf = stackalloc byte[32];
        long n = Posix.Read(bfq, buf);
        if (n <= 0)
        {
            return false;
        }
        string s = Encoding.UTF8.GetString(buf[..(int)n]);
        return !GoText.TryParseInt(Encoding.UTF8.GetBytes(GoText.TrimSpace(s)), 10, out _, 64);
    }
}

internal sealed class HugeTLB2 : IControllerV2
{
    public bool Optional => true;

    public void Skip(LinuxResources? spec)
    {
        if (spec?.HugepageLimits is { Count: > 0 })
        {
            throw new RunscException("HugepageLimits set but hugetlb cgroup controller not found");
        }
    }

    public List<DbusProperty>? GenerateProperties(LinuxResources? spec) => null;

    public void Set(LinuxResources? spec, string path)
    {
        foreach (LinuxHugepageLimit limit in spec?.HugepageLimits ?? [])
        {
            Cgroup.SetValue(path, $"hugetlb.{limit.Pagesize}.limit_in_bytes", limit.Limit.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
    }
}
