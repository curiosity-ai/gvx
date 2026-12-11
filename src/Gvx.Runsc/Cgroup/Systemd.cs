// Port of runsc/cgroup/systemd.go: cgroups that systemd manages.
//
// The D-Bus calls to systemd (StartTransientUnit, SetUnitProperties,
// AttachProcessesToUnit, the version query) are not ported: the port has no
// D-Bus client yet. Path handling, property generation, and the compat
// directory are ported.

using Gvx.Errors;
using Gvx.Specs;
using Microsoft.Win32.SafeHandles;

namespace Gvx.Runsc.Cgroup;

/// <summary>A cgroup v2 that systemd manages as a transient scope (Go: cgroupSystemd).</summary>
[GoName("cgroup.cgroupSystemd")]
public sealed class CgroupSystemd : GoStruct, ICgroup
{
    // The controllers whose spec files a compat directory gets.
    private static readonly string[] s_compatDirControllers = ["cpu", "memory", "pids"];

    /// <summary>Go: ErrBadResourceSpec.</summary>
    public static readonly RunscException ErrBadResourceSpec = new("misconfigured resource spec");

    /// <summary>Go: ErrInvalidSlice.</summary>
    public static readonly RunscException ErrInvalidSlice = new("invalid slice name");

    /// <summary>The embedded cgroup v2.</summary>
    [Json(""), Embedded] public CgroupV2 CgroupV2 = new();

    /// <summary>The name of the scope.</summary>
    [Json("Name")] public string Name = "";

    /// <summary>The slice that holds the scope.</summary>
    [Json("Parent")] public string Parent = "";

    /// <summary>The prefix of the scope name.</summary>
    [Json("ScopePrefix")] public string ScopePrefix = "";

    /// <summary>The resources Install asked for, applied by Join.</summary>
    public LinuxResources? InitialResources { get; private set; }

    /// <summary>The unit properties Install built.</summary>
    public List<DbusProperty> Properties { get; } = [];

    public string Mountpoint { get => CgroupV2.Mountpoint; set => CgroupV2.Mountpoint = value; }

    public string Path { get => CgroupV2.Path; set => CgroupV2.Path = value; }

    public List<string>? Controllers { get => CgroupV2.Controllers; set => CgroupV2.Controllers = value; }

    public List<string>? Own { get => CgroupV2.Own; set => CgroupV2.Own = value; }

    public override string ToString() => GoSyntax.VPtr(this, names: true);

    /// <summary>Whether /run/systemd/system is a directory, checked once.</summary>
    public static bool IsRunningSystemd() => s_runningSystemd.Value;

    private static readonly Lazy<bool> s_runningSystemd = new(() =>
        GoOs.TryStat("/run/systemd/system", out GoFileInfo fi, follow: false) == Errno.NOERRNO && fi.IsDir);

    /// <summary>
    /// Builds the systemd cgroup of cgv2, whose Path is "slice:prefix:name".
    /// Throws: connecting to systemd over D-Bus is not ported.
    /// </summary>
    public static CgroupSystemd New(CgroupV2 cgv2)
    {
        if (!IsRunningSystemd())
        {
            throw new RunscException("systemd not running on host");
        }
        CgroupSystemd cg = Parse(cgv2);
        throw new RunscException($"connecting to systemd for {GoText.Quote(cg.UnitName())} over D-Bus is not supported");
    }

    /// <summary>The path and name checks of newCgroupV2Systemd, without D-Bus.</summary>
    public static CgroupSystemd Parse(CgroupV2 cgv2)
    {
        var cg = new CgroupSystemd { CgroupV2 = cgv2.Copy<CgroupV2>() };
        string[] parts = cg.Path.Split(':');
        if (parts.Length != 3)
        {
            throw new RunscException($"expected cgroupsPath to be of format \"slice:prefix:name\" for systemd cgroups, got {GoText.Quote(cg.Path)} instead");
        }
        cg.Parent = parts[0];
        cg.ScopePrefix = parts[1];
        cg.Name = parts[2];
        if (ValidSlice(cg.Parent) is { } err)
        {
            throw new RunscException($"{Cgroup.ErrInvalidGroupPath.Message}: {err.Message}", Cgroup.ErrInvalidGroupPath);
        }
        // Rewrite Path to the full path below the mount point.
        cg.Path = GoPath.Join(ExpandSlice(cg.Parent), cg.UnitName());
        return cg;
    }

    /// <summary>
    /// Creates the scope directory directly, for a subcontainer that shares
    /// the sandbox scope, and fills in the cpu, memory, and pids files.
    /// </summary>
    public void InstallCompatDir(LinuxResources? res)
    {
        string path = MakePath("");
        try
        {
            GoOs.MkdirAll(path, 0x1ed);
        }
        catch (GoPathError e)
        {
            throw new RunscException($"creating compat cgroup dir {GoText.Quote(path)}: {e.Message}", e);
        }
        if (!(Own?.Contains(path) ?? false))
        {
            (Own ??= []).Add(path);
        }
        if (res is null)
        {
            return;
        }
        foreach (string name in s_compatDirControllers)
        {
            if (!Cgroup.s_controllers2.TryGetValue(name, out IControllerV2? ctrlr))
            {
                continue;
            }
            try
            {
                ctrlr.Set(res, path);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                if (IsCompatDirIgnorableErr(e))
                {
                    Log.Debugf($"Skipping {GoText.Quote(name)} spec-file population for compat cgroup {GoText.Quote(path)}: {e.Message}");
                    continue;
                }
                throw new RunscException($"populating {GoText.Quote(name)} spec files for compat cgroup {GoText.Quote(path)}: {e.Message}", e);
            }
        }
    }

    private static bool IsCompatDirIgnorableErr(Exception e) =>
        GoOs.IsNotExist(e) || GoOs.IsPermission(e) || RunscException.ErrnoOf(e) == Errno.EROFS;

    /// <summary>Builds the unit properties of the scope. The unit starts in Join.</summary>
    public void Install(LinuxResources? res)
    {
        Log.Debugf($"Installing systemd cgroup resource controller under {Parent}");
        Properties.Add(new DbusProperty("Slice", Parent));
        Properties.Add(new DbusProperty("Description", "Secure container " + Name));
        Properties.Add(new DbusProperty("PIDs", new[] { (uint)Environment.ProcessId }));
        // Accounting starts the controllers in the unit.
        Properties.Add(new DbusProperty("MemoryAccounting", true));
        Properties.Add(new DbusProperty("CPUAccounting", true));
        Properties.Add(new DbusProperty("TasksAccounting", true));
        Properties.Add(new DbusProperty("IOAccounting", true));
        Properties.Add(new DbusProperty("Delegate", true));
        Properties.Add(new DbusProperty("DefaultDependencies", false));
        Properties.AddRange(ResourceProps(res));
        InitialResources = res;
    }

    /// <summary>Throws: setting unit properties over D-Bus is not ported.</summary>
    public void Update(LinuxResources? res)
    {
        Log.Debugf($"Updating systemd cgroup resource controller under {Parent}");
        ResourceProps(res);
        throw new RunscException($"setting systemd unit properties of {GoText.Quote(UnitName())} over D-Bus is not supported");
    }

    /// <summary>Removes the directories Install or the compat setup created.</summary>
    public void Uninstall() => CgroupV2.Uninstall();

    /// <summary>The scope unit name, "prefix-name.scope".</summary>
    public string UnitName() => $"{ScopePrefix}-{Name}.scope";

    public string MakePath(string controllerName) => GoPath.Join(Mountpoint, ExpandSlice(Parent), UnitName());

    public SafeFileHandle CloneIntoCgroup() =>
        throw new RunscException($"CLONE_INTO_CGROUP cannot be used with systemd cgroup {GoText.Quote(UnitName())}");

    /// <summary>Throws: starting the transient unit over D-Bus is not ported.</summary>
    public Action Join()
    {
        Log.Debugf($"Joining systemd cgroup {UnitName()}");
        throw new RunscException($"starting systemd unit `{UnitName()}` over D-Bus is not supported");
    }

    // The methods below are promoted from the embedded cgroupV2, whose
    // MakePath joins Mountpoint and Path (the expanded scope path).
    public long CPUQuota() => CgroupV2.CPUQuota();

    public long CPUPeriod() => CgroupV2.CPUPeriod();

    public ulong CPUUsage() => CgroupV2.CPUUsage();

    public long NumCPU() => CgroupV2.NumCPU();

    public ulong MemoryLimit() => CgroupV2.MemoryLimit();

    public void AllowDevices(List<DeviceRule> rules) => Devices.AllowDevicesV2(MakePath(""), rules);

    /// <summary>
    /// Expands a slice name to its path: "test-a-b.slice" becomes
    /// "/test.slice/test-a.slice/test-a-b.slice".
    /// </summary>
    public static string ExpandSlice(string slice)
    {
        const string Suffix = ".slice";
        string sliceName = slice.EndsWith(Suffix, StringComparison.Ordinal) ? slice[..^Suffix.Length] : slice;
        // "-.slice" is the root slice.
        if (sliceName == "-")
        {
            return "/";
        }
        string path = "", prefix = "";
        foreach (string component in sliceName.Split('-'))
        {
            path += "/" + prefix + component + Suffix;
            prefix += component + "-";
        }
        return path;
    }

    /// <summary>Checks a slice name. Returns the error, or null.</summary>
    public static RunscException? ValidSlice(string slice)
    {
        const string Suffix = ".slice";
        if (slice == Suffix || !slice.EndsWith(Suffix, StringComparison.Ordinal))
        {
            return new RunscException($"{ErrInvalidSlice.Message}: {slice}", ErrInvalidSlice);
        }
        if (slice.Contains('/', StringComparison.Ordinal))
        {
            return new RunscException($"{ErrInvalidSlice.Message}: {slice}", ErrInvalidSlice);
        }
        string sliceName = slice[..^Suffix.Length];
        if (sliceName == "-")
        {
            return null;
        }
        foreach (string component in sliceName.Split('-'))
        {
            if (component.Length == 0)
            {
                return new RunscException($"{ErrInvalidSlice.Message}: {slice}", ErrInvalidSlice);
            }
        }
        return null;
    }

    /// <summary>The properties that apply res, controller by controller in sorted order.</summary>
    public List<DbusProperty> ResourceProps(LinuxResources? res)
    {
        var resProps = new List<DbusProperty>();
        foreach ((string controllerName, IControllerV2 ctrlr) in Cgroup.s_controllers2)
        {
            if (Controllers?.Contains(controllerName) ?? false)
            {
                resProps.AddRange(ctrlr.GenerateProperties(res) ?? []);
                continue;
            }
            if (ctrlr.Optional)
            {
                ctrlr.Skip(res);
            }
            else
            {
                throw new RunscException($"mandatory cgroup controller {GoText.Quote(controllerName)} is missing for {GoText.Quote(Path)}");
            }
        }
        return resProps;
    }

    /// <summary>Returns the properties one v2 controller generates (Go: generateProperties).</summary>
    public static List<DbusProperty>? GenerateProperties(string controller, LinuxResources? res) =>
        Cgroup.s_controllers2[controller].GenerateProperties(res);

    /// <summary>A systemd cgroup for tests (Go: CreateMockSystemdCgroup).</summary>
    public static CgroupSystemd CreateMock() => new()
    {
        Name = "test",
        ScopePrefix = "runsc",
        Parent = "system.slice",
        CgroupV2 = new CgroupV2 { Mountpoint = "/sys/fs/cgroup", Path = "/a/random/path" },
    };
}
