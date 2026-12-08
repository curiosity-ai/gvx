// Port of runsc/specutils/restore.go.
//
// Error text prints old and new values with %#v; GoSyntax renders it.

using System.Diagnostics.CodeAnalysis;
using System.Text;
using Gvx.Specs;

namespace Gvx.Runsc.Specutils;

public static partial class Specutils
{
    private const string AnnotationMountPrefix = "dev.gvisor.spec.mount.";

    // Flag annotations that may change across checkpoint and restore.
    private static readonly string[] s_allowedRestoreFlagAnnotations =
    [
        AnnotationFlagPrefix + "debug",
        AnnotationFlagPrefix + "debug-log",
        AnnotationFlagPrefix + "debug-command",
        AnnotationFlagPrefix + "debug-log-format",
        AnnotationFlagPrefix + "strace",
        AnnotationFlagPrefix + "strace-syscalls",
        AnnotationFlagPrefix + "strace-log-size",
        AnnotationFlagPrefix + "log-packets",
    ];

    private static RunscException ValidateErrorWithMsg(string field, string cName, string oldV, string newV, string msg) =>
        new($"{GoText.Quote(field)} does not match across checkpoint restore for container: {GoText.Quote(cName)}, checkpoint {oldV} restore {newV}, got error {msg}");

    private static RunscException ValidateError(string field, string cName, string oldV, string newV) =>
        new($"{GoText.Quote(field)} does not match across checkpoint restore for container: {GoText.Quote(cName)}, checkpoint {oldV} restore {newV}");

    private static Mount CloneMount(Mount mnt)
    {
        var c = new Mount
        {
            Source = mnt.Source,
            Destination = mnt.Destination,
            Type = mnt.Type,
            Options = [.. mnt.Options ?? []],
            UIDMappings = [.. mnt.UIDMappings ?? []],
            GIDMappings = [.. mnt.GIDMappings ?? []],
        };
        c.Options.Sort(StringComparer.Ordinal);
        return c;
    }

    private static void ValidateMounts(string field, string cName, List<Mount>? o, List<Mount>? n)
    {
        var oldMnts = new Dictionary<string, Mount>(StringComparer.Ordinal);
        foreach (Mount m in o ?? [])
        {
            oldMnts[m.Destination] = CloneMount(m);
        }
        var newMnts = new Dictionary<string, Mount>(StringComparer.Ordinal);
        foreach (Mount m in n ?? [])
        {
            Mount mnt = CloneMount(m);
            if (!oldMnts.TryGetValue(mnt.Destination, out Mount? stored))
            {
                throw ValidateError(field, cName, GoSyntax.OfList(o), GoSyntax.OfList(n));
            }
            // Go copies the map value; the edits below must not reach the map.
            Mount oldMnt = stored.Copy<Mount>();

            // Duplicate destinations in the restore spec must be identical.
            if (newMnts.TryGetValue(mnt.Destination, out Mount? val))
            {
                if (!val.DeepEquals(mnt))
                {
                    throw ValidateErrorWithMsg(field, cName, GoSyntax.OfList(o), GoSyntax.OfList(n), "invalid mount in the restore spec");
                }
                continue;
            }
            newMnts[mnt.Destination] = mnt;

            if (ValidateArray(field, cName, oldMnt.UIDMappings, mnt.UIDMappings) is not null)
            {
                throw ValidateError(field, cName, GoSyntax.OfList(o), GoSyntax.OfList(n));
            }
            mnt = mnt.Copy<Mount>();
            oldMnt.UIDMappings = [];
            mnt.UIDMappings = [];
            if (ValidateArray(field, cName, oldMnt.GIDMappings, mnt.GIDMappings) is not null)
            {
                throw ValidateError(field, cName, GoSyntax.OfList(o), GoSyntax.OfList(n));
            }
            oldMnt.GIDMappings = [];
            mnt.GIDMappings = [];

            // Mount sources may change across restore.
            oldMnt.Source = "";
            mnt.Source = "";
            if (!oldMnt.DeepEquals(mnt))
            {
                throw ValidateError(field, cName, GoSyntax.OfList(o), GoSyntax.OfList(n));
            }
        }
        if (oldMnts.Count != newMnts.Count)
        {
            throw ValidateError(field, cName, GoSyntax.OfList(o), GoSyntax.OfList(n));
        }
    }

    private static void ValidateDevices(string field, string cName, List<LinuxDevice>? o, List<LinuxDevice>? n)
    {
        (o, n) = RemoveNvproxyFrontendDevices(o, n);
        int lo = o?.Count ?? 0, ln = n?.Count ?? 0;
        if (lo != ln)
        {
            throw ValidateErrorWithMsg(field, cName, GoSyntax.OfList(o), GoSyntax.OfList(n), "length mismatch");
        }
        if (lo == 0)
        {
            return;
        }
        // Only path and type matter: other fields may change across restore.
        var devs = new HashSet<(string, string)>();
        foreach (LinuxDevice d in o!)
        {
            if (!devs.Add((d.Path, d.Type)))
            {
                throw new RunscException($"duplicate device found in the spec {GoSyntax.VList(o)} before checkpoint for container {cName}");
            }
        }
        foreach (LinuxDevice d in n!)
        {
            if (!devs.Remove((d.Path, d.Type)))
            {
                throw ValidateError(field, cName, GoSyntax.OfList(o), GoSyntax.OfList(n));
            }
        }
        if (devs.Count != 0)
        {
            throw ValidateError(field, cName, GoSyntax.OfList(o), GoSyntax.OfList(n));
        }
    }

    private static bool ShouldValidateAnnotation(string key)
    {
        const string GvisorPrefix = "dev.gvisor.";
        const string InternalPrefix = "dev.gvisor.internal.";
        if (!key.StartsWith(GvisorPrefix, StringComparison.Ordinal))
        {
            return false;
        }
        if (key.StartsWith(InternalPrefix, StringComparison.Ordinal))
        {
            return false;
        }
        if (key.StartsWith(AnnotationContainerNameRemap, StringComparison.Ordinal))
        {
            return false;
        }
        if (key.StartsWith(AnnotationMountPrefix, StringComparison.Ordinal) && key.EndsWith(".source", StringComparison.Ordinal))
        {
            return false;
        }
        if (key.StartsWith(AnnotationFlagPrefix, StringComparison.Ordinal) && Array.IndexOf(s_allowedRestoreFlagAnnotations, key) >= 0)
        {
            return false;
        }
        return true;
    }

    private static bool IsMountOptionsAnnotation(string key)
    {
        if (!key.StartsWith(AnnotationMountPrefix, StringComparison.Ordinal))
        {
            return false;
        }
        string rest = key[AnnotationMountPrefix.Length..];
        int dot = rest.IndexOf('.');
        return dot > 0 && rest[(dot + 1)..] == "options";
    }

    private static string StripMountOptionsSize(string opts)
    {
        if (opts.Length == 0)
        {
            return "";
        }
        var kept = new List<string>();
        foreach (string opt in opts.Split(','))
        {
            if (opt.Length == 0 || opt.StartsWith("size=", StringComparison.Ordinal))
            {
                continue;
            }
            kept.Add(opt);
        }
        return string.Join(',', kept);
    }

    private static Dictionary<string, string> ExtractAnnotationsToValidate(Dictionary<string, string>? o)
    {
        var n = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach ((string key, string v) in o ?? [])
        {
            string val = v;
            if (!ShouldValidateAnnotation(key))
            {
                continue;
            }
            // A tmpfs size limit may change across restore.
            if (IsMountOptionsAnnotation(key))
            {
                val = StripMountOptionsSize(val);
                if (val.Length == 0)
                {
                    continue;
                }
            }
            n[key] = val;
        }
        return n;
    }

    private static void ValidateAnnotations(string cName, Dictionary<string, string>? before, Dictionary<string, string>? after)
    {
        Dictionary<string, string> oldM = ExtractAnnotationsToValidate(before);
        Dictionary<string, string> newM = ExtractAnnotationsToValidate(after);
        if (oldM.Count != newM.Count || oldM.Any(kv => !newM.TryGetValue(kv.Key, out string? v) || v != kv.Value))
        {
            throw ValidateError("Annotations", cName, GoSyntax.OfStringMap(oldM), GoSyntax.OfStringMap(newM));
        }
        foreach ((string key, string oldVal) in before ?? [])
        {
            string newVal = after is not null && after.TryGetValue(key, out string? a) ? a : "";
            if (IsMountOptionsAnnotation(key) && oldVal != newVal)
            {
                Log.Warningf($"Annotation {GoText.Quote(key)} changed during restore for container {GoText.Quote(cName)}: checkpoint {GoText.Quote(oldVal)}, restore {GoText.Quote(newVal)}; checkpointed tmpfs size limit is retained");
            }
        }
        foreach ((string key, string newVal) in after ?? [])
        {
            if ((before is null || !before.ContainsKey(key)) && IsMountOptionsAnnotation(key) && newVal.Length != 0)
            {
                Log.Warningf($"Annotation {GoText.Quote(key)} changed during restore for container {GoText.Quote(cName)}: checkpoint {GoText.Quote("")}, restore {GoText.Quote(newVal)}; checkpointed tmpfs size limit is retained");
            }
        }
    }

    // validateArray compares two slices as sets of comparable values. Returns
    // the error, or null.
    private static RunscException? ValidateArray<[DynamicallyAccessedMembers(GoStruct.Members)] T>(string field, string cName, List<T>? oldArr, List<T>? newArr)
    {
        int lo = oldArr?.Count ?? 0, ln = newArr?.Count ?? 0;
        if (lo != ln)
        {
            return ValidateErrorWithMsg(field, cName, ListSyntax(oldArr), ListSyntax(newArr), "length mismatch");
        }
        if (lo == 0)
        {
            return null;
        }
        var oldSet = new HashSet<string>(StringComparer.Ordinal);
        var newSet = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < lo; i++)
        {
            if (!oldSet.Add(KeyOf(oldArr![i])))
            {
                return ValidateErrorWithMsg(field, cName, ListSyntax(oldArr), ListSyntax(newArr), "duplicate value");
            }
            if (!newSet.Add(KeyOf(newArr![i])))
            {
                return ValidateErrorWithMsg(field, cName, ListSyntax(oldArr), ListSyntax(newArr), "duplicate value");
            }
        }
        if (!oldSet.SetEquals(newSet))
        {
            return ValidateError(field, cName, ListSyntax(oldArr), ListSyntax(newArr));
        }
        return null;
    }

    // A comparable value's identity: its full %#v text, which for these
    // pointer-free values covers every field.
    private static string KeyOf<T>(T v) => v switch
    {
        string s => GoText.Quote(s),
        GoStruct g => GoSyntax.Of(g),
        _ => throw new InvalidOperationException(typeof(T).Name),
    };

    private static string ListSyntax<[DynamicallyAccessedMembers(GoStruct.Members)] T>(List<T>? l) => typeof(T) == typeof(string)
        ? GoSyntax.OfStrings((List<string>?)(object?)l)
        : GoSyntax.Format(l, new GoSlice(GoTypes.StructOf(typeof(T)), typeof(List<T>)));

    private static void ValidateMap<TV>(string field, string cName, Dictionary<string, TV>? oldM, Dictionary<string, TV>? newM, Func<Dictionary<string, TV>?, string> syntax)
        where TV : notnull
    {
        int lo = oldM?.Count ?? 0, ln = newM?.Count ?? 0;
        if (lo != ln)
        {
            throw ValidateError(field, cName, syntax(oldM), syntax(newM));
        }
        foreach ((string k, TV v1) in oldM ?? [])
        {
            if (newM is null || !newM.TryGetValue(k, out TV? v2) || !ValueEquals(v1, v2))
            {
                throw ValidateError(field, cName, syntax(oldM), syntax(newM));
            }
        }
    }

    // Go's == on comparable values: struct fields compare by value, and
    // pointer fields by address.
    private static bool ValueEquals<TV>(TV a, TV b) => (a, b) switch
    {
        (string x, string y) => x == y,
        // Distinct specs never share pointers, so non-nil pointers differ.
        (LinuxRdma x, LinuxRdma y) => x.HcaHandles is null && y.HcaHandles is null && x.HcaObjects is null && y.HcaObjects is null,
        _ => Equals(a, b),
    };

    private static void ValidateCapabilities(string field, string cName, LinuxCapabilities? oldCaps, LinuxCapabilities? newCaps)
    {
        if (oldCaps is null && newCaps is null)
        {
            return;
        }
        if (oldCaps is null || newCaps is null)
        {
            throw ValidateError(field, cName, GoSyntax.OfPtr(oldCaps), GoSyntax.OfPtr(newCaps));
        }
        if (ValidateArray(field + ".Bounding", cName, oldCaps.Bounding, newCaps.Bounding) is { } e1)
        {
            throw e1;
        }
        if (ValidateArray(field + ".Effective", cName, oldCaps.Effective, newCaps.Effective) is { } e2)
        {
            throw e2;
        }
        if (ValidateArray(field + ".Inheritable", cName, oldCaps.Inheritable, newCaps.Inheritable) is { } e3)
        {
            throw e3;
        }
        if (ValidateArray(field + ".Permitted", cName, oldCaps.Permitted, newCaps.Permitted) is { } e4)
        {
            throw e4;
        }
        if (ValidateArray(field + ".Ambient", cName, oldCaps.Ambient, newCaps.Ambient) is { } e5)
        {
            throw e5;
        }
    }

    private static void ValidateResources(string field, string cName, LinuxResources? oldR, LinuxResources? newR)
    {
        if (oldR is null && newR is null)
        {
            return;
        }
        if (oldR is null || newR is null)
        {
            throw ValidateError(field, cName, GoSyntax.OfPtr(oldR), GoSyntax.OfPtr(newR));
        }
        LinuxResources before = oldR.Copy<LinuxResources>();
        LinuxResources after = newR.Copy<LinuxResources>();
        if (ValidateArray(field + ".HugepageLimits", cName, before.HugepageLimits, after.HugepageLimits) is not null)
        {
            throw ValidateError(field + ".HugepageLimits", cName, GoSyntax.OfPtr(oldR), GoSyntax.OfPtr(newR));
        }
        before.HugepageLimits = after.HugepageLimits = null;

        // Device cgroup rules may change across restore.
        before.Devices = after.Devices = null;

        ValidateMap(field + ".Rdma", cName, before.Rdma, after.Rdma, RdmaSyntax);
        before.Rdma = after.Rdma = null;
        ValidateMap(field + ".Unified", cName, before.Unified, after.Unified, GoSyntax.OfStringMap);
        before.Unified = after.Unified = null;

        if (!before.DeepEquals(after))
        {
            throw ValidateError(field, cName, GoSyntax.OfPtr(oldR), GoSyntax.OfPtr(newR));
        }
    }

    private static string RdmaSyntax(Dictionary<string, LinuxRdma>? m) =>
        GoSyntax.Format(m, new GoMap(GoTypes.StructOf(typeof(LinuxRdma)), typeof(Dictionary<string, LinuxRdma>)));

    private static List<LinuxNamespace>? CopyNamespaceArr(List<LinuxNamespace>? arr) =>
        [.. (arr ?? []).Select(n => new LinuxNamespace { Type = n.Type })];

    private static void ValidateStruct(string field, string cName, GoStruct? oldS, GoStruct? newS, Func<GoStruct?, string> syntax)
    {
        bool equal = oldS is null ? newS is null : oldS.DeepEquals(newS);
        if (!equal)
        {
            throw ValidateError(field, cName, syntax(oldS), syntax(newS));
        }
    }

    private static T IfNil<T>(T? v)
        where T : GoStruct, new() => v ?? new T();

    private static void ValidateArgs(List<string>? oldArgs, List<string>? newArgs, string cName)
    {
        int lo = oldArgs?.Count ?? 0, ln = newArgs?.Count ?? 0;
        if (lo != ln)
        {
            throw ValidateError("Args", cName, GoSyntax.OfStrings(oldArgs), GoSyntax.OfStrings(newArgs));
        }
        if (lo == 0)
        {
            return;
        }
        // The executable may move across restore if its name stays the same.
        if (oldArgs![0] != newArgs![0])
        {
            if (GoPath.Base(oldArgs[0]) != GoPath.Base(newArgs[0]))
            {
                throw ValidateError("Args", cName, GoSyntax.OfStrings(oldArgs), GoSyntax.OfStrings(newArgs));
            }
            Log.Warningf($"Validating args with the exec paths, old: {oldArgs[0]} new: {newArgs[0]}");
        }
        if (!oldArgs.Skip(1).SequenceEqual(newArgs.Skip(1)))
        {
            throw ValidateError("Args", cName, GoSyntax.OfStrings(oldArgs), GoSyntax.OfStrings(newArgs));
        }
    }

    private static void ValidateSpecForContainer(Spec oSpec, Spec nSpec, string cName)
    {
        Spec oldSpec = oSpec.Copy<Spec>();
        Spec newSpec = nSpec.Copy<Spec>();

        if (oldSpec.Version != newSpec.Version)
        {
            throw ValidateError("OCI Version", cName, GoSyntax.OfString(oldSpec.Version), GoSyntax.OfString(newSpec.Version));
        }
        oldSpec.Version = newSpec.Version = "";

        // As in Go, this edits the Root of the original specs.
        oldSpec.Root = IfNil(oldSpec.Root);
        newSpec.Root = IfNil(newSpec.Root);
        if (oldSpec.Root.Readonly != newSpec.Root.Readonly)
        {
            throw ValidateError("Root.Readonly", cName, GoSyntax.OfBool(oldSpec.Root.Readonly), GoSyntax.OfBool(newSpec.Root.Readonly));
        }
        oldSpec.Root.Path = "";
        newSpec.Root.Path = "";

        ValidateMounts("Mounts", cName, oldSpec.Mounts, newSpec.Mounts);
        oldSpec.Mounts = newSpec.Mounts = null;

        ValidateAnnotations(cName, oldSpec.Annotations, newSpec.Annotations);
        oldSpec.Annotations = newSpec.Annotations = null;

        oldSpec.Process = IfNil(oldSpec.Process);
        newSpec.Process = IfNil(newSpec.Process);
        Process oldProcess = oldSpec.Process.Copy<Process>();
        Process newProcess = newSpec.Process.Copy<Process>();
        if (oldProcess.Terminal != newProcess.Terminal)
        {
            throw ValidateError("Terminal", cName, GoSyntax.OfBool(oldProcess.Terminal), GoSyntax.OfBool(newProcess.Terminal));
        }
        if (oldProcess.Cwd != newProcess.Cwd)
        {
            throw ValidateError("Cwd", cName, GoSyntax.OfString(oldProcess.Cwd), GoSyntax.OfString(newProcess.Cwd));
        }
        ValidateStruct("User", cName, oldProcess.User, newProcess.User, s => GoSyntax.Of(s!));
        oldProcess.User = new User();
        newProcess.User = new User();
        if (ValidateArray("Rlimits", cName, oldProcess.Rlimits, newProcess.Rlimits) is { } re)
        {
            throw re;
        }
        oldProcess.Rlimits = newProcess.Rlimits = null;
        ValidateArgs(oldProcess.Args, newProcess.Args, cName);
        oldProcess.Args = newProcess.Args = null;
        ValidateCapabilities("Capabilities", cName, oldProcess.Capabilities, newProcess.Capabilities);
        oldProcess.Capabilities = newProcess.Capabilities = null;

        oldSpec.Linux = IfNil(oldSpec.Linux);
        newSpec.Linux = IfNil(newSpec.Linux);
        Linux oldLinux = oldSpec.Linux.Copy<Linux>();
        Linux newLinux = newSpec.Linux.Copy<Linux>();
        ValidateMap("Sysctl", cName, oldLinux.Sysctl, newLinux.Sysctl, GoSyntax.OfStringMap);
        oldLinux.Sysctl = newLinux.Sysctl = null;
        ValidateStruct("Seccomp", cName, oldLinux.Seccomp, newLinux.Seccomp, s => GoSyntax.OfPtr((LinuxSeccomp?)s));
        oldLinux.Seccomp = newLinux.Seccomp = null;
        ValidateDevices("Devices", cName, oldLinux.Devices, newLinux.Devices);
        oldLinux.Devices = newLinux.Devices = null;
        try
        {
            ValidateResources("Resources", cName, oldLinux.Resources, newLinux.Resources);
        }
        catch (RunscException e)
        {
            Log.Warningf($"specs.Linux.Resources has been changed during restore, err {e.Message}");
        }
        oldLinux.Resources = newLinux.Resources = null;
        if (ValidateArray("UIDMappings", cName, oldLinux.UIDMappings, newLinux.UIDMappings) is { } ue)
        {
            throw ue;
        }
        oldLinux.UIDMappings = newLinux.UIDMappings = null;
        if (ValidateArray("GIDMappings", cName, oldLinux.GIDMappings, newLinux.GIDMappings) is { } ge)
        {
            throw ge;
        }
        oldLinux.GIDMappings = newLinux.GIDMappings = null;
        if (ValidateArray("Namespace", cName, CopyNamespaceArr(oldLinux.Namespaces), CopyNamespaceArr(newLinux.Namespaces)) is { } ne)
        {
            throw ne;
        }
        oldLinux.Namespaces = newLinux.Namespaces = null;

        // Fields that may change across restore.
        oldSpec.Hostname = newSpec.Hostname = "";
        oldSpec.Domainname = newSpec.Domainname = "";
        oldProcess.Env = newProcess.Env = null;
        oldProcess.OOMScoreAdj = newProcess.OOMScoreAdj = null;
        oldLinux.CgroupsPath = newLinux.CgroupsPath = "";
        oldSpec.Hooks = newSpec.Hooks = null;

        if (!oldProcess.DeepEquals(newProcess))
        {
            throw ValidateError("Process", cName, GoSyntax.Of(oldProcess), GoSyntax.Of(newProcess));
        }
        oldSpec.Process = newSpec.Process = null;

        if (!oldLinux.DeepEquals(newLinux))
        {
            throw ValidateError("Linux", cName, GoSyntax.Of(oldLinux), GoSyntax.Of(newLinux));
        }
        oldSpec.Linux = newSpec.Linux = null;

        if (!oldSpec.DeepEquals(newSpec))
        {
            throw ValidateError("Spec", cName, GoSyntax.Of(oldSpec), GoSyntax.Of(newSpec));
        }
    }

    private static void ValidateSpecs(IReadOnlyDictionary<string, Spec?> oldSpecs, IReadOnlyDictionary<string, Spec?> newSpecs)
    {
        foreach ((string cName, Spec? newSpec) in newSpecs)
        {
            if (!oldSpecs.TryGetValue(cName, out Spec? oldSpec))
            {
                throw new RunscException($"checkpoint image does not contain spec for container: {GoText.Quote(cName)}");
            }
            try
            {
                ValidateSpecForContainer(oldSpec!, newSpec!, cName);
            }
            catch (RunscException e)
            {
                throw new RunscException($"failed to validate spec for container {GoText.Quote(cName)}: {e.Message}", e);
            }
        }
    }

    /// <summary>
    /// Validates the restore specs against the checkpointed ones, as
    /// --restore-spec-validation says. Throws with Go's message.
    /// </summary>
    public static void RestoreValidateSpec(IReadOnlyDictionary<string, Spec?> oldSpecs, IReadOnlyDictionary<string, Spec?> newSpecs, Config conf)
    {
        switch (conf.RestoreSpecValidation)
        {
            case RestoreSpecValidationPolicy.Ignore:
                return;
            case RestoreSpecValidationPolicy.Warning:
                try
                {
                    ValidateSpecs(oldSpecs, newSpecs);
                }
                catch (RunscException e)
                {
                    Log.Warningf($"Failed to validate restore spec (ignoring error as per configuration): {e.Message}");
                }
                return;
            case RestoreSpecValidationPolicy.Enforce:
                try
                {
                    ValidateSpecs(oldSpecs, newSpecs);
                }
                catch (RunscException e)
                {
                    throw new RunscException($"failed to validate restore spec: {e.Message}", e);
                }
                return;
            default:
                throw new RunscException($"invalid option for restore spec validation {(int)conf.RestoreSpecValidation}");
        }
    }

    /// <summary>Encodes the container specs as JSON.</summary>
    public static string ConvertSpecsToString(Dictionary<string, Spec?> specs) =>
        Encoding.UTF8.GetString(SpecJson.MarshalMap(specs));

    /// <summary>Decodes container specs from JSON. Throws with Go's message.</summary>
    public static Dictionary<string, Spec?>? GetSpecsFromString(string checkpointedSpecs)
    {
        if (SpecJson.UnmarshalMap(Encoding.UTF8.GetBytes(checkpointedSpecs), out Dictionary<string, Spec?>? m) is { } err)
        {
            throw new RunscException($"json unmarshal error to get container specs map, {err}");
        }
        return m;
    }
}
