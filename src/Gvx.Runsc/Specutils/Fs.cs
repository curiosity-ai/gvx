// Port of runsc/specutils/fs.go.

using System.Numerics;
using Gvx.Specs;
using LinuxAbi = Gvx.Abi.Linux;

namespace Gvx.Runsc.Specutils;

public static partial class Specutils
{
    private readonly record struct Mapping(bool Set, uint Val);

    // unix.MS_SILENT, which pkg/abi/linux does not define.
    private const uint MsSilent = 0x8000;

    // optionsMap maps mount propagation-type options to their syscall flags.
    // Setting a flag means it is set, clearing it means it is cleared.
    private static readonly Dictionary<string, Mapping> s_optionsMap = new(StringComparer.Ordinal)
    {
        ["acl"] = new(true, (uint)LinuxAbi.MS_POSIXACL),
        ["async"] = new(false, (uint)LinuxAbi.MS_SYNCHRONOUS),
        ["atime"] = new(false, (uint)LinuxAbi.MS_NOATIME),
        ["bind"] = new(true, (uint)LinuxAbi.MS_BIND),
        ["defaults"] = new(true, 0),
        ["dev"] = new(false, (uint)LinuxAbi.MS_NODEV),
        ["diratime"] = new(false, (uint)LinuxAbi.MS_NODIRATIME),
        ["dirsync"] = new(true, (uint)LinuxAbi.MS_DIRSYNC),
        ["exec"] = new(false, (uint)LinuxAbi.MS_NOEXEC),
        ["noexec"] = new(true, (uint)LinuxAbi.MS_NOEXEC),
        ["iversion"] = new(true, (uint)LinuxAbi.MS_I_VERSION),
        ["loud"] = new(false, MsSilent),
        ["mand"] = new(true, (uint)LinuxAbi.MS_MANDLOCK),
        ["noacl"] = new(false, (uint)LinuxAbi.MS_POSIXACL),
        ["noatime"] = new(true, (uint)LinuxAbi.MS_NOATIME),
        ["nodev"] = new(true, (uint)LinuxAbi.MS_NODEV),
        ["nodiratime"] = new(true, (uint)LinuxAbi.MS_NODIRATIME),
        ["noiversion"] = new(false, (uint)LinuxAbi.MS_I_VERSION),
        ["nomand"] = new(false, (uint)LinuxAbi.MS_MANDLOCK),
        ["norelatime"] = new(false, (uint)LinuxAbi.MS_RELATIME),
        ["nostrictatime"] = new(false, (uint)LinuxAbi.MS_STRICTATIME),
        ["nosuid"] = new(true, (uint)LinuxAbi.MS_NOSUID),
        ["rbind"] = new(true, (uint)(LinuxAbi.MS_BIND | LinuxAbi.MS_REC)),
        ["relatime"] = new(true, (uint)LinuxAbi.MS_RELATIME),
        ["remount"] = new(true, (uint)LinuxAbi.MS_REMOUNT),
        ["ro"] = new(true, (uint)LinuxAbi.MS_RDONLY),
        ["rw"] = new(false, (uint)LinuxAbi.MS_RDONLY),
        ["silent"] = new(true, MsSilent),
        ["strictatime"] = new(true, (uint)LinuxAbi.MS_STRICTATIME),
        ["suid"] = new(false, (uint)LinuxAbi.MS_NOSUID),
        ["sync"] = new(true, (uint)LinuxAbi.MS_SYNCHRONOUS),
    };

    // propOptionsMap is similar to optionsMap, but it lists propagation options
    // that cannot be used together with other flags.
    private static readonly Dictionary<string, Mapping> s_propOptionsMap = new(StringComparer.Ordinal)
    {
        ["private"] = new(true, (uint)LinuxAbi.MS_PRIVATE),
        ["rprivate"] = new(true, (uint)(LinuxAbi.MS_PRIVATE | LinuxAbi.MS_REC)),
        ["slave"] = new(true, (uint)LinuxAbi.MS_SLAVE),
        ["rslave"] = new(true, (uint)(LinuxAbi.MS_SLAVE | LinuxAbi.MS_REC)),
        ["unbindable"] = new(true, (uint)LinuxAbi.MS_UNBINDABLE),
        ["runbindable"] = new(true, (uint)(LinuxAbi.MS_UNBINDABLE | LinuxAbi.MS_REC)),
    };

    // invalidOptions lists options not allowed.
    //   - shared: sandbox must be isolated from the host. Propagating mount
    //     changes from the sandbox to the host breaks the isolation.
    private static readonly string[] s_invalidOptions = ["shared", "rshared"];

    /// <summary>Converts mount options to syscall flags.</summary>
    public static uint OptionsToFlags(IEnumerable<string>? opts) => OptionsToFlags(opts, s_optionsMap);

    /// <summary>Converts propagation mount options to syscall flags. Propagation options cannot be set with other options.</summary>
    public static uint PropOptionsToFlags(IEnumerable<string>? opts) => OptionsToFlags(opts, s_propOptionsMap);

    private static uint OptionsToFlags(IEnumerable<string>? opts, Dictionary<string, Mapping> source)
    {
        uint rv = 0;
        foreach (string opt in opts ?? [])
        {
            if (source.TryGetValue(opt, out Mapping m))
            {
                if (m.Set)
                {
                    rv |= m.Val;
                }
                else
                {
                    rv &= ~m.Val;
                }
            }
        }
        return rv;
    }

    /// <summary>Reports whether the mount options make a read-only mount.</summary>
    public static bool IsReadonlyMount(IEnumerable<string>? opts)
    {
        foreach (string o in opts ?? [])
        {
            if (o is "ro" or "rro")
            {
                return true;
            }
        }
        return false;
    }

    private static void ValidateMount(Mount mnt)
    {
        if (!GoPath.IsAbs(mnt.Destination))
        {
            throw new RunscException($"Mount.Destination must be an absolute path: {GoSyntax.VPtr(mnt)}");
        }
        if (IsGoferMount(mnt))
        {
            ValidateMountOptions(mnt.Options);
        }
    }

    /// <summary>Filters out all invalid mount options, logging each one dropped.</summary>
    public static List<string> FilterMountOptions(List<string>? opts)
    {
        var o = new List<string>(opts?.Count ?? 0);
        foreach (string opt in opts ?? [])
        {
            if (ValidateMountOption(opt) is { } err)
            {
                Log.Warningf($"mount option skipped {GoText.Quote(opt)}: {err}");
            }
            else
            {
                o.Add(opt);
            }
        }
        return o;
    }

    /// <summary>Validates mount options; throws for the first invalid one.</summary>
    public static void ValidateMountOptions(IEnumerable<string>? opts)
    {
        foreach (string o in opts ?? [])
        {
            if (ValidateMountOption(o) is { } err)
            {
                throw new RunscException(err);
            }
        }
    }

    private static string? ValidateMountOption(string o)
    {
        if (Array.IndexOf(s_invalidOptions, o) >= 0)
        {
            return $"mount option {GoText.Quote(o)} is not supported";
        }
        return ValidatePropagation(o);
    }

    private static string? ValidateRootfsPropagation(string opt)
    {
        uint flags = PropOptionsToFlags([opt]);
        if ((flags & (uint)(LinuxAbi.MS_SLAVE | LinuxAbi.MS_PRIVATE)) == 0)
        {
            return $"root mount propagation option must specify private or slave: {GoText.Quote(opt)}";
        }
        return ValidatePropagation(opt);
    }

    private static string? ValidatePropagation(string opt)
    {
        uint flags = PropOptionsToFlags([opt]);
        uint exclusive = flags & (uint)(LinuxAbi.MS_SLAVE | LinuxAbi.MS_PRIVATE | LinuxAbi.MS_SHARED | LinuxAbi.MS_UNBINDABLE);
        if (BitOperations.PopCount(exclusive) > 1)
        {
            return $"mount propagation options are mutually exclusive: {GoText.Quote(opt)}";
        }
        return null;
    }

    /// <summary>Returns the mount options known to runsc, sorted.</summary>
    public static List<string> KnownMountOptions()
    {
        // rro requires mount_setattr(2) and has no corresponding mount(2) flag.
        var res = new List<string>(s_optionsMap.Count + s_propOptionsMap.Count + 1) { "rro" };
        res.AddRange(s_optionsMap.Keys);
        res.AddRange(s_propOptionsMap.Keys);
        res.Sort(StringComparer.Ordinal);
        return res;
    }
}
