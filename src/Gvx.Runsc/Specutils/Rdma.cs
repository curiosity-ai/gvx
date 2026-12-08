// Port of runsc/specutils/rdma.go and runsc/specutils/seccomp.go.

using Gvx.Specs;

namespace Gvx.Runsc.Specutils;

/// <summary>
/// A uverbs device of the spec (Go: rdma.UverbsSpec). pkg/rdma is not
/// ported yet, so the type lives here until it is.
/// </summary>
/// <param name="Name">The device file name, such as "uverbs0".</param>
/// <param name="Major">The char device major number from the spec.</param>
/// <param name="Minor">The char device minor number from the spec.</param>
public readonly record struct UverbsSpec(string Name, long Major, long Minor);

public static partial class Specutils
{
    private const string UverbsPrefix = "/dev/infiniband/uverbs";

    /// <summary>Returns the uverbs devices of the spec in spec order, or null when there is no Linux section.</summary>
    public static List<UverbsSpec>? UverbsDevicesInSpec(Spec spec)
    {
        if (spec.Linux is null)
        {
            return null;
        }
        List<UverbsSpec>? o = null;
        foreach (LinuxDevice dev in spec.Linux.Devices ?? [])
        {
            if (!dev.Path.StartsWith(UverbsPrefix, StringComparison.Ordinal))
            {
                continue;
            }
            (o ??= []).Add(new UverbsSpec(GoPath.Base(dev.Path), dev.Major, dev.Minor));
        }
        return o;
    }

    /// <summary>Reports whether RDMA is enabled for the spec: --rdmaproxy and a uverbs device.</summary>
    public static bool RDMAEnabled(Spec spec, Config conf) => conf.RDMAProxy && SpecHasUverbsDevice(spec);

    private static bool SpecHasUverbsDevice(Spec spec) =>
        spec.Linux?.Devices?.Any(d => d.Path.StartsWith(UverbsPrefix, StringComparison.Ordinal)) ?? false;

    private static List<string> KnownSeccompActions() =>
    [
        SpecsGo.ActKill,
        SpecsGo.ActKillProcess,
        SpecsGo.ActKillThread,
        SpecsGo.ActTrap,
        SpecsGo.ActErrno,
        SpecsGo.ActTrace,
        SpecsGo.ActLog,
        SpecsGo.ActAllow,
    ];

    private static List<string> KnownSeccompOperators() =>
    [
        SpecsGo.OpEqualTo,
        SpecsGo.OpNotEqual,
        SpecsGo.OpGreaterThan,
        SpecsGo.OpGreaterEqual,
        SpecsGo.OpLessThan,
        SpecsGo.OpLessEqual,
        SpecsGo.OpMaskedEqual,
    ];

    private static List<string> KnownSeccompArchs() => [SpecsGo.ArchX86_64, SpecsGo.ArchAARCH64];

    private static List<string> KnownSeccompFlags() => ["SECCOMP_FILTER_FLAG_TSYNC"];

    private static List<string> SupportedSeccompFlags() => ["SECCOMP_FILTER_FLAG_TSYNC"];
}
