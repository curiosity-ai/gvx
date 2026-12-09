// Port of the pure parts of pkg/gvx/image_pull.go (PullPolicy and
// ParsePullPolicy) and pkg/gvx/image.go (limitsFromTuning).

using Gvx.Oci;
using TuningValues = Gvx.Tuning.Values;
using TuningKeys = Gvx.Tuning.Tuning;

namespace Gvx.Sdk;

/// <summary>When the image of a run comes from its registry (Go: PullPolicy).</summary>
public static class PullPolicy
{
    /// <summary>Asks the registry first; uses the cache when it is unreachable or denies access.</summary>
    public const string Always = "always";

    /// <summary>Uses the cache and asks the registry only for a missing reference. The default.</summary>
    public const string Missing = "missing";

    /// <summary>Uses the cache only.</summary>
    public const string Never = "never";
}

public static partial class GvxSdk
{
    /// <summary>ParsePullPolicy converts a --pull flag; empty text selects PullMissing.</summary>
    public static string ParsePullPolicy(string text)
    {
        string p = GoText.TrimSpace(text).ToLowerInvariant();
        switch (p)
        {
            case "":
                return PullPolicy.Missing;
            case PullPolicy.Always:
            case PullPolicy.Missing:
            case PullPolicy.Never:
                return p;
        }
        throw GvxErrors.Errorf($"gvx: invalid configuration: pull policy {GoText.Quote(text)} must be always, missing, or never", GvxErrors.ErrInvalidConfig);
    }

    /// <summary>limitsFromTuning: the size budgets that the oci.* tunables of t set.</summary>
    internal static Limits LimitsFromTuning(TuningValues t) => new()
    {
        MaxJSONBytes = t.Size(TuningKeys.OCIMaxJSONBytes),
        MaxBlobBytes = t.Size(TuningKeys.OCIMaxBlobBytes),
        MaxLayerBytes = t.Size(TuningKeys.OCIMaxLayerBytes),
        MaxImageBytes = t.Size(TuningKeys.OCIMaxImageBytes),
        MaxEntryBytes = t.Size(TuningKeys.OCIMaxEntryBytes),
        MaxEntries = t.Int(TuningKeys.OCIMaxEntries),
        MaxArchiveEntries = t.Int(TuningKeys.OCIMaxArchiveEntries),
        MaxZstdWindowBytes = (ulong)t.Size(TuningKeys.OCIMaxZstdWindowBytes),
        RegistryIdleTimeout = TimeSpan.FromTicks(t.Duration(TuningKeys.OCIRegistryIdleTimeout) / 100),
    };
}
