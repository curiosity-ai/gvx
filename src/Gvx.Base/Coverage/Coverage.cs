// Port of pkg/coverage/coverage.go, the default (!kcov) build. The kcov build
// (coverage_unsafe.go) reads Go compiler coverage counters through
// internal/coverage/rtcov and has no .NET counterpart, so it is not ported.

namespace Gvx;

/// <summary>
/// Go coverage collection for kcov (Go package coverage). This is the
/// default build, in which no coverage data exists.
/// </summary>
public static class Coverage
{
    /// <summary>Reports whether any coverage data is available.</summary>
    public static bool Available() => false;

    /// <summary>Sets up coverage reporting; a no-op in this build.</summary>
    public static void EnableReport(Stream w)
    {
    }

    /// <summary>Writes a coverage report; a no-op in this build. Returns null, Go's nil error.</summary>
    public static Exception? Report() => null;

    /// <summary>Reports whether the kcov interface should be made available.</summary>
    public static bool KcovSupported() => false;

    /// <summary>Initializes global kcov data; a no-op in this build.</summary>
    public static void InitCoverageData()
    {
    }

    /// <summary>Clears coverage data; a no-op in this build.</summary>
    public static void ClearCoverageData()
    {
    }

    /// <summary>Writes the covered PCs to w and returns how many bytes it wrote; always 0 here.</summary>
    public static long ConsumeCoverageData(Stream w) => 0;

    /// <summary>Writes information about the block of pc; a no-op in this build.</summary>
    public static Exception? Symbolize(TextWriter output, ulong pc) => null;

    /// <summary>Writes every PC with its source position; a no-op in this build.</summary>
    public static Exception? WriteAllBlocks(TextWriter output) => null;
}
