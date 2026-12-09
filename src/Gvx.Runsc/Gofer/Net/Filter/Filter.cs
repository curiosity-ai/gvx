// Port of runsc/gofer/net/filter: filter.go and filter_precompiled.go. The
// Go tree ships the precompiled table with precompilation disabled, so the
// table is empty here too. Go's re-exports of config.Options, config.Mode,
// ProxyMode, and PasstMode are the config types themselves.

using Gvx.Runsc.Gofer.Net.Filter.Config;
using GoferFilter = Gvx.Runsc.Gofer.Filter.Filter;
using PcsProgram = Gvx.Seccomp.PrecompiledSeccomp.Program;

namespace Gvx.Runsc.Gofer.Net.Filter;

/// <summary>
/// Defines every syscall the netgofer may make and installs seccomp filters
/// against the rest (Go: package filter).
/// </summary>
public static class Filter
{
    // Go: precompiledProgramNames, populated at generation time.
    private static readonly string[] s_precompiledProgramNames = [];

    /// <summary>Whether precompilation was disabled at build time (Go: PrecompilationDisabledAtBuildTime).</summary>
    public const bool PrecompilationDisabledAtBuildTime = true;

    /// <summary>Installs seccomp filters (Go: Install). Throws on failure.</summary>
    public static void Install(Options opt) => GoferFilter.Install(opt, GetPrecompiled, ListPrecompiled);

    /// <summary>The precompiled program for programName, if any (Go: GetPrecompiled).</summary>
    public static (PcsProgram Program, bool Ok) GetPrecompiled(string programName) => (new PcsProgram(), false);

    /// <summary>All registered program names (Go: ListPrecompiled).</summary>
    public static string[] ListPrecompiled() => [.. s_precompiledProgramNames];
}
