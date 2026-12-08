// Port of pkg/sentry/platform/systrap/stubfilter_precompiled.go and
// stubfilter_lookup_xplat.go. The data below is the checked-in output of
// the generator, which ran on amd64. It is not the output of the current
// rules: the sysmsg thread program predates the change of the futex val3
// matcher. Go uses this data on amd64 and builds the programs from the
// rules elsewhere; the port does the same. tests/golden/systrap/filters.txt
// holds the Go data that the tests compare.

using PcsProgram = Gvx.Seccomp.PrecompiledSeccomp.Program;
using StubfilterPkg = Gvx.Sentry.Platform.Systrap.Stubfilter.Stubfilter;

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>The precompiled stub programs (Go: stubfilter_precompiled.go and lookupStubFilter).</summary>
public static class Precompiled
{
    /// <summary>Whether precompilation was disabled at build time.</summary>
    public const bool PrecompilationDisabledAtBuildTime = false;

    private static readonly string[] s_names = ["systrap_stub_process", "systrap_syscall_thread", "systrap_sysmsg_thread"];

    private static readonly Lazy<Dictionary<string, PcsProgram>> s_runtime = new(() =>
        StubfilterPkg.PrecompiledPrograms().ToDictionary(p => p.Name, StringComparer.Ordinal));

    /// <summary>The sorted names of the precompiled programs (Go: ListPrecompiled).</summary>
    public static string[] ProgramNames() => (string[])s_names.Clone();

    /// <summary>Returns the checked-in amd64 program for a name, and whether it exists (Go: GetPrecompiled).</summary>
    public static bool GetPrecompiled(string programName, out PcsProgram? program)
    {
        program = programName switch
        {
            "systrap_stub_process" => new PcsProgram
            {
                Name = "systrap_stub_process",
                Bytecode32 =
                [
                    0x00000020, 0x00000004, 0x4a000015, 0xc000003e, 0x00000020, 0x00000000, 0x01000035, 0x0000009e,
                    0x07040025, 0x0000009e, 0x01000035, 0x0000003e, 0x0c010025, 0x0000003e, 0x370f0015, 0x00000038,
                    0x36130015, 0x0000009d, 0x01000035, 0x0000013d, 0x34250015, 0x0000013d, 0x332d0015, 0x000000ca,
                    0x00000020, 0x00000014, 0x3e000015, 0x00000000, 0x00000020, 0x00000010, 0x002e0015, 0x00001002,
                    0x002d0015, 0x00001003, 0x002c0015, 0x00001001, 0x392b0015, 0x00001004, 0x00000020, 0x00000018,
                    0x37000015, 0x00000013, 0x00000020, 0x0000001c, 0x35270015, 0x00000000, 0x00000020, 0x00000014,
                    0x33000015, 0x00000000, 0x00000020, 0x00000010, 0x00230015, 0x00008411, 0x30220015, 0x00002709,
                    0x00000020, 0x00000014, 0x2e000015, 0x00000000, 0x00000020, 0x0000001c, 0x2c000015, 0x00000000,
                    0x00000020, 0x00000010, 0x02000015, 0x00000001, 0x00000020, 0x00000018, 0x001a0015, 0x00000009,
                    0x00000020, 0x00000010, 0x26000015, 0x0000003b, 0x00000020, 0x00000018, 0x24000015, 0x00000001,
                    0x00000020, 0x00000020, 0x22000015, 0x1337133d, 0x00000020, 0x00000024, 0x20000015, 0x1337133b,
                    0x00000020, 0x00000028, 0x1e000015, 0x13371339, 0x00000020, 0x0000002c, 0x1c0e0015, 0x13371337,
                    0x00000020, 0x00000010, 0x1a000015, 0x00000001, 0x00000020, 0x00000014, 0x18000015, 0x00000000,
                    0x00000020, 0x0000001c, 0x16000015, 0x00000000, 0x00000020, 0x00000018, 0x00060015, 0x00000000,
                    0x13050015, 0x00000008, 0x00000020, 0x0000001c, 0x11000015, 0x00000000, 0x00000020, 0x00000018,
                    0x00010015, 0x00000000, 0x0e000015, 0x00000001, 0x00000006, 0x7fff0000, 0x01000035, 0x0000003c,
                    0x0a060025, 0x0000003c, 0x01000035, 0x0000000f, 0x08030025, 0x0000000f, 0x01000035, 0x0000000b,
                    0x07060015, 0x0000000b, 0x06050015, 0x00000009, 0x05040015, 0x00000027, 0x01000035, 0x00000083,
                    0x02010025, 0x00000083, 0x02010015, 0x0000006e, 0x01000015, 0x000000e7, 0x00000006, 0x7fff0000,
                    0x00000006, 0x00030000,
                ],
                VarOffsets = new Dictionary<string, int[]?>(StringComparer.Ordinal)
                {
                    ["stub_ro_map_len_high32bits"] = [95],
                    ["stub_ro_map_len_low32bits"] = [91],
                    ["stub_start_high32bits"] = [87],
                    ["stub_start_low32bits"] = [83],
                },
            },
            "systrap_sysmsg_thread" => new PcsProgram
            {
                Name = "systrap_sysmsg_thread",
                Bytecode32 =
                [
                    0x00000020, 0x00000004, 0x37000015, 0xc000003e, 0x00000020, 0x00000000, 0x01000035, 0x0000009e,
                    0x02010025, 0x0000009e, 0x330d0015, 0x0000000f, 0x32110015, 0x000000ca, 0x00000020, 0x00000014,
                    0x30000015, 0x00000000, 0x00000020, 0x00000010, 0x00030015, 0x00001002, 0x00020015, 0x00001003,
                    0x00010015, 0x00001001, 0x2b000015, 0x00001004, 0x00000020, 0x0000000c, 0x29000035, 0x13371337,
                    0x27000015, 0x13371337, 0x00000020, 0x00000008, 0x26250025, 0x13371339, 0x00000020, 0x0000000c,
                    0x24000035, 0x1337133b, 0x22000015, 0x1337133b, 0x00000020, 0x00000008, 0x21200025, 0x1337133d,
                    0x00000020, 0x00000014, 0x1f000035, 0x1337133b, 0x02000015, 0x1337133b, 0x00000020, 0x00000010,
                    0x1c000025, 0x1337133d, 0x00000020, 0x0000001c, 0x1a000015, 0x00000000, 0x00000020, 0x00000028,
                    0x18000015, 0x00000000, 0x00000020, 0x0000002c, 0x16000015, 0x00000000, 0x00000020, 0x00000030,
                    0x14000015, 0x00000000, 0x00000020, 0x00000034, 0x12000015, 0x00000000, 0x00000020, 0x00000038,
                    0x10000015, 0x00000000, 0x00000020, 0x0000003c, 0x0e000015, 0x00000000, 0x00000020, 0x0000000c,
                    0x0c000035, 0x1337133b, 0x02000015, 0x1337133b, 0x00000020, 0x00000008, 0x09000025, 0x1337133d,
                    0x00000020, 0x00000018, 0x04000015, 0x00000001, 0x00000020, 0x00000020, 0x02000015, 0x00000001,
                    0x00000020, 0x00000024, 0x00020015, 0x00000000, 0x00000020, 0x00000018, 0x01000015, 0x00000000,
                    0x00000006, 0x7fff0000, 0x00000006, 0x00030000,
                ],
                VarOffsets = new Dictionary<string, int[]?>(StringComparer.Ordinal)
                {
                    ["stub_start_high32bits"] = [31, 33],
                    ["stub_start_low32bits"] = [37],
                    ["stub_sysmsg_start_high32bits"] = [41, 43, 51, 53, 89, 91],
                    ["stub_sysmsg_start_low32bits"] = [47, 57, 95],
                },
            },
            "systrap_syscall_thread" => new PcsProgram
            {
                Name = "systrap_syscall_thread",
                Bytecode32 =
                [
                    0x00000020, 0x00000004, 0x03000015, 0xc000003e, 0x00000020, 0x00000000, 0x01000015, 0x000000e7,
                    0x00000006, 0x7fc00000, 0x00000006, 0x7fff0000,
                ],
            },
            _ => null,
        };
        return program is not null;
    }

    /// <summary>
    /// Returns the program for name (Go: lookupStubFilter). amd64 uses the
    /// checked-in data; other architectures build the programs from the
    /// rules of the stubfilter package once.
    /// </summary>
    public static bool Lookup(string name, out PcsProgram? program)
    {
        if (Gvx.Sentry.Arch.Arch.Host == Gvx.Sentry.Arch.Arch.AMD64)
        {
            return GetPrecompiled(name, out program);
        }
        Dictionary<string, PcsProgram> programs;
        try
        {
            programs = s_runtime.Value;
        }
        catch (Gvx.Seccomp.SeccompException e)
        {
            throw new InvalidOperationException($"cannot build the seccomp programs of the stubs: {e.Message}", e);
        }
        return programs.TryGetValue(name, out program);
    }
}
