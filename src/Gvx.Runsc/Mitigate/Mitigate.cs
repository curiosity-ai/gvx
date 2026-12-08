// Port of runsc/mitigate/mitigate.go and mock.go.

using System.Globalization;
using System.Text.RegularExpressions;

namespace Gvx.Runsc.Mitigate;

/// <summary>
/// The CPUs of the system from /proc/cpuinfo (Go <c>mitigate.CPUSet</c>).
/// Threads with the same core and physical IDs are hyperthread pairs.
/// </summary>
public sealed class CPUSet : List<CPU>
{
    /// <summary>Reports whether any CPU is vulnerable to MDS.</summary>
    public bool IsVulnerable() => this.Any(c => c.IsVulnerable());

    /// <summary>The CPUs, one String block each, joined by newlines.</summary>
    public override string ToString() => string.Join("\n", this.Select(c => c.ToString()));
}

/// <summary>One hyperthread from /proc/cpuinfo (Go <c>mitigate.CPU</c>).</summary>
public sealed class CPU
{
    internal long ProcessorNumber;
    internal string VendorID = "";
    internal long CpuFamily;
    internal long Model;
    internal long PhysicalID;
    internal long CoreID;
    internal HashSet<string> Bugs = [];

    /// <summary>
    /// Formats the CPU in cpuinfo form. Go prints the bugs in map order, which
    /// varies; the port prints them in first-seen order.
    /// </summary>
    public override string ToString() =>
        $"{Mitigate.ProcessorKey}: {ProcessorNumber}\n" +
        $"{Mitigate.VendorIDKey}: {VendorID}\n" +
        $"{Mitigate.CpuFamilyKey}: {CpuFamily}\n" +
        $"{Mitigate.ModelKey}: {Model}\n" +
        $"{Mitigate.PhysicalIDKey}: {PhysicalID}\n" +
        $"{Mitigate.CoreIDKey}: {CoreID}\n" +
        $"{Mitigate.BugsKey}: {string.Join(' ', Bugs)}\n";

    /// <summary>Reports whether the CPU lists the mds bug.</summary>
    public bool IsVulnerable() => Bugs.Contains(Mitigate.Mds);

    /// <summary>Reports whether vendor, family, model, and bugs are equal.</summary>
    public bool SimilarTo(CPU other) =>
        VendorID == other.VendorID && other.CpuFamily == CpuFamily && other.Model == Model &&
        other.Bugs.Count == Bugs.Count && Bugs.All(other.Bugs.Contains);
}

/// <summary>Data for CPUs to mitigate in tests (Go <c>mitigate.MockCPU</c>).</summary>
public sealed record MockCPU(
    string Name,
    string VendorID = "",
    long Family = 0,
    long Model = 0,
    string ModelName = "",
    string Bugs = "",
    long PhysicalCores = 0,
    long Cores = 0,
    long ThreadsPerCore = 0)
{
    /// <summary>A two-thread Intel Cascade Lake machine.</summary>
    public static readonly MockCPU CascadeLake2 = new("CascadeLake", "GenuineIntel", 6, 85, "Intel(R) Xeon(R) CPU",
        "spectre_v1 spectre_v2 spec_store_bypass mds swapgs taa", 1, 1, 2);

    /// <summary>A four-thread Intel Cascade Lake machine.</summary>
    public static readonly MockCPU CascadeLake4 = new("CascadeLake", "GenuineIntel", 6, 85, "Intel(R) Xeon(R) CPU",
        "spectre_v1 spectre_v2 spec_store_bypass mds swapgs taa", 1, 2, 2);

    /// <summary>A two-thread Intel Haswell machine.</summary>
    public static readonly MockCPU Haswell2 = new("Haswell", "GenuineIntel", 6, 63, "Intel(R) Xeon(R) CPU",
        "cpu_meltdown spectre_v1 spectre_v2 spec_store_bypass l1tf mds swapgs", 1, 1, 2);

    /// <summary>A two-core Intel Haswell machine without hyperthread pairs.</summary>
    public static readonly MockCPU Haswell2core = new("Haswell2Physical", "GenuineIntel", 6, 63, "Intel(R) Xeon(R) CPU",
        "cpu_meltdown spectre_v1 spectre_v2 spec_store_bypass l1tf mds swapgs", 2, 1, 1);

    /// <summary>A two-thread AMD machine.</summary>
    public static readonly MockCPU AMD2 = new("AMD", "AuthenticAMD", 23, 49, "AMD EPYC 7B12",
        "sysret_ss_attrs spectre_v1 spectre_v2 spec_store_bypass", 1, 1, 2);

    /// <summary>An eight-thread AMD machine.</summary>
    public static readonly MockCPU AMD8 = new("AMD", "AuthenticAMD", 23, 49, "AMD EPYC 7B12",
        "sysret_ss_attrs spectre_v1 spectre_v2 spec_store_bypass", 4, 1, 2);

    /// <summary>An empty CPU set.</summary>
    public static readonly MockCPU Empty = new("Empty");

    /// <summary>Builds the CPU set that the mock describes; all CPUs share one bug set, as in Go.</summary>
    public CPUSet MakeCPUSet()
    {
        var bugs = new HashSet<string>(Bugs.Split(' '));
        var cpus = new CPUSet();
        for (long i = 0; i < PhysicalCores; i++)
        {
            for (long j = 0; j < Cores; j++)
            {
                for (long k = 0; k < ThreadsPerCore; k++)
                {
                    cpus.Add(new CPU
                    {
                        ProcessorNumber = (i * Cores + j) * ThreadsPerCore + k,
                        VendorID = VendorID,
                        CpuFamily = Family,
                        Model = Model,
                        PhysicalID = i,
                        CoreID = j,
                        Bugs = bugs,
                    });
                }
            }
        }
        return cpus;
    }

    /// <summary>The number of CPUs.</summary>
    public long NumCPUs() => PhysicalCores * Cores * ThreadsPerCore;
}

/// <summary>Package-level members of runsc/mitigate.</summary>
public static class Mitigate
{
    internal const string Mds = "mds";
    internal const string ProcessorKey = "processor";
    internal const string VendorIDKey = "vendor_id";
    internal const string CpuFamilyKey = "cpu family";
    internal const string ModelKey = "model";
    internal const string PhysicalIDKey = "physical id";
    internal const string CoreIDKey = "core id";
    internal const string BugsKey = "bugs";

    /// <summary>
    /// Parses /proc/cpuinfo text. Each CPU starts at a "processor" line.
    /// Throws with Go's message when no CPU or a field is missing.
    /// </summary>
    public static CPUSet NewCPUSet(string data)
    {
        MatchCollection ms = BuildRegex(ProcessorKey).Matches(data);
        if (ms.Count < 1)
        {
            throw new FormatException($"no cpus found for: {GoStrconv.Quote(data)}");
        }
        // CPU i lies between the starts of matches i and i+1.
        var set = new CPUSet();
        for (int i = 0; i < ms.Count; i++)
        {
            int start = ms[i].Index;
            int end = i + 1 < ms.Count ? ms[i + 1].Index : data.Length;
            set.Add(NewCPU(data[start..end]));
        }
        return set;
    }

    private static CPU NewCPU(string data) => new()
    {
        ProcessorNumber = ParseIntegerResult(data, ProcessorKey),
        VendorID = ParseRegex(data, VendorIDKey),
        CpuFamily = ParseIntegerResult(data, CpuFamilyKey),
        Model = ParseIntegerResult(data, ModelKey),
        PhysicalID = ParseIntegerResult(data, PhysicalIDKey),
        CoreID = ParseIntegerResult(data, CoreIDKey),
        Bugs = [.. ParseRegex(data, BugsKey).Split(' ')],
    };

    private static long ParseIntegerResult(string data, string key) => GoStrconv.ParseInt(ParseRegex(data, key), 0);

    /// <summary>
    /// Go's buildRegex: (?m)^key\s*:\s*(.*)$, with RE2's ASCII \s. The key is
    /// inserted as is.
    /// </summary>
    private static Regex BuildRegex(string key) =>
        new($"^{key}[\\t\\n\\f\\r ]*:[\\t\\n\\f\\r ]*(.*)$", RegexOptions.Multiline | RegexOptions.CultureInvariant);

    /// <summary>Returns the value of key. Like Go, it ignores the expected value pattern.</summary>
    private static string ParseRegex(string data, string key)
    {
        Match m = BuildRegex(key).Match(data);
        if (!m.Success)
        {
            throw new FormatException($"failed to match key {GoStrconv.Quote(key)}: {GoStrconv.Quote(data)}");
        }
        return m.Groups[1].Value;
    }
}
