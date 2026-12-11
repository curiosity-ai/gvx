// Pins the amd64 floating point state to the host values recorded with a
// checkpoint golden (fpuhost.txt, written by oracle/golden_fpuhost.go).
//
// Go sizes each task's floating point state from the host CPU (XSAVE area
// size, AMX tile data) and stores the CPU's MXCSR_MASK in it, so the
// checkpoints of the kernel fixtures hold the recording host's values. The
// C# state computes the same values from the host feature set; pinning them
// to the recorded ones lets the comparisons stay byte-exact on a CI machine
// with another CPU.
//
// Pins change a process-wide setting. Only tests in a collection that
// disables parallelization (KernelFixtureCollection, StraceCollection) may
// hold one.

using FpuPkg = Gvx.Sentry.Arch.Fpu.Amd64.Fpu;

namespace Gvx.Tests;

internal sealed class FpuHostPin : IDisposable
{
    private readonly bool _pinned;

    private FpuHostPin(bool pinned) => _pinned = pinned;

    /// <summary>Pins the state to tests/golden/<paramref name="dir"/>/fpuhost.txt until disposed.</summary>
    public static FpuHostPin Recorded(string dir)
    {
        // The goldens replay on linux/amd64 only; elsewhere the pin is a no-op.
        if (OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64)
        {
            FpuPkg.PinHostForTest(Parse(Golden.Lines(dir, "fpuhost.txt")));
            return new FpuHostPin(true);
        }
        return new FpuHostPin(false);
    }

    internal static FpuPkg.HostParams Parse(string[] lines)
    {
        var v = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (string line in lines)
        {
            int sp = line.IndexOf(' ', StringComparison.Ordinal);
            v[line[..sp]] = line[(sp + 1)..];
        }
        return new FpuPkg.HostParams(
            UseXsave: v["usexsave"] == "1",
            MaxSize: ulong.Parse(v["size"], System.Globalization.CultureInfo.InvariantCulture),
            AMXSize: ulong.Parse(v["amx"], System.Globalization.CultureInfo.InvariantCulture),
            ValidXCR0Mask: Hex(v["xcr0"]),
            MxcsrMask: (uint)Hex(v["mxcsrmask"]));
    }

    private static ulong Hex(string s) =>
        ulong.Parse(s.StartsWith("0x", StringComparison.Ordinal) ? s[2..] : s, System.Globalization.NumberStyles.HexNumber,
            System.Globalization.CultureInfo.InvariantCulture);

    public void Dispose()
    {
        if (_pinned)
        {
            FpuPkg.PinHostForTest(null);
        }
    }
}
