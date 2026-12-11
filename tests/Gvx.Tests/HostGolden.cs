using System.Runtime.InteropServices;

namespace Gvx.Tests;

/// <summary>
/// Reads host golden data: files that oracle/hostgolden writes on the machine
/// that runs the tests, into the directory GVX_HOST_GOLDEN names. CI runs it on
/// every build-test runner before `dotnet test`. Tests that read it carry the
/// trait Category=HostGolden and skip when the variable is unset.
/// </summary>
internal static class HostGolden
{
    public const string Variable = "GVX_HOST_GOLDEN";

    /// <summary>The trait value of host golden tests.</summary>
    public const string Category = "HostGolden";

    /// <summary>
    /// Returns the lines of step's file. Skips the test when GVX_HOST_GOLDEN is
    /// unset, and fails when the data comes from another OS or architecture.
    /// </summary>
    public static string[] Lines(string step)
    {
        string? dir = Environment.GetEnvironmentVariable(Variable);
        if (string.IsNullOrEmpty(dir))
        {
            Assert.Skip($"{Variable} is unset. Run `go run ./hostgolden <dir>` in oracle/ on this host and set {Variable}=<dir>.");
        }
        string[] meta = File.ReadAllLines(Path.Combine(dir, "meta.txt"));
        Assert.Equal($"goos {GoOS}", meta[0]);
        Assert.Equal($"goarch {GoArch}", meta[1]);
        string path = Path.Combine(dir, step + ".txt");
        Assert.True(File.Exists(path), $"{path} is missing; rerun oracle/hostgolden");
        return File.ReadAllLines(path);
    }

    /// <summary>Go's runtime.GOOS for this host.</summary>
    public static string GoOS =>
        OperatingSystem.IsWindows() ? "windows" :
        OperatingSystem.IsMacOS() ? "darwin" :
        OperatingSystem.IsAndroid() ? "android" :
        OperatingSystem.IsLinux() ? "linux" : "unknown";

    /// <summary>Go's runtime.GOARCH for this process.</summary>
    public static string GoArch => RuntimeInformation.ProcessArchitecture switch
    {
        Architecture.X64 => "amd64",
        Architecture.Arm64 => "arm64",
        _ => "unknown",
    };
}
