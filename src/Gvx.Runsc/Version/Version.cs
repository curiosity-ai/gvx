// Port of runsc/version/version.go.

namespace Gvx.Runsc.Version;

/// <summary>The version string of runsc (Go package <c>version</c>).</summary>
public static class Version
{
    private static string s_version = "VERSION_MISSING";

    /// <summary>Returns the version string (Go <c>version.Version</c>).</summary>
    public static string Get() => Volatile.Read(ref s_version);

    /// <summary>Sets the version string. The runsc entry point calls it once, as Go's linker flag does.</summary>
    public static void Set(string version) => Volatile.Write(ref s_version, version);
}
