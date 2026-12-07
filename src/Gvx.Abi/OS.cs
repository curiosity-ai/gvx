// Port of pkg/abi/abi.go.

using System.Globalization;

namespace Gvx.Abi;

/// <summary>The target operating system of an ABI.</summary>
public enum OS : long
{
    /// <summary>The Linux ABI.</summary>
    Linux = 0,
}

/// <summary>Formatting for <see cref="OS"/>.</summary>
public static class OSExtensions
{
    /// <summary>Formats the OS as Go does: linux, or OS(n).</summary>
    public static string GoString(this OS o) =>
        o == OS.Linux ? "linux" : "OS(" + ((long)o).ToString(CultureInfo.InvariantCulture) + ")";
}
