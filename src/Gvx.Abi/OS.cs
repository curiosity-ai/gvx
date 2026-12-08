// Port of pkg/abi/abi.go, abi_linux.go, abi_darwin.go, and abi_windows.go.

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

/// <summary>Package values of pkg/abi.</summary>
public static class Abi
{
    /// <summary>The ABI of the host. gvx runs Linux guests on every host OS, so it is Linux everywhere.</summary>
    public const OS Host = OS.Linux;
}
