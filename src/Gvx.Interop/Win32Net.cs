// GetAdaptersAddresses for pkg/netbackend's dns_servers_windows.go.
//
// Why unsafe: the call writes the adapter list into a caller buffer that
// stays pinned for the call; the caller reads it while the buffer is pinned.

using System.Runtime.InteropServices;

namespace Gvx.Interop;

/// <summary>Windows IP Helper calls.</summary>
public static unsafe partial class Win32Net
{
    /// <summary>
    /// GetAdaptersAddresses into buf. Returns the Win32 error code; on
    /// ERROR_BUFFER_OVERFLOW, size holds the needed size.
    /// </summary>
    public static int GetAdaptersAddresses(uint family, uint flags, Span<byte> buf, ref uint size)
    {
        fixed (byte* p = buf)
        fixed (uint* s = &size)
        {
            return (int)GetAdaptersAddressesNative(family, flags, 0, p, s);
        }
    }

    [LibraryImport("iphlpapi", EntryPoint = "GetAdaptersAddresses")]
    private static partial uint GetAdaptersAddressesNative(uint family, uint flags, nint reserved, byte* addresses, uint* size);
}
