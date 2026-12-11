// AF_UNIX listeners through Winsock for pkg/gvx/control on Windows. Go's
// control listener keeps its socket file after Close (SetUnlinkOnClose
// false), while a .NET Socket bound by path deletes the file on Dispose. A
// listener created here and wrapped by SafeSocketHandle leaves the file.
//
// Why unsafe: bind takes a sockaddr_un built in a stack buffer.

using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace Gvx.Interop;

/// <summary>Winsock AF_UNIX listener calls.</summary>
[SupportedOSPlatform("windows")]
public static unsafe partial class Win32UnixSocket
{
    private const string Ws2_32 = "ws2_32";

    /// <summary>
    /// socket(AF_UNIX, SOCK_STREAM, 0), bind(path), and listen(backlog).
    /// Returns 0 and the socket handle, or the WSA error code.
    /// </summary>
    public static int Listen(string path, int backlog, out nint handle)
    {
        handle = -1;
        byte* wsa = stackalloc byte[512];
        int e = WSAStartup(0x0202, wsa);
        if (e != 0)
        {
            return e;
        }
        byte[] p = Encoding.UTF8.GetBytes(path);
        // struct sockaddr_un: ADDRESS_FAMILY sun_family; char sun_path[108].
        if (p.Length >= 108)
        {
            return 10022; // WSAEINVAL
        }
        byte* sa = stackalloc byte[110];
        new Span<byte>(sa, 110).Clear();
        sa[0] = 1; // AF_UNIX
        p.CopyTo(new Span<byte>(sa + 2, 108));
        nint s = WSASocketW(1, 1, 0, null, 0, 1 /* WSA_FLAG_OVERLAPPED */);
        if (s == -1)
        {
            return WSAGetLastError();
        }
        if (bind(s, sa, 2 + p.Length + 1) != 0 || listen(s, backlog) != 0)
        {
            e = WSAGetLastError();
            closesocket(s);
            return e;
        }
        handle = s;
        return 0;
    }

    [LibraryImport(Ws2_32)]
    private static partial int WSAStartup(ushort version, byte* data);

    [LibraryImport(Ws2_32)]
    private static partial nint WSASocketW(int af, int type, int protocol, void* info, uint group, uint flags);

    [LibraryImport(Ws2_32)]
    private static partial int bind(nint s, byte* addr, int len);

    [LibraryImport(Ws2_32)]
    private static partial int listen(nint s, int backlog);

    [LibraryImport(Ws2_32)]
    private static partial int closesocket(nint s);

    [LibraryImport(Ws2_32)]
    private static partial int WSAGetLastError();
}
