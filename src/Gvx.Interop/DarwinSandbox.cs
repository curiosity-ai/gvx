// macOS Seatbelt calls for pkg/hostlockdown (lockdown_darwin.go and
// extension_darwin.go): sandbox_init_with_parameters, sandbox_free_error,
// sandbox_extension_issue_file, sandbox_extension_consume,
// sandbox_extension_release, and free from libSystem.
//
// Why unsafe: the calls take C string pointers and an array of them, and
// return C heap strings that this class copies and frees.

using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace Gvx.Interop;

/// <summary>Thin wrappers over the private Seatbelt API of libSystem.</summary>
[SupportedOSPlatform("macos")]
public static unsafe partial class DarwinSandbox
{
    private const string LibSystem = "/usr/lib/libSystem.B.dylib";

    /// <summary>
    /// sandbox_init_with_parameters(profile, 0, params, &amp;err). kv holds
    /// alternating parameter names and values. Returns the C result, the
    /// errno, and the compiler text (null when the call returned none).
    /// </summary>
    public static int InitWithParameters(string profile, IReadOnlyList<string> kv, out int errno, out string? detail)
    {
        detail = null;
        byte[] prof = CString(profile);
        var strings = new byte[kv.Count][];
        var handles = new GCHandle[kv.Count];
        nint[] ptrs = new nint[kv.Count + 1];
        try
        {
            for (int i = 0; i < kv.Count; i++)
            {
                strings[i] = CString(kv[i]);
                handles[i] = GCHandle.Alloc(strings[i], GCHandleType.Pinned);
                ptrs[i] = handles[i].AddrOfPinnedObject();
            }
            byte* err = null;
            int r;
            fixed (byte* p = prof)
            fixed (nint* pp = ptrs)
            {
                r = sandbox_init_with_parameters(p, 0, kv.Count > 0 ? pp : null, &err);
            }
            errno = Marshal.GetLastPInvokeError();
            if (r != 0 && err != null)
            {
                detail = Marshal.PtrToStringUTF8((nint)err);
                sandbox_free_error(err);
            }
            return r;
        }
        finally
        {
            foreach (GCHandle h in handles)
            {
                if (h.IsAllocated)
                {
                    h.Free();
                }
            }
        }
    }

    /// <summary>
    /// sandbox_extension_issue_file(extClass, path, 0). Returns the token, or
    /// null with the errno.
    /// </summary>
    public static byte[]? IssueFile(string extClass, string path, out int errno)
    {
        byte[] c = CString(extClass);
        byte[] p = CString(path);
        byte* tok;
        fixed (byte* cp = c)
        fixed (byte* pp = p)
        {
            tok = sandbox_extension_issue_file(cp, pp, 0);
        }
        errno = Marshal.GetLastPInvokeError();
        if (tok == null)
        {
            return null;
        }
        byte[] token = MemoryMarshal.CreateReadOnlySpanFromNullTerminated(tok).ToArray();
        free(tok);
        return token;
    }

    /// <summary>sandbox_extension_consume(token). Returns the handle and the errno.</summary>
    public static long Consume(ReadOnlySpan<byte> token, out int errno)
    {
        byte[] t = new byte[token.Length + 1];
        token.CopyTo(t);
        long h;
        fixed (byte* tp = t)
        {
            h = sandbox_extension_consume(tp);
        }
        errno = Marshal.GetLastPInvokeError();
        return h;
    }

    /// <summary>sandbox_extension_release(handle). Returns the C result and the errno.</summary>
    public static int Release(long handle, out int errno)
    {
        int r = sandbox_extension_release(handle);
        errno = Marshal.GetLastPInvokeError();
        return r;
    }

    private static byte[] CString(string s)
    {
        byte[] b = new byte[Encoding.UTF8.GetByteCount(s) + 1];
        Encoding.UTF8.GetBytes(s, b);
        return b;
    }

    [LibraryImport(LibSystem, SetLastError = true)]
    private static partial int sandbox_init_with_parameters(byte* profile, ulong flags, nint* parameters, byte** errorbuf);

    [LibraryImport(LibSystem)]
    private static partial void sandbox_free_error(byte* errorbuf);

    [LibraryImport(LibSystem, SetLastError = true)]
    private static partial byte* sandbox_extension_issue_file(byte* extClass, byte* path, uint flags);

    [LibraryImport(LibSystem, SetLastError = true)]
    private static partial long sandbox_extension_consume(byte* token);

    [LibraryImport(LibSystem, SetLastError = true)]
    private static partial int sandbox_extension_release(long handle);

    [LibraryImport(LibSystem)]
    private static partial void free(void* p);
}
