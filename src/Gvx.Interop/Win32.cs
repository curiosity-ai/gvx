// Windows file handle calls for the host I/O layer (Go: the windows build of
// internal/xsys/unix, pkg/fd/fd_windows.go, and pkg/memutil/memutil_windows.go).
//
// Every call returns 0 on success or the Win32 error code. Byte counts come
// back through out parameters.
//
// Why unsafe: ReadFile and WriteFile take raw buffer and OVERLAPPED pointers.

using System.Runtime.InteropServices;

namespace Gvx.Interop;

/// <summary>Thin wrappers over kernel32.</summary>
public static unsafe partial class Win32
{
    private const string Kernel32 = "kernel32";

    /// <summary>INVALID_HANDLE_VALUE.</summary>
    public const nint InvalidHandle = -1;

    [StructLayout(LayoutKind.Sequential)]
    private struct Overlapped
    {
        public nuint Internal;
        public nuint InternalHigh;
        public uint Offset;
        public uint OffsetHigh;
        public nint Event;
    }

    private static int Err(bool ok) => ok ? 0 : Marshal.GetLastPInvokeError();

    /// <summary>ReadFile at the current position.</summary>
    public static int Read(nint h, Span<byte> b, out int done)
    {
        uint n = 0;
        int err;
        fixed (byte* p = b)
        {
            err = Err(ReadFile(h, p, (uint)b.Length, &n, null) != 0);
        }
        done = (int)n;
        return err;
    }

    /// <summary>WriteFile at the current position.</summary>
    public static int Write(nint h, ReadOnlySpan<byte> b, out int done)
    {
        uint n = 0;
        int err;
        fixed (byte* p = b)
        {
            err = Err(WriteFile(h, p, (uint)b.Length, &n, null) != 0);
        }
        done = (int)n;
        return err;
    }

    /// <summary>ReadFile at off through an OVERLAPPED structure.</summary>
    public static int ReadAt(nint h, Span<byte> b, long off, out int done)
    {
        Overlapped o = default;
        o.Offset = (uint)off;
        o.OffsetHigh = (uint)((ulong)off >> 32);
        uint n = 0;
        int err;
        fixed (byte* p = b)
        {
            err = Err(ReadFile(h, p, (uint)b.Length, &n, &o) != 0);
        }
        done = (int)n;
        return err;
    }

    /// <summary>WriteFile at off through an OVERLAPPED structure.</summary>
    public static int WriteAt(nint h, ReadOnlySpan<byte> b, long off, out int done)
    {
        Overlapped o = default;
        o.Offset = (uint)off;
        o.OffsetHigh = (uint)((ulong)off >> 32);
        uint n = 0;
        int err;
        fixed (byte* p = b)
        {
            err = Err(WriteFile(h, p, (uint)b.Length, &n, &o) != 0);
        }
        done = (int)n;
        return err;
    }

    /// <summary>CloseHandle.</summary>
    public static int Close(nint h) => Err(CloseHandle(h) != 0);

    /// <summary>DuplicateHandle with DUPLICATE_SAME_ACCESS in the current process.</summary>
    public static int Dup(nint h, out nint dup)
    {
        nint proc = GetCurrentProcess();
        nint d = 0;
        int err = Err(DuplicateHandle(proc, h, proc, &d, 0, 0, 2) != 0);
        dup = d;
        return err;
    }

    /// <summary>CreateFileW.</summary>
    public static int CreateFile(string path, uint access, uint share, uint disposition, uint attrs, out nint handle)
    {
        fixed (char* p = path)
        {
            nint h = CreateFileW(p, access, share, null, disposition, attrs, 0);
            handle = h;
            return h == InvalidHandle ? Marshal.GetLastPInvokeError() : 0;
        }
    }

    /// <summary>
    /// The text Go's syscall.Errno.Error gives for a Win32 error code:
    /// FormatMessageW in US English, then the user default language, then
    /// "winapi error #N", without trailing CR and LF.
    /// </summary>
    public static string ErrorText(uint code)
    {
        const uint flags = 0x1000 | 0x2000 | 0x200; // FROM_SYSTEM | ARGUMENT_ARRAY | IGNORE_INSERTS
        char* b = stackalloc char[300];
        uint n = FormatMessageW(flags, null, code, 0x409, b, 300, null);
        if (n == 0)
        {
            n = FormatMessageW(flags, null, code, 0, b, 300, null);
            if (n == 0)
            {
                return "winapi error #" + code.ToString(System.Globalization.CultureInfo.InvariantCulture);
            }
        }
        while (n > 0 && (b[n - 1] == '\n' || b[n - 1] == '\r'))
        {
            n--;
        }
        return new string(b, 0, (int)n);
    }

    /// <summary>GetMaximumProcessorGroupCount; 0 on failure with the error in err.</summary>
    public static ushort MaximumProcessorGroupCount(out int err)
    {
        ushort n = GetMaximumProcessorGroupCount();
        err = n == 0 ? Marshal.GetLastPInvokeError() : 0;
        return n;
    }

    /// <summary>GetMaximumProcessorCount(group); 0 on failure with the error in err.</summary>
    public static uint MaximumProcessorCount(ushort group, out int err)
    {
        uint n = GetMaximumProcessorCount(group);
        err = n == 0 ? Marshal.GetLastPInvokeError() : 0;
        return n;
    }

    /// <summary>GetCurrentProcessorNumberEx: the group and number of the calling thread's processor.</summary>
    public static (ushort Group, byte Number) CurrentProcessorNumber()
    {
        ProcessorNumber pn = default;
        GetCurrentProcessorNumberEx(&pn);
        return (pn.Group, pn.Number);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessorNumber
    {
        public ushort Group;
        public byte Number;
        public byte Reserved;
    }

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial ushort GetMaximumProcessorGroupCount();

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial uint GetMaximumProcessorCount(ushort group);

    [LibraryImport(Kernel32)]
    private static partial void GetCurrentProcessorNumberEx(ProcessorNumber* pn);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial uint FormatMessageW(uint flags, void* source, uint id, uint lang, char* buf, uint size, void* args);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int ReadFile(nint h, byte* buf, uint n, uint* done, Overlapped* o);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int WriteFile(nint h, byte* buf, uint n, uint* done, Overlapped* o);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int CloseHandle(nint h);

    [LibraryImport(Kernel32)]
    private static partial nint GetCurrentProcess();

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int DuplicateHandle(nint srcProc, nint src, nint dstProc, nint* dst, uint access, int inherit, uint options);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial nint CreateFileW(char* path, uint access, uint share, void* sa, uint disposition, uint attrs, nint template);
}
