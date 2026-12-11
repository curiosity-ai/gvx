// Windows process and handle calls of the containerd shim's start path
// (internal/gvxshim lifecycle.go through Go's os/exec and syscall.StartProcess
// on Windows): CreateProcessW with inheritable duplicates of the three
// standard handles, limited by PROC_THREAD_ATTRIBUTE_HANDLE_LIST, process
// waits and exit codes, termination, GetStdHandle, and the handle-relative
// rename of os.Root.Rename (internal/syscall/windows.Renameat).
//
// Why unsafe: STARTUPINFOEXW, the attribute list, and the rename record are
// native records that hold pointers to pinned memory for the call.

using System.Runtime.InteropServices;

namespace Gvx.Interop;

public static unsafe partial class Win32Shim
{
    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfoExW
    {
        public uint Cb;
        public nint Reserved;
        public nint Desktop;
        public nint Title;
        public uint X;
        public uint Y;
        public uint XSize;
        public uint YSize;
        public uint XCountChars;
        public uint YCountChars;
        public uint FillAttribute;
        public uint Flags;
        public ushort ShowWindow;
        public ushort Reserved2Size;
        public nint Reserved2;
        public nint StdInput;
        public nint StdOutput;
        public nint StdError;
        public nint AttributeList;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInfoW
    {
        public nint Process;
        public nint Thread;
        public uint ProcessId;
        public uint ThreadId;
    }

    /// <summary>
    /// syscall.StartProcess on Windows: duplicates stdin, stdout, and stderr
    /// as inheritable handles, lists only them for inheritance, and calls
    /// CreateProcessW with flags | CREATE_UNICODE_ENVIRONMENT |
    /// EXTENDED_STARTUPINFO_PRESENT and the inherited environment. hide sets
    /// STARTF_USESHOWWINDOW with SW_HIDE. The thread handle is closed.
    /// </summary>
    public static int CreateProcess(string app, string commandLine, nint stdin, nint stdout, nint stderr, uint flags, bool hide,
        out nint process, out uint pid)
    {
        process = 0;
        pid = 0;
        nint self = -1;
        nint* inherit = stackalloc nint[3];
        nint[] sources = [stdin, stdout, stderr];
        int count = 0;
        int err = 0;
        for (int i = 0; i < 3; i++)
        {
            nint d = 0;
            if (sources[i] != 0 && sources[i] != -1 && DuplicateHandle(self, sources[i], self, &d, 0, 1, 2 /* DUPLICATE_SAME_ACCESS */) == 0)
            {
                err = Marshal.GetLastPInvokeError();
                break;
            }
            inherit[i] = d;
            if (d != 0)
            {
                count++;
            }
        }
        byte[]? list = null;
        GCHandle pin = default;
        bool listReady = false;
        try
        {
            if (err != 0)
            {
                return err;
            }
            StartupInfoExW si = default;
            si.Cb = (uint)sizeof(StartupInfoExW);
            si.Flags = 0x100; // STARTF_USESTDHANDLES
            if (hide)
            {
                si.Flags |= 0x1; // STARTF_USESHOWWINDOW
                si.ShowWindow = 0; // SW_HIDE
            }
            si.StdInput = inherit[0];
            si.StdOutput = inherit[1];
            si.StdError = inherit[2];
            nint* handles = stackalloc nint[3];
            int n = 0;
            for (int i = 0; i < 3; i++)
            {
                if (inherit[i] != 0)
                {
                    handles[n++] = inherit[i];
                }
            }
            nuint size = 0;
            InitializeProcThreadAttributeList(null, 1, 0, &size);
            list = new byte[(int)size];
            pin = GCHandle.Alloc(list, GCHandleType.Pinned);
            void* lp = (void*)pin.AddrOfPinnedObject();
            if (InitializeProcThreadAttributeList(lp, 1, 0, &size) == 0)
            {
                return Marshal.GetLastPInvokeError();
            }
            listReady = true;
            if (n > 0 && UpdateProcThreadAttribute(lp, 0, 0x00020002 /* HANDLE_LIST */, handles, (nuint)(n * sizeof(nint)), null, null) == 0)
            {
                return Marshal.GetLastPInvokeError();
            }
            si.AttributeList = (nint)lp;
            flags |= 0x00000400 /* CREATE_UNICODE_ENVIRONMENT */ | 0x00080000 /* EXTENDED_STARTUPINFO_PRESENT */;
            ProcessInfoW info = default;
            char[] cmd = (commandLine + "\0").ToCharArray();
            int r;
            fixed (char* a = app)
            fixed (char* c = cmd)
            {
                r = CreateProcessW(a, c, null, null, 1, flags, null, null, &si, &info);
            }
            if (r == 0)
            {
                return Marshal.GetLastPInvokeError();
            }
            CloseHandle(info.Thread);
            process = info.Process;
            pid = info.ProcessId;
            return 0;
        }
        finally
        {
            if (listReady)
            {
                DeleteProcThreadAttributeList((void*)pin.AddrOfPinnedObject());
            }
            if (pin.IsAllocated)
            {
                pin.Free();
            }
            for (int i = 0; i < 3; i++)
            {
                if (inherit[i] != 0)
                {
                    CloseHandle(inherit[i]);
                }
            }
        }
    }

    /// <summary>WaitForSingleObject: 0 when signaled, 258 on timeout, or the Win32 error.</summary>
    public static int WaitObject(nint h, uint ms)
    {
        uint r = WaitForSingleObject(h, ms);
        return r == 0xFFFFFFFF ? Marshal.GetLastPInvokeError() : (int)r;
    }

    /// <summary>GetExitCodeProcess.</summary>
    public static int GetExitCode(nint process, out uint code)
    {
        uint c = 0;
        int err = Err(GetExitCodeProcess(process, &c) != 0);
        code = c;
        return err;
    }

    /// <summary>TerminateProcess with an exit code.</summary>
    public static int Terminate(nint process, uint code) => Err(TerminateProcess(process, code) != 0);

    /// <summary>GetStdHandle: -10 for input, -11 for output, -12 for error.</summary>
    public static nint StdHandle(int which) => GetStdHandle(which);

    /// <summary>CloseHandle.</summary>
    public static int Close(nint h) => Err(CloseHandle(h) != 0);

    /// <summary>
    /// internal/syscall/windows.Renameat: opens oldName under oldDir with
    /// SYNCHRONIZE | DELETE and renames it to newName under newDir with
    /// FILE_RENAME_INFORMATION_EX (replace, POSIX semantics), falling back to
    /// FILE_RENAME_INFORMATION. Returns the NTSTATUS of the step that failed.
    /// </summary>
    public static uint Renameat(nint oldDir, string oldName, nint newDir, string newName)
    {
        uint st = NtCreateFile(oldDir, oldName, 0, null, 0x00100000 /* SYNCHRONIZE */ | 0x00010000 /* DELETE */, 0, 7, 1 /* FILE_OPEN */,
            0x00200000 /* OPEN_REPARSE_POINT */ | 0x00004000 /* OPEN_FOR_BACKUP_INTENT */ | 0x20 /* SYNCHRONOUS_IO_NONALERT */, out nint h, out _);
        if (st != 0)
        {
            return st;
        }
        try
        {
            byte[] info = new byte[24 + (2 * newName.Length)];
            BitConverterWrite(info, 0, 0x1 /* REPLACE_IF_EXISTS */ | 0x2 /* POSIX_SEMANTICS */);
            BitConverterWriteHandle(info, 8, newDir);
            BitConverterWrite(info, 16, (uint)(2 * newName.Length));
            MemoryMarshal.AsBytes(newName.AsSpan()).CopyTo(info.AsSpan(20));
            st = Win32Lockdown.NtSetInformationFile(h, info, 65 /* FileRenameInformationEx */);
            if (st == 0)
            {
                return 0;
            }
            // FAT and older systems lack POSIX renames or the extended class.
            BitConverterWrite(info, 0, 1 /* ReplaceIfExists */);
            return Win32Lockdown.NtSetInformationFile(h, info, 10 /* FileRenameInformation */);
        }
        finally
        {
            CloseHandle(h);
        }
    }

    private static void BitConverterWrite(byte[] b, int off, uint v) => System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(off), v);

    private static void BitConverterWriteHandle(byte[] b, int off, nint v) => System.Buffers.Binary.BinaryPrimitives.WriteInt64LittleEndian(b.AsSpan(off), v);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int CreateProcessW(char* app, char* cmd, void* pa, void* ta, int inherit, uint flags, void* env, char* dir,
        StartupInfoExW* si, ProcessInfoW* pi);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int InitializeProcThreadAttributeList(void* list, uint count, uint flags, nuint* size);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int UpdateProcThreadAttribute(void* list, uint flags, nuint attr, void* value, nuint size, void* prev, nuint* retSize);

    [LibraryImport(Kernel32)]
    private static partial void DeleteProcThreadAttributeList(void* list);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial uint WaitForSingleObject(nint h, uint ms);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int GetExitCodeProcess(nint process, uint* code);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int TerminateProcess(nint process, uint code);

    [LibraryImport(Kernel32)]
    private static partial nint GetStdHandle(int which);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int CloseHandle(nint h);
}
