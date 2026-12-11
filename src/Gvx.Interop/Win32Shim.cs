// Windows calls of the containerd shim (internal/gvxshim platform_windows.go,
// lifecycle_io_windows.go) and of go-winio's named pipes, which the shim
// uses: security descriptor reads, handle-relative NtCreateFile with a
// security descriptor, named pipe creation and probing, and overlapped and
// cancellable synchronous I/O.
//
// Every call returns 0 or the Win32 error code, except the Nt* calls, which
// return the NTSTATUS.
//
// Why unsafe: the security calls return pointers into a LocalAlloc block that
// this file decodes, NtCreateFile and NtCreateNamedPipeFile take
// OBJECT_ATTRIBUTES and UNICODE_STRING records over pinned strings, and the
// overlapped calls take OVERLAPPED records that must stay at one address
// until the I/O completes, so they live in native memory.

using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Gvx.Interop;

/// <summary>One ACE of a DACL. Sid is empty unless the ACE is an allowed or denied ACE.</summary>
public readonly record struct Win32Ace(byte Type, byte Flags, uint Mask, byte[] Sid);

/// <summary>The owner and DACL of a security descriptor.</summary>
public sealed class Win32Security
{
    /// <summary>The owner SID, or null when the descriptor has none.</summary>
    public byte[]? Owner;

    /// <summary>The SECURITY_DESCRIPTOR_CONTROL bits.</summary>
    public ushort Control;

    /// <summary>Whether a DACL is present and not null.</summary>
    public bool HasDacl;

    /// <summary>The ACEs of the DACL.</summary>
    public Win32Ace[] Aces = [];
}

/// <summary>Thin wrappers over kernel32, advapi32, and ntdll for the Windows shim.</summary>
[SupportedOSPlatform("windows")]
public static unsafe partial class Win32Shim
{
    private const string Kernel32 = "kernel32";
    private const string Advapi32 = "advapi32";
    private const string Ntdll = "ntdll";

    private static int Err(bool ok) => ok ? 0 : Marshal.GetLastPInvokeError();

    private static byte[] CopySid(byte* sid) => new ReadOnlySpan<byte>(sid, 8 + (4 * sid[1])).ToArray();

    /// <summary>
    /// GetSecurityInfo(SE_FILE_OBJECT, OWNER | DACL) on h, decoded. dacl
    /// errors come back as daclErr (Go: SECURITY_DESCRIPTOR.DACL).
    /// </summary>
    public static int GetSecurity(nint h, out Win32Security sec, out int daclErr)
    {
        sec = new Win32Security();
        daclErr = 0;
        void* sd = null;
        int err = GetSecurityInfo(h, 1 /* SE_FILE_OBJECT */, 1 | 4 /* OWNER | DACL */, null, null, null, null, &sd);
        if (err != 0)
        {
            return err;
        }
        try
        {
            void* owner = null;
            int defaulted = 0;
            if (GetSecurityDescriptorOwner(sd, &owner, &defaulted) == 0)
            {
                return Marshal.GetLastPInvokeError();
            }
            sec.Owner = owner == null ? null : CopySid((byte*)owner);
            ushort control = 0;
            uint revision = 0;
            if (GetSecurityDescriptorControl(sd, &control, &revision) == 0)
            {
                return Marshal.GetLastPInvokeError();
            }
            sec.Control = control;
            int present = 0;
            void* acl = null;
            if (GetSecurityDescriptorDacl(sd, &present, &acl, &defaulted) == 0)
            {
                daclErr = Marshal.GetLastPInvokeError();
                return 0;
            }
            if (present == 0)
            {
                daclErr = 4312; // ERROR_OBJECT_NOT_FOUND, as x/sys/windows reports it.
                return 0;
            }
            if (acl == null)
            {
                return 0;
            }
            sec.HasDacl = true;
            ushort count = *(ushort*)((byte*)acl + 4);
            var aces = new Win32Ace[count];
            for (uint i = 0; i < count; i++)
            {
                byte* ace = null;
                if (GetAce(acl, i, (void**)&ace) == 0)
                {
                    return Marshal.GetLastPInvokeError();
                }
                byte type = ace[0];
                byte[] sid = type <= 1 ? CopySid(ace + 8) : [];
                aces[i] = new Win32Ace(type, ace[1], *(uint*)(ace + 4), sid);
            }
            sec.Aces = aces;
            return 0;
        }
        finally
        {
            LocalFree(sd);
        }
    }

    /// <summary>
    /// NtCreateFile relative to dir with object attributes and an optional
    /// security descriptor from SDDL text. Returns the NTSTATUS, or 0xC000000D
    /// with sddlErr set when the SDDL text does not convert.
    /// </summary>
    public static uint NtCreateFile(nint dir, string name, uint attributes, string? sddl, uint access, uint fileAttrs, uint share,
        uint disposition, uint options, out nint handle, out int sddlErr)
    {
        handle = 0;
        sddlErr = 0;
        void* sd = null;
        if (sddl is not null)
        {
            fixed (char* p = sddl)
            {
                if (ConvertStringSecurityDescriptorToSecurityDescriptorW(p, 1, &sd, null) == 0)
                {
                    sddlErr = Marshal.GetLastPInvokeError();
                    return 0xC000000D;
                }
            }
        }
        try
        {
            nint h = 0;
            fixed (char* n = name)
            {
                byte* us = stackalloc byte[16];
                *(ushort*)us = (ushort)(name.Length * 2);
                *(ushort*)(us + 2) = (ushort)(name.Length * 2);
                *(nint*)(us + 8) = (nint)n;
                byte* oa = stackalloc byte[48];
                new Span<byte>(oa, 48).Clear();
                *(uint*)oa = 48;
                *(nint*)(oa + 8) = dir;
                *(nint*)(oa + 16) = (nint)us;
                *(uint*)(oa + 24) = attributes;
                *(nint*)(oa + 32) = (nint)sd;
                byte* iosb = stackalloc byte[16];
                uint st = NtCreateFileNative(&h, access, oa, iosb, null, fileAttrs, share, disposition, options, null, 0);
                handle = h;
                return st;
            }
        }
        finally
        {
            if (sd != null)
            {
                LocalFree(sd);
            }
        }
    }

    /// <summary>
    /// go-winio's first server handle of a named pipe: NtCreateNamedPipeFile
    /// with FILE_CREATE and SYNCHRONIZE access only, so the name is held while
    /// clients cannot connect to it. ntPath is the NT path (\??\pipe\name).
    /// </summary>
    public static uint CreateFirstPipe(string ntPath, string sddl, uint inBuf, uint outBuf, out nint handle, out int sddlErr)
    {
        handle = 0;
        sddlErr = 0;
        void* sd = null;
        fixed (char* p = sddl)
        {
            if (ConvertStringSecurityDescriptorToSecurityDescriptorW(p, 1, &sd, null) == 0)
            {
                sddlErr = Marshal.GetLastPInvokeError();
                return 0xC000000D;
            }
        }
        try
        {
            nint h = 0;
            fixed (char* n = ntPath)
            {
                byte* us = stackalloc byte[16];
                *(ushort*)us = (ushort)(ntPath.Length * 2);
                *(ushort*)(us + 2) = (ushort)(ntPath.Length * 2);
                *(nint*)(us + 8) = (nint)n;
                byte* oa = stackalloc byte[48];
                new Span<byte>(oa, 48).Clear();
                *(uint*)oa = 48;
                *(nint*)(oa + 16) = (nint)us;
                *(uint*)(oa + 24) = 0x40; // OBJ_CASE_INSENSITIVE
                *(nint*)(oa + 32) = (nint)sd;
                byte* iosb = stackalloc byte[16];
                long timeout = -50 * 10000;
                uint st = NtCreateNamedPipeFileNative(&h, 0x00100000 /* SYNCHRONIZE */, oa, iosb, 1 | 2 /* FILE_SHARE_READ | WRITE */,
                    2 /* FILE_CREATE */, 0, 2 /* FILE_PIPE_REJECT_REMOTE_CLIENTS */, 0, 0, 0xffffffff, inBuf, outBuf, &timeout);
                handle = h;
                return st;
            }
        }
        finally
        {
            LocalFree(sd);
        }
    }

    /// <summary>
    /// A further, overlapped instance of an existing pipe (go-winio:
    /// makeServerPipeHandle with first false), in byte mode with remote
    /// clients rejected.
    /// </summary>
    public static int CreatePipeInstance(string name, uint inBuf, uint outBuf, out nint handle)
    {
        fixed (char* n = name)
        {
            nint h = CreateNamedPipeW(n, 3 /* PIPE_ACCESS_DUPLEX */ | 0x40000000 /* FILE_FLAG_OVERLAPPED */,
                8 /* PIPE_REJECT_REMOTE_CLIENTS; byte type, byte read mode, wait */, 255, outBuf, inBuf, 50, null);
            handle = h == -1 ? 0 : h;
            return h == -1 ? Marshal.GetLastPInvokeError() : 0;
        }
    }

    /// <summary>
    /// CreateFileW of a pipe client as go-winio dials it: read and write
    /// access, no sharing, overlapped, anonymous impersonation level.
    /// </summary>
    public static int OpenPipeClient(string name, out nint handle)
    {
        fixed (char* n = name)
        {
            nint h = CreateFileW(n, 0x80000000 | 0x40000000, 0, null, 3 /* OPEN_EXISTING */, 0x40000000 /* OVERLAPPED */ | 0x00100000 /* SECURITY_SQOS_PRESENT */, 0);
            handle = h == -1 ? 0 : h;
            return h == -1 ? Marshal.GetLastPInvokeError() : 0;
        }
    }

    /// <summary>WaitNamedPipeW. Returns 0 when an instance is available, else the error code.</summary>
    public static int WaitNamedPipe(string name, uint timeoutMs)
    {
        fixed (char* n = name)
        {
            return Err(WaitNamedPipeW(n, timeoutMs) != 0);
        }
    }

    /// <summary>PeekNamedPipe for the count of bytes available.</summary>
    public static int PeekNamedPipe(nint h, out uint available)
    {
        uint a = 0;
        int err = Err(PeekNamedPipeNative(h, null, 0, null, &a, null) != 0);
        available = a;
        return err;
    }

    /// <summary>CancelSynchronousIo on a thread handle.</summary>
    public static int CancelSynchronousIo(nint thread) => Err(CancelSynchronousIoNative(thread) != 0);

    /// <summary>CancelIoEx for one OVERLAPPED record, or for every request on h when overlapped is 0.</summary>
    public static int CancelIoEx(nint h, nint overlapped) => Err(CancelIoExNative(h, (void*)overlapped) != 0);

    /// <summary>A pseudo handle of the calling thread duplicated with THREAD_TERMINATE.</summary>
    public static int DuplicateCurrentThread(out nint thread)
    {
        nint t = 0;
        nint proc = -1;
        int err = Err(DuplicateHandle(proc, -2, proc, &t, 0x0001 /* THREAD_TERMINATE */, 0, 0) != 0);
        thread = t;
        return err;
    }

    /// <summary>CreateEventW, manual reset, initially clear.</summary>
    public static int CreateEvent(out nint evt)
    {
        nint e = CreateEventW(null, 1, 0, null);
        evt = e;
        return e == 0 ? Marshal.GetLastPInvokeError() : 0;
    }

    /// <summary>ResetEvent.</summary>
    public static int ResetEvent(nint evt) => Err(ResetEventNative(evt) != 0);

    /// <summary>
    /// Allocates a zeroed OVERLAPPED record (32 bytes) at offset with hEvent
    /// set. Free it with FreeOverlapped once the I/O completed.
    /// </summary>
    public static nint AllocOverlapped(long offset, nint evt)
    {
        byte* ov = (byte*)NativeMemory.AllocZeroed(32);
        *(uint*)(ov + 16) = (uint)offset;
        *(uint*)(ov + 20) = (uint)((ulong)offset >> 32);
        *(nint*)(ov + 24) = evt;
        return (nint)ov;
    }

    /// <summary>Frees a record from AllocOverlapped.</summary>
    public static void FreeOverlapped(nint ov) => NativeMemory.Free((void*)ov);

    /// <summary>
    /// ReadFile or WriteFile with an optional OVERLAPPED record. Returns 0 or
    /// the error code (ERROR_IO_PENDING included).
    /// </summary>
    public static int Transfer(nint h, Span<byte> data, bool reading, nint overlapped, out uint count)
    {
        uint n = 0;
        int ok;
        fixed (byte* p = data)
        {
            ok = reading
                ? ReadFile(h, p, (uint)data.Length, &n, (void*)overlapped)
                : WriteFile(h, p, (uint)data.Length, &n, (void*)overlapped);
        }
        count = n;
        return Err(ok != 0);
    }

    /// <summary>GetOverlappedResult, waiting for completion.</summary>
    public static int GetOverlappedResult(nint h, nint overlapped, out uint count)
    {
        uint n = 0;
        int err = Err(GetOverlappedResultNative(h, (void*)overlapped, &n, 1) != 0);
        count = n;
        return err;
    }

    /// <summary>SetFilePointerEx; returns the new position through pos.</summary>
    public static int Seek(nint h, long distance, uint method, out long pos)
    {
        long p = 0;
        int err = Err(SetFilePointerEx(h, distance, &p, method) != 0);
        pos = p;
        return err;
    }

    /// <summary>CreateHardLinkW: a new name for an existing file.</summary>
    public static int CreateHardLink(string newName, string existing)
    {
        fixed (char* n = newName)
        fixed (char* e = existing)
        {
            return Err(CreateHardLinkW(n, e, null) != 0);
        }
    }

    /// <summary>CreatePipe: an anonymous pipe with synchronous handles, as Go's os.Pipe makes.</summary>
    public static int CreatePipe(out nint read, out nint write)
    {
        nint r = 0, w = 0;
        int err = Err(CreatePipeNative(&r, &w, null, 0) != 0);
        read = r;
        write = w;
        return err;
    }

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int CreateHardLinkW(char* newName, char* existing, void* sa);

    [LibraryImport(Kernel32, EntryPoint = "CreatePipe", SetLastError = true)]
    private static partial int CreatePipeNative(nint* read, nint* write, void* sa, uint size);

    [LibraryImport(Advapi32)]
    private static partial int GetSecurityInfo(nint handle, int objectType, uint info, void** owner, void** group, void** dacl, void** sacl, void** sd);

    [LibraryImport(Advapi32, SetLastError = true)]
    private static partial int GetSecurityDescriptorOwner(void* sd, void** owner, int* defaulted);

    [LibraryImport(Advapi32, SetLastError = true)]
    private static partial int GetSecurityDescriptorControl(void* sd, ushort* control, uint* revision);

    [LibraryImport(Advapi32, SetLastError = true)]
    private static partial int GetSecurityDescriptorDacl(void* sd, int* present, void** dacl, int* defaulted);

    [LibraryImport(Advapi32, SetLastError = true)]
    private static partial int GetAce(void* acl, uint index, void** ace);

    [LibraryImport(Advapi32, SetLastError = true)]
    private static partial int ConvertStringSecurityDescriptorToSecurityDescriptorW(char* sddl, uint revision, void** sd, uint* size);

    [LibraryImport(Kernel32)]
    private static partial nint LocalFree(void* p);

    [LibraryImport(Ntdll)]
    private static partial uint NtCreateFileNative(nint* handle, uint access, byte* oa, byte* iosb, long* allocationSize, uint fileAttributes,
        uint shareAccess, uint createDisposition, uint createOptions, void* eaBuffer, uint eaLength);

    [LibraryImport(Ntdll)]
    private static partial uint NtCreateNamedPipeFileNative(nint* handle, uint access, byte* oa, byte* iosb, uint share, uint disposition,
        uint options, uint pipeType, uint readMode, uint completionMode, uint maxInstances, uint inQuota, uint outQuota, long* timeout);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial nint CreateNamedPipeW(char* name, uint openMode, uint pipeMode, uint maxInstances, uint outBuf, uint inBuf, uint timeout, void* sa);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial nint CreateFileW(char* name, uint access, uint share, void* sa, uint disposition, uint flags, nint template);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int WaitNamedPipeW(char* name, uint timeout);

    [LibraryImport(Kernel32, EntryPoint = "PeekNamedPipe", SetLastError = true)]
    private static partial int PeekNamedPipeNative(nint h, void* buf, uint size, uint* read, uint* available, uint* left);

    [LibraryImport(Kernel32, EntryPoint = "CancelSynchronousIo", SetLastError = true)]
    private static partial int CancelSynchronousIoNative(nint thread);

    [LibraryImport(Kernel32, EntryPoint = "CancelIoEx", SetLastError = true)]
    private static partial int CancelIoExNative(nint h, void* overlapped);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int DuplicateHandle(nint srcProc, nint src, nint dstProc, nint* dst, uint access, int inherit, uint options);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial nint CreateEventW(void* sa, int manualReset, int initialState, char* name);

    [LibraryImport(Kernel32, EntryPoint = "ResetEvent", SetLastError = true)]
    private static partial int ResetEventNative(nint evt);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int ReadFile(nint h, byte* buf, uint len, uint* read, void* overlapped);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int WriteFile(nint h, byte* buf, uint len, uint* written, void* overlapped);

    [LibraryImport(Kernel32, EntryPoint = "GetOverlappedResult", SetLastError = true)]
    private static partial int GetOverlappedResultNative(nint h, void* overlapped, uint* count, int wait);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int SetFilePointerEx(nint h, long distance, long* newPos, uint method);
}
