// The ntdll, kernel32, kernelbase, and advapi32 calls of the Windows systrap
// engine (Go: pkg/sentry/platform/systrap/nt_windows.go, the proc tables of
// fastpath_windows.go, hostctx_windows_amd64.go, stubhost_windows.go, and
// the working-set queries of internal/xsys/unix/gvx_memory_windows.go).
//
// NT calls return the NTSTATUS. Win32 calls return 0 on success or the Win32
// error code. Results come back through out parameters.
//
// Why unsafe: the calls take pointers to records (CONTEXT, debug records,
// MEMORY_BASIC_INFORMATION, tokens, attribute lists) and raw addresses in
// other processes.

using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Gvx.Interop;

/// <summary>Thin wrappers over the NT and Win32 calls of the Windows systrap engine.</summary>
[SupportedOSPlatform("windows")]
public static unsafe partial class Nt
{
    private const string Ntdll = "ntdll";
    private const string Kernel32 = "kernel32";
    private const string Advapi32 = "advapi32";

    private static int Err(bool ok) => ok ? 0 : Marshal.GetLastPInvokeError();

    private static nint Export(string lib, string name) =>
        NativeLibrary.TryLoad(lib, out nint h) && NativeLibrary.TryGetExport(h, name, out nint f) ? f : 0;

    /// <summary>The address of an export of ntdll.dll, or 0 (Go: LazyProc.Addr).</summary>
    public static nint NtdllExport(string name) => Export("ntdll.dll", name);

    /// <summary>The address of an export of kernel32.dll, or 0.</summary>
    public static nint Kernel32Export(string name) => Export("kernel32.dll", name);

    /// <summary>The address of an export of kernelbase.dll, or 0.</summary>
    public static nint KernelBaseExport(string name) => Export("kernelbase.dll", name);

    // ---- Debug objects ----

    /// <summary>NtCreateDebugObject with DEBUG_ALL_ACCESS and DEBUG_KILL_ON_CLOSE.</summary>
    public static uint CreateDebugObject(out nint h)
    {
        nint r = 0;
        uint st = NtCreateDebugObject(&r, 0x1F000F, null, 0x1);
        h = r;
        return st;
    }

    /// <summary>NtDebugActiveProcess.</summary>
    public static uint DebugActiveProcess(nint proc, nint dbg) => NtDebugActiveProcess(proc, dbg);

    /// <summary>NtRemoveProcessDebug.</summary>
    public static uint RemoveProcessDebug(nint proc, nint dbg) => NtRemoveProcessDebug(proc, dbg);

    /// <summary>NtWaitForDebugEvent, alertable, with a relative timeout in 100ns units, into a 1024-byte record.</summary>
    public static uint WaitForDebugEvent(nint dbg, long timeout100ns, Span<byte> record)
    {
        if (record.Length < 1024)
        {
            throw new ArgumentException("the debug record needs 1024 bytes", nameof(record));
        }
        long t = -timeout100ns;
        fixed (byte* p = record)
        {
            return NtWaitForDebugEvent(dbg, 1, &t, p);
        }
    }

    /// <summary>NtDebugContinue for the client ID (pid, tid).</summary>
    public static uint DebugContinue(nint dbg, uint pid, uint tid, uint status)
    {
        ulong* cid = stackalloc ulong[2];
        cid[0] = pid;
        cid[1] = tid;
        return NtDebugContinue(dbg, cid, status);
    }

    // ---- Threads and processes ----

    /// <summary>NtAlertThread.</summary>
    public static uint AlertThread(nint h) => NtAlertThread(h);

    /// <summary>NtCreateThreadEx with THREAD_ALL_ACCESS in proc at start with the given create flags.</summary>
    public static uint CreateThreadEx(nint proc, nint start, uint flags, out nint h)
    {
        nint r = 0;
        uint st = NtCreateThreadEx(&r, 0x1FFFFF, null, proc, start, 0, flags, 0, 0, 0, null);
        h = r;
        return st;
    }

    /// <summary>NtSuspendThread.</summary>
    public static uint SuspendThread(nint h)
    {
        uint prev;
        return NtSuspendThread(h, &prev);
    }

    /// <summary>NtResumeThread.</summary>
    public static uint ResumeThread(nint h)
    {
        uint prev;
        return NtResumeThread(h, &prev);
    }

    /// <summary>NtTerminateThread with exit status 0.</summary>
    public static uint TerminateThread(nint h) => NtTerminateThread(h, 0);

    /// <summary>NtTerminateProcess with exit status 0.</summary>
    public static uint TerminateProcess(nint h) => NtTerminateProcess(h, 0);

    /// <summary>NtCreateEvent: an auto-reset (synchronization) event with EVENT_ALL_ACCESS.</summary>
    public static uint CreateAutoResetEvent(out nint h)
    {
        nint r = 0;
        uint st = NtCreateEvent(&r, 0x1F0003, null, 1, 0);
        h = r;
        return st;
    }

    /// <summary>NtQueryInformationThread(ThreadBasicInformation): the TEB address of the thread.</summary>
    public static uint ThreadTeb(nint h, out ulong teb)
    {
        ThreadBasicInformation info = default;
        uint st = NtQueryInformationThread(h, 0, &info, (uint)sizeof(ThreadBasicInformation), null);
        teb = (ulong)info.TebBaseAddress;
        return st;
    }

    /// <summary>GetThreadContext into the record at ctx.</summary>
    public static int GetThreadContext(nint h, nint ctx) => Err(GetThreadContextNative(h, (void*)ctx) != 0);

    /// <summary>SetThreadContext from the record at ctx.</summary>
    public static int SetThreadContext(nint h, nint ctx) => Err(SetThreadContextNative(h, (void*)ctx) != 0);

    /// <summary>GetThreadId; 0 on failure with the error in err.</summary>
    public static uint GetThreadId(nint h, out int err)
    {
        uint id = GetThreadIdNative(h);
        err = id == 0 ? Marshal.GetLastPInvokeError() : 0;
        return id;
    }

    /// <summary>GetCurrentThreadId.</summary>
    public static uint CurrentThreadId() => GetCurrentThreadIdNative();

    /// <summary>The pseudo handle of the current process.</summary>
    public static nint CurrentProcess() => GetCurrentProcessNative();

    /// <summary>The pseudo handle of the current thread.</summary>
    public static nint CurrentThread() => GetCurrentThreadNative();

    /// <summary>OpenProcess.</summary>
    public static int OpenProcess(uint access, bool inherit, uint pid, out nint h)
    {
        h = OpenProcessNative(access, inherit ? 1 : 0, pid);
        return h == 0 ? Marshal.GetLastPInvokeError() : 0;
    }

    /// <summary>OpenThread.</summary>
    public static int OpenThread(uint access, bool inherit, uint tid, out nint h)
    {
        h = OpenThreadNative(access, inherit ? 1 : 0, tid);
        return h == 0 ? Marshal.GetLastPInvokeError() : 0;
    }

    /// <summary>DuplicateHandle between any two processes. dst may be null to close the source.</summary>
    public static int DuplicateHandle(nint srcProc, nint src, nint dstProc, nint* dst, uint access, bool inherit, uint options) =>
        Err(DuplicateHandleNative(srcProc, src, dstProc, dst, access, inherit ? 1 : 0, options) != 0);

    /// <summary>DuplicateHandle into dstProc; returns the handle there.</summary>
    public static int DuplicateHandleTo(nint srcProc, nint src, nint dstProc, uint access, uint options, out nint dst)
    {
        nint d = 0;
        int err = Err(DuplicateHandleNative(srcProc, src, dstProc, &d, access, 0, options) != 0);
        dst = d;
        return err;
    }

    /// <summary>DuplicateHandle with DUPLICATE_CLOSE_SOURCE and no target: closes src in srcProc.</summary>
    public static int CloseRemoteHandle(nint srcProc, nint src) =>
        Err(DuplicateHandleNative(srcProc, src, 0, null, 0, 0, 1) != 0);

    /// <summary>TerminateProcess (kernel32).</summary>
    public static int TerminateProcessWin32(nint h, uint code) => Err(TerminateProcessNative(h, code) != 0);

    /// <summary>WaitForSingleObject. Returns the wait result, or 0xFFFFFFFF with the error in err.</summary>
    public static uint WaitForSingleObject(nint h, uint ms, out int err)
    {
        uint r = WaitForSingleObjectNative(h, ms);
        err = r == 0xFFFFFFFF ? Marshal.GetLastPInvokeError() : 0;
        return r;
    }

    /// <summary>SetEvent.</summary>
    public static int SetEvent(nint h) => Err(SetEventNative(h) != 0);

    /// <summary>ResetEvent.</summary>
    public static int ResetEvent(nint h) => Err(ResetEventNative(h) != 0);

    // ---- Memory of other processes ----

    /// <summary>VirtualAlloc2 with MEM_RESERVE|MEM_RESERVE_PLACEHOLDER and PAGE_NOACCESS at addr in proc.</summary>
    public static int VirtualAllocPlaceholder(nint proc, ulong addr, ulong size, out ulong got)
    {
        var fn = (delegate* unmanaged<nint, nint, nuint, uint, uint, void*, uint, nint>)s_virtualAlloc2.Value;
        if (fn == null)
        {
            got = 0;
            return 127; // ERROR_PROC_NOT_FOUND
        }
        Marshal.SetLastPInvokeError(0);
        nint r = fn(proc, (nint)addr, (nuint)size, 0x2000 | 0x00040000, 0x01, null, 0);
        int err = r == 0 ? Marshal.GetLastSystemError() : 0;
        got = (ulong)r;
        return err;
    }

    /// <summary>VirtualAllocEx of size bytes at addr (0 for any) in proc; got is the base.</summary>
    public static int VirtualAllocEx(nint proc, ulong addr, ulong size, uint type, uint prot, out ulong got)
    {
        nint r = VirtualAllocExNative(proc, (nint)addr, (nuint)size, type, prot);
        got = (ulong)r;
        return r == 0 ? Marshal.GetLastPInvokeError() : 0;
    }

    /// <summary>VirtualFreeEx with the given free type (MEM_RELEASE with a placeholder flag).</summary>
    public static int VirtualFreeEx(nint proc, ulong addr, ulong size, uint type) =>
        Err(VirtualFreeExNative(proc, (nint)addr, (nuint)size, type) != 0);

    /// <summary>MapViewOfFile3 of section into proc at addr with the allocation type and protection.</summary>
    public static int MapViewOfFile3(nint section, nint proc, ulong addr, ulong offset, ulong size, uint allocType, uint prot)
    {
        var fn = (delegate* unmanaged<nint, nint, nint, ulong, nuint, uint, uint, void*, uint, nint>)s_mapViewOfFile3.Value;
        if (fn == null)
        {
            return 127;
        }
        Marshal.SetLastPInvokeError(0);
        nint r = fn(section, proc, (nint)addr, offset, (nuint)size, allocType, prot, null, 0);
        return r == 0 ? Marshal.GetLastSystemError() : 0;
    }

    /// <summary>UnmapViewOfFile2 of the view at addr in proc with the flags.</summary>
    public static int UnmapViewOfFile2(nint proc, ulong addr, uint flags)
    {
        var fn = (delegate* unmanaged<nint, nint, uint, int>)s_unmapViewOfFile2.Value;
        if (fn == null)
        {
            return 127;
        }
        Marshal.SetLastPInvokeError(0);
        int r = fn(proc, (nint)addr, flags);
        return r == 0 ? Marshal.GetLastSystemError() : 0;
    }

    private static readonly Lazy<nint> s_virtualAlloc2 = new(() => KernelBaseExport("VirtualAlloc2"));
    private static readonly Lazy<nint> s_mapViewOfFile3 = new(() => KernelBaseExport("MapViewOfFile3"));
    private static readonly Lazy<nint> s_unmapViewOfFile2 = new(() => KernelBaseExport("UnmapViewOfFile2"));

    /// <summary>VirtualProtectEx.</summary>
    public static int VirtualProtectEx(nint proc, ulong addr, ulong size, uint prot)
    {
        uint old;
        return Err(VirtualProtectExNative(proc, (nint)addr, (nuint)size, prot, &old) != 0);
    }

    /// <summary>The fields of MEMORY_BASIC_INFORMATION (64-bit layout).</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct MemoryBasicInformation
    {
        public ulong BaseAddress;
        public ulong AllocationBase;
        public uint AllocationProtect;
        public ushort PartitionId;
        public ushort Pad;
        public ulong RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
        public uint Pad2;
    }

    /// <summary>VirtualQueryEx.</summary>
    public static int VirtualQueryEx(nint proc, ulong addr, out MemoryBasicInformation mbi)
    {
        MemoryBasicInformation m = default;
        nuint n = VirtualQueryExNative(proc, (nint)addr, &m, (nuint)sizeof(MemoryBasicInformation));
        mbi = m;
        return n == 0 ? Marshal.GetLastPInvokeError() : 0;
    }

    /// <summary>ReadProcessMemory; n is the count of bytes read.</summary>
    public static int ReadProcessMemory(nint proc, ulong addr, Span<byte> buf, out ulong n)
    {
        nuint got = 0;
        int err;
        fixed (byte* p = buf)
        {
            err = Err(ReadProcessMemoryNative(proc, (nint)addr, p, (nuint)buf.Length, &got) != 0);
        }
        n = got;
        return err;
    }

    /// <summary>WriteProcessMemory; n is the count of bytes written.</summary>
    public static int WriteProcessMemory(nint proc, ulong addr, ReadOnlySpan<byte> buf, out ulong n)
    {
        nuint got = 0;
        int err;
        fixed (byte* p = buf)
        {
            err = Err(WriteProcessMemoryNative(proc, (nint)addr, p, (nuint)buf.Length, &got) != 0);
        }
        n = got;
        return err;
    }

    /// <summary>FlushInstructionCache.</summary>
    public static int FlushInstructionCache(nint proc, ulong addr, ulong size) =>
        Err(FlushInstructionCacheNative(proc, (nint)addr, (nuint)size) != 0);

    /// <summary>FlushProcessWriteBuffers.</summary>
    public static void FlushProcessWriteBuffers() => FlushProcessWriteBuffersNative();

    /// <summary>PSAPI_WORKING_SET_EX_INFORMATION.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct WorkingSetExInfo
    {
        public ulong VirtualAddress;
        public ulong VirtualAttributes;
    }

    /// <summary>QueryWorkingSetEx (K32QueryWorkingSetEx) over the entries in infos.</summary>
    public static int QueryWorkingSetEx(nint proc, Span<WorkingSetExInfo> infos)
    {
        fixed (WorkingSetExInfo* p = infos)
        {
            return Err(K32QueryWorkingSetEx(proc, p, (uint)(infos.Length * sizeof(WorkingSetExInfo))) != 0);
        }
    }

    // ---- CONTEXT records with XSTATE ----

    /// <summary>GetEnabledXStateFeatures, or 0 when kernel32 lacks it.</summary>
    public static ulong EnabledXStateFeatures()
    {
        var fn = (delegate* unmanaged<ulong>)s_getEnabledXState.Value;
        return fn == null ? 0 : fn();
    }

    /// <summary>Whether kernel32 has the XSTATE context calls.</summary>
    public static bool HasXStateContext =>
        s_initializeContext.Value != 0 && s_setXStateMask.Value != 0 && s_getXStateMask.Value != 0 && s_locateXState.Value != 0;

    /// <summary>InitializeContext into buffer (may be null to query the length). Returns the CONTEXT address.</summary>
    public static bool InitializeContext(nint buffer, uint flags, out nint context, ref uint length)
    {
        var fn = (delegate* unmanaged<void*, uint, void**, uint*, int>)s_initializeContext.Value;
        void* ctx = null;
        uint len = length;
        int r = fn((void*)buffer, flags, &ctx, &len);
        length = len;
        context = (nint)ctx;
        return r != 0;
    }

    /// <summary>SetXStateFeaturesMask.</summary>
    public static void SetXStateFeaturesMask(nint context, ulong mask)
    {
        var fn = (delegate* unmanaged<void*, ulong, int>)s_setXStateMask.Value;
        fn((void*)context, mask);
    }

    /// <summary>GetXStateFeaturesMask.</summary>
    public static ulong GetXStateFeaturesMask(nint context)
    {
        var fn = (delegate* unmanaged<void*, ulong*, int>)s_getXStateMask.Value;
        ulong m = 0;
        fn((void*)context, &m);
        return m;
    }

    /// <summary>LocateXStateFeature: the address and length of a component, or 0.</summary>
    public static nint LocateXStateFeature(nint context, uint id, out uint length)
    {
        var fn = (delegate* unmanaged<void*, uint, uint*, void*>)s_locateXState.Value;
        uint n = 0;
        void* p = fn((void*)context, id, &n);
        length = n;
        return (nint)p;
    }

    private static readonly Lazy<nint> s_getEnabledXState = new(() => Kernel32Export("GetEnabledXStateFeatures"));
    private static readonly Lazy<nint> s_initializeContext = new(() => Kernel32Export("InitializeContext"));
    private static readonly Lazy<nint> s_setXStateMask = new(() => Kernel32Export("SetXStateFeaturesMask"));
    private static readonly Lazy<nint> s_getXStateMask = new(() => Kernel32Export("GetXStateFeaturesMask"));
    private static readonly Lazy<nint> s_locateXState = new(() => Kernel32Export("LocateXStateFeature"));

    // ---- Files ----

    /// <summary>BY_HANDLE_FILE_INFORMATION.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct ByHandleFileInformation
    {
        public uint FileAttributes;
        public ulong CreationTime;
        public ulong LastAccessTime;
        public ulong LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    /// <summary>GetFileInformationByHandle.</summary>
    public static int GetFileInformationByHandle(nint h, out ByHandleFileInformation info)
    {
        // FILETIME has 4-byte alignment; read the raw 52-byte record.
        byte* raw = stackalloc byte[52];
        int err = Err(GetFileInformationByHandleNative(h, raw) != 0);
        info = new ByHandleFileInformation
        {
            FileAttributes = *(uint*)raw,
            CreationTime = *(uint*)(raw + 4) | ((ulong)*(uint*)(raw + 8) << 32),
            LastAccessTime = *(uint*)(raw + 12) | ((ulong)*(uint*)(raw + 16) << 32),
            LastWriteTime = *(uint*)(raw + 20) | ((ulong)*(uint*)(raw + 24) << 32),
            VolumeSerialNumber = *(uint*)(raw + 28),
            FileSizeHigh = *(uint*)(raw + 32),
            FileSizeLow = *(uint*)(raw + 36),
            NumberOfLinks = *(uint*)(raw + 40),
            FileIndexHigh = *(uint*)(raw + 44),
            FileIndexLow = *(uint*)(raw + 48),
        };
        return err;
    }

    /// <summary>GetFinalPathNameByHandleW with VOLUME_NAME_DOS.</summary>
    public static int FinalPathName(nint h, out string path)
    {
        char* buf = stackalloc char[1024];
        uint n = GetFinalPathNameByHandleW(h, buf, 1024, 0);
        if (n == 0 || n >= 1024)
        {
            path = "";
            return n == 0 ? Marshal.GetLastPInvokeError() : 206; // ERROR_FILENAME_EXCED_RANGE
        }
        path = new string(buf, 0, (int)n);
        return 0;
    }

    /// <summary>DeleteFileW.</summary>
    public static int DeleteFile(string path)
    {
        fixed (char* p = path)
        {
            return Err(DeleteFileW(p) != 0);
        }
    }

    /// <summary>CreateFileW with a security descriptor (may be 0).</summary>
    public static int CreateFile(string path, uint access, uint share, nint securityDescriptor, uint disposition, uint attrs, out nint handle)
    {
        SecurityAttributes sa = default;
        sa.Length = (uint)sizeof(SecurityAttributes);
        sa.SecurityDescriptor = securityDescriptor;
        fixed (char* p = path)
        {
            nint h = CreateFileWNative(p, access, share, securityDescriptor != 0 ? &sa : null, disposition, attrs, 0);
            handle = h;
            return h == -1 ? Marshal.GetLastPInvokeError() : 0;
        }
    }

    /// <summary>The write times and names of files that match a pattern (FindFirstFileW and FindNextFileW).</summary>
    public static List<(string Name, ulong LastWriteTime)> FindFiles(string pattern)
    {
        var list = new List<(string, ulong)>();
        byte* data = stackalloc byte[592];
        nint find;
        fixed (char* p = pattern)
        {
            find = FindFirstFileW(p, data);
        }
        if (find == -1)
        {
            return list;
        }
        try
        {
            do
            {
                ulong lw = *(uint*)(data + 20) | ((ulong)*(uint*)(data + 24) << 32);
                string name = new((char*)(data + 44));
                list.Add((name, lw));
            }
            while (FindNextFileW(find, data) != 0);
        }
        finally
        {
            FindClose(find);
        }
        return list;
    }

    // ---- Jobs and processes ----

    /// <summary>CreateJobObjectW with no name and default security.</summary>
    public static int CreateJobObject(out nint job)
    {
        job = CreateJobObjectW(null, null);
        return job == 0 ? Marshal.GetLastPInvokeError() : 0;
    }

    /// <summary>SetInformationJobObject from a raw record.</summary>
    public static int SetInformationJobObject(nint job, int infoClass, ReadOnlySpan<byte> info)
    {
        fixed (byte* p = info)
        {
            return Err(SetInformationJobObjectNative(job, infoClass, p, (uint)info.Length) != 0);
        }
    }

    /// <summary>AssignProcessToJobObject.</summary>
    public static int AssignProcessToJobObject(nint job, nint proc) => Err(AssignProcessToJobObjectNative(job, proc) != 0);

    /// <summary>The fields of PROCESS_INFORMATION.</summary>
    public struct ProcessInformation
    {
        public nint Process;
        public nint Thread;
        public uint ProcessId;
        public uint ThreadId;
    }

    /// <summary>
    /// CreateProcessAsUserW with the token and command line, the creation
    /// flags, and an optional mitigation policy (PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY).
    /// </summary>
    public static int CreateProcessAsUser(nint token, string commandLine, uint flags, ulong policy, out ProcessInformation pi, out string failedCall)
    {
        pi = default;
        failedCall = "CreateProcessAsUser";
        StartupInfoEx si = default;
        si.Cb = (uint)sizeof(StartupInfoEx);
        byte[]? list = null;
        GCHandle pin = default;
        try
        {
            if (policy != 0)
            {
                nuint size = 0;
                InitializeProcThreadAttributeList(null, 1, 0, &size);
                list = new byte[(int)size];
                pin = GCHandle.Alloc(list, GCHandleType.Pinned);
                void* lp = (void*)pin.AddrOfPinnedObject();
                if (InitializeProcThreadAttributeList(lp, 1, 0, &size) == 0)
                {
                    failedCall = "InitializeProcThreadAttributeList";
                    return Marshal.GetLastPInvokeError();
                }
                ulong pol = policy;
                if (UpdateProcThreadAttribute(lp, 0, 0x00020007, &pol, (nuint)sizeof(ulong), null, null) == 0)
                {
                    int e = Marshal.GetLastPInvokeError();
                    DeleteProcThreadAttributeList(lp);
                    failedCall = "UpdateProcThreadAttribute(mitigation policy)";
                    return e;
                }
                si.AttributeList = (nint)lp;
                flags |= 0x00080000; // EXTENDED_STARTUPINFO_PRESENT
            }
            ProcessInformationNative info = default;
            int r;
            char[] cmd = (commandLine + "\0").ToCharArray();
            fixed (char* c = cmd)
            {
                r = CreateProcessAsUserW(token, null, c, null, null, 0, flags, null, null, &si, &info);
            }
            int err = r == 0 ? Marshal.GetLastPInvokeError() : 0;
            if (si.AttributeList != 0)
            {
                DeleteProcThreadAttributeList((void*)si.AttributeList);
            }
            pi = new ProcessInformation { Process = info.Process, Thread = info.Thread, ProcessId = info.ProcessId, ThreadId = info.ThreadId };
            return err;
        }
        finally
        {
            if (pin.IsAllocated)
            {
                pin.Free();
            }
        }
    }

    // ---- Tokens and security descriptors ----

    /// <summary>OpenProcessToken of the current process.</summary>
    public static int OpenProcessToken(uint access, out nint token)
    {
        nint t = 0;
        int err = Err(OpenProcessTokenNative(GetCurrentProcessNative(), access, &t) != 0);
        token = t;
        return err;
    }

    /// <summary>GetTokenInformation into a new buffer.</summary>
    public static int GetTokenInformation(nint token, int infoClass, out byte[] buf)
    {
        uint needed = 0;
        GetTokenInformationNative(token, infoClass, null, 0, &needed);
        buf = new byte[needed == 0 ? 1 : needed];
        fixed (byte* p = buf)
        {
            return Err(GetTokenInformationNative(token, infoClass, p, (uint)buf.Length, &needed) != 0);
        }
    }

    /// <summary>SetTokenInformation from a raw record.</summary>
    public static int SetTokenInformation(nint token, int infoClass, void* info, uint length) =>
        Err(SetTokenInformationNative(token, infoClass, info, length) != 0);

    /// <summary>SetTokenInformation(TokenDefaultDacl) with the ACL.</summary>
    public static int SetTokenDefaultDacl(nint token, nint acl)
    {
        nint a = acl;
        return SetTokenInformation(token, 6, &a, (uint)sizeof(nint));
    }

    /// <summary>SetTokenInformation(TokenIntegrityLevel) with a TOKEN_MANDATORY_LABEL of sid and attrs.</summary>
    public static int SetTokenIntegrity(nint token, nint sid, uint attrs)
    {
        SidAndAttributes label = new() { Sid = sid, Attributes = attrs };
        return SetTokenInformation(token, 25, &label, (uint)sizeof(SidAndAttributes) + SidLength(sid));
    }

    /// <summary>ConvertStringSidToSidW; the SID lives until LocalFree.</summary>
    public static int StringToSid(string sddl, out nint sid)
    {
        void* s = null;
        int err;
        fixed (char* p = sddl)
        {
            err = Err(ConvertStringSidToSidW(p, &s) != 0);
        }
        sid = (nint)s;
        return err;
    }

    /// <summary>ConvertSidToStringSidW.</summary>
    public static string SidToString(nint sid)
    {
        char* s = null;
        if (ConvertSidToStringSidW((void*)sid, &s) == 0)
        {
            return "";
        }
        string r = new(s);
        LocalFree(s);
        return r;
    }

    /// <summary>GetLengthSid.</summary>
    public static uint SidLength(nint sid) => GetLengthSid((void*)sid);

    /// <summary>IsValidSid.</summary>
    public static bool SidValid(nint sid) => sid != 0 && IsValidSid((void*)sid) != 0;

    /// <summary>ConvertStringSecurityDescriptorToSecurityDescriptorW (revision 1); the descriptor lives until LocalFree.</summary>
    public static int SecurityDescriptorFromString(string sddl, out nint sd)
    {
        void* d = null;
        int err;
        fixed (char* p = sddl)
        {
            err = Err(ConvertStringSecurityDescriptorToSecurityDescriptorW(p, 1, &d, null) != 0);
        }
        sd = (nint)d;
        return err;
    }

    /// <summary>GetSecurityDescriptorDacl.</summary>
    public static int SecurityDescriptorDacl(nint sd, out nint acl)
    {
        int present = 0, defaulted = 0;
        void* a = null;
        int err = Err(GetSecurityDescriptorDacl((void*)sd, &present, &a, &defaulted) != 0);
        acl = (nint)a;
        return err;
    }

    /// <summary>CreateRestrictedToken with the deny-only SIDs and restricting SIDs (SID_AND_ATTRIBUTES pairs).</summary>
    public static int CreateRestrictedToken(nint token, uint flags, ReadOnlySpan<(nint Sid, uint Attributes)> deny, ReadOnlySpan<(nint Sid, uint Attributes)> restrict, out nint restricted)
    {
        SidAndAttributes* d = stackalloc SidAndAttributes[Math.Max(deny.Length, 1)];
        SidAndAttributes* r = stackalloc SidAndAttributes[Math.Max(restrict.Length, 1)];
        for (int i = 0; i < deny.Length; i++)
        {
            d[i] = new SidAndAttributes { Sid = deny[i].Sid, Attributes = deny[i].Attributes };
        }
        for (int i = 0; i < restrict.Length; i++)
        {
            r[i] = new SidAndAttributes { Sid = restrict[i].Sid, Attributes = restrict[i].Attributes };
        }
        nint t = 0;
        int err = Err(CreateRestrictedTokenNative(token, flags, (uint)deny.Length, deny.Length > 0 ? d : null, 0, null,
            (uint)restrict.Length, restrict.Length > 0 ? r : null, &t) != 0);
        restricted = t;
        return err;
    }

    /// <summary>Removes every privilege of the token (AdjustTokenPrivileges with SE_PRIVILEGE_REMOVED on each).</summary>
    public static int RemoveAllPrivileges(nint token, out uint remaining, out string failedCall)
    {
        remaining = 0;
        failedCall = "GetTokenInformation(TokenPrivileges)";
        int err = GetTokenInformation(token, 3, out byte[] buf);
        if (err != 0)
        {
            return err;
        }
        fixed (byte* p = buf)
        {
            uint count = *(uint*)p;
            if (count == 0)
            {
                return 0;
            }
            // LUID_AND_ATTRIBUTES entries of 12 bytes follow the count.
            for (uint i = 0; i < count; i++)
            {
                *(uint*)(p + 4 + (i * 12) + 8) = 0x00000004; // SE_PRIVILEGE_REMOVED
            }
            if (AdjustTokenPrivileges(token, 0, p, (uint)buf.Length, null, null) == 0)
            {
                failedCall = "AdjustTokenPrivileges";
                return Marshal.GetLastPInvokeError();
            }
        }
        err = GetTokenInformation(token, 3, out buf);
        if (err != 0)
        {
            failedCall = "GetTokenInformation(TokenPrivileges verify)";
            return err;
        }
        remaining = BitConverter.ToUInt32(buf, 0);
        return 0;
    }

    /// <summary>LocalFree.</summary>
    public static void Free(nint p)
    {
        if (p != 0)
        {
            LocalFree((void*)p);
        }
    }

    /// <summary>
    /// The text of an NTSTATUS as Go's windows.NTStatus.Error gives it:
    /// FormatMessageW from ntdll in US English, without trailing CR and LF,
    /// or "NTSTATUS 0x%08x".
    /// </summary>
    public static string StatusText(uint status)
    {
        const uint flags = 0x1000 | 0x0800 | 0x2000; // FROM_SYSTEM | FROM_HMODULE | ARGUMENT_ARRAY
        char* b = stackalloc char[300];
        nint ntdll = NativeLibrary.TryLoad("ntdll.dll", out nint h) ? h : 0;
        uint n = FormatMessageW(flags, (void*)ntdll, status, 0x409, b, 300, null);
        if (n == 0)
        {
            return "NTSTATUS 0x" + status.ToString("x8", System.Globalization.CultureInfo.InvariantCulture);
        }
        while (n > 0 && (b[n - 1] == '\n' || b[n - 1] == '\r'))
        {
            n--;
        }
        return new string(b, 0, (int)n);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ThreadBasicInformation
    {
        public int ExitStatus;
        public int Pad;
        public nint TebBaseAddress;
        public nint ClientPid;
        public nint ClientTid;
        public nint AffinityMask;
        public int Priority;
        public int BasePriority;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SidAndAttributes
    {
        public nint Sid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public uint Length;
        public nint SecurityDescriptor;
        public int InheritHandle;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfoEx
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
    private struct ProcessInformationNative
    {
        public nint Process;
        public nint Thread;
        public uint ProcessId;
        public uint ThreadId;
    }

    [LibraryImport(Ntdll)]
    private static partial uint NtCreateDebugObject(nint* h, uint access, void* attrs, uint flags);

    [LibraryImport(Ntdll)]
    private static partial uint NtDebugActiveProcess(nint proc, nint dbg);

    [LibraryImport(Ntdll)]
    private static partial uint NtRemoveProcessDebug(nint proc, nint dbg);

    [LibraryImport(Ntdll)]
    private static partial uint NtWaitForDebugEvent(nint dbg, int alertable, long* timeout, byte* record);

    [LibraryImport(Ntdll)]
    private static partial uint NtDebugContinue(nint dbg, ulong* cid, uint status);

    [LibraryImport(Ntdll)]
    private static partial uint NtAlertThread(nint h);

    [LibraryImport(Ntdll)]
    private static partial uint NtCreateThreadEx(nint* h, uint access, void* attrs, nint proc, nint start, nint arg, uint flags, nuint zeroBits, nuint stackSize, nuint maxStack, void* attrList);

    [LibraryImport(Ntdll)]
    private static partial uint NtSuspendThread(nint h, uint* prev);

    [LibraryImport(Ntdll)]
    private static partial uint NtResumeThread(nint h, uint* prev);

    [LibraryImport(Ntdll)]
    private static partial uint NtTerminateThread(nint h, uint status);

    [LibraryImport(Ntdll)]
    private static partial uint NtTerminateProcess(nint h, uint status);

    [LibraryImport(Ntdll)]
    private static partial uint NtCreateEvent(nint* h, uint access, void* attrs, int type, int initial);

    [LibraryImport(Ntdll)]
    private static partial uint NtQueryInformationThread(nint h, int cls, void* info, uint length, uint* ret);

    [LibraryImport(Kernel32, EntryPoint = "GetThreadContext", SetLastError = true)]
    private static partial int GetThreadContextNative(nint h, void* ctx);

    [LibraryImport(Kernel32, EntryPoint = "SetThreadContext", SetLastError = true)]
    private static partial int SetThreadContextNative(nint h, void* ctx);

    [LibraryImport(Kernel32, EntryPoint = "GetThreadId", SetLastError = true)]
    private static partial uint GetThreadIdNative(nint h);

    [LibraryImport(Kernel32, EntryPoint = "GetCurrentThreadId")]
    private static partial uint GetCurrentThreadIdNative();

    [LibraryImport(Kernel32, EntryPoint = "GetCurrentProcess")]
    private static partial nint GetCurrentProcessNative();

    [LibraryImport(Kernel32, EntryPoint = "GetCurrentThread")]
    private static partial nint GetCurrentThreadNative();

    [LibraryImport(Kernel32, EntryPoint = "OpenProcess", SetLastError = true)]
    private static partial nint OpenProcessNative(uint access, int inherit, uint pid);

    [LibraryImport(Kernel32, EntryPoint = "OpenThread", SetLastError = true)]
    private static partial nint OpenThreadNative(uint access, int inherit, uint tid);

    [LibraryImport(Kernel32, EntryPoint = "DuplicateHandle", SetLastError = true)]
    private static partial int DuplicateHandleNative(nint srcProc, nint src, nint dstProc, nint* dst, uint access, int inherit, uint options);

    [LibraryImport(Kernel32, EntryPoint = "TerminateProcess", SetLastError = true)]
    private static partial int TerminateProcessNative(nint h, uint code);

    [LibraryImport(Kernel32, EntryPoint = "WaitForSingleObject", SetLastError = true)]
    private static partial uint WaitForSingleObjectNative(nint h, uint ms);

    [LibraryImport(Kernel32, EntryPoint = "SetEvent", SetLastError = true)]
    private static partial int SetEventNative(nint h);

    [LibraryImport(Kernel32, EntryPoint = "ResetEvent", SetLastError = true)]
    private static partial int ResetEventNative(nint h);

    [LibraryImport(Kernel32, EntryPoint = "VirtualAllocEx", SetLastError = true)]
    private static partial nint VirtualAllocExNative(nint proc, nint addr, nuint size, uint type, uint prot);

    [LibraryImport(Kernel32, EntryPoint = "VirtualFreeEx", SetLastError = true)]
    private static partial int VirtualFreeExNative(nint proc, nint addr, nuint size, uint type);

    [LibraryImport(Kernel32, EntryPoint = "VirtualProtectEx", SetLastError = true)]
    private static partial int VirtualProtectExNative(nint proc, nint addr, nuint size, uint prot, uint* old);

    [LibraryImport(Kernel32, EntryPoint = "VirtualQueryEx", SetLastError = true)]
    private static partial nuint VirtualQueryExNative(nint proc, nint addr, MemoryBasicInformation* mbi, nuint length);

    [LibraryImport(Kernel32, EntryPoint = "ReadProcessMemory", SetLastError = true)]
    private static partial int ReadProcessMemoryNative(nint proc, nint addr, byte* buf, nuint size, nuint* read);

    [LibraryImport(Kernel32, EntryPoint = "WriteProcessMemory", SetLastError = true)]
    private static partial int WriteProcessMemoryNative(nint proc, nint addr, byte* buf, nuint size, nuint* written);

    [LibraryImport(Kernel32, EntryPoint = "FlushInstructionCache", SetLastError = true)]
    private static partial int FlushInstructionCacheNative(nint proc, nint addr, nuint size);

    [LibraryImport(Kernel32, EntryPoint = "FlushProcessWriteBuffers")]
    private static partial void FlushProcessWriteBuffersNative();

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int K32QueryWorkingSetEx(nint proc, void* infos, uint size);

    [LibraryImport(Kernel32, EntryPoint = "GetFileInformationByHandle", SetLastError = true)]
    private static partial int GetFileInformationByHandleNative(nint h, byte* info);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial uint GetFinalPathNameByHandleW(nint h, char* buf, uint size, uint flags);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int DeleteFileW(char* path);

    [LibraryImport(Kernel32, EntryPoint = "CreateFileW", SetLastError = true)]
    private static partial nint CreateFileWNative(char* path, uint access, uint share, SecurityAttributes* sa, uint disposition, uint attrs, nint template);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial nint FindFirstFileW(char* pattern, byte* data);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int FindNextFileW(nint find, byte* data);

    [LibraryImport(Kernel32)]
    private static partial int FindClose(nint find);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial nint CreateJobObjectW(void* sa, char* name);

    [LibraryImport(Kernel32, EntryPoint = "SetInformationJobObject", SetLastError = true)]
    private static partial int SetInformationJobObjectNative(nint job, int cls, void* info, uint length);

    [LibraryImport(Kernel32, EntryPoint = "AssignProcessToJobObject", SetLastError = true)]
    private static partial int AssignProcessToJobObjectNative(nint job, nint proc);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int InitializeProcThreadAttributeList(void* list, uint count, uint flags, nuint* size);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int UpdateProcThreadAttribute(void* list, uint flags, nuint attr, void* value, nuint size, void* prev, nuint* retSize);

    [LibraryImport(Kernel32)]
    private static partial void DeleteProcThreadAttributeList(void* list);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial uint FormatMessageW(uint flags, void* source, uint id, uint lang, char* buf, uint size, void* args);

    [LibraryImport(Kernel32)]
    private static partial nint LocalFree(void* p);

    [LibraryImport(Advapi32, SetLastError = true)]
    private static partial int CreateProcessAsUserW(nint token, char* app, char* cmd, void* procAttrs, void* threadAttrs, int inherit, uint flags, void* env, char* dir, StartupInfoEx* si, ProcessInformationNative* pi);

    [LibraryImport(Advapi32, EntryPoint = "OpenProcessToken", SetLastError = true)]
    private static partial int OpenProcessTokenNative(nint proc, uint access, nint* token);

    [LibraryImport(Advapi32, EntryPoint = "GetTokenInformation", SetLastError = true)]
    private static partial int GetTokenInformationNative(nint token, int cls, void* info, uint length, uint* needed);

    [LibraryImport(Advapi32, EntryPoint = "SetTokenInformation", SetLastError = true)]
    private static partial int SetTokenInformationNative(nint token, int cls, void* info, uint length);

    [LibraryImport(Advapi32, SetLastError = true)]
    private static partial int ConvertStringSidToSidW(char* sddl, void** sid);

    [LibraryImport(Advapi32, SetLastError = true)]
    private static partial int ConvertSidToStringSidW(void* sid, char** s);

    [LibraryImport(Advapi32)]
    private static partial uint GetLengthSid(void* sid);

    [LibraryImport(Advapi32)]
    private static partial int IsValidSid(void* sid);

    [LibraryImport(Advapi32, SetLastError = true)]
    private static partial int ConvertStringSecurityDescriptorToSecurityDescriptorW(char* sddl, uint revision, void** sd, uint* size);

    [LibraryImport(Advapi32, SetLastError = true)]
    private static partial int GetSecurityDescriptorDacl(void* sd, int* present, void** acl, int* defaulted);

    [LibraryImport(Advapi32, EntryPoint = "CreateRestrictedToken", SetLastError = true)]
    private static partial int CreateRestrictedTokenNative(nint token, uint flags, uint denyCount, SidAndAttributes* deny, uint privCount, void* privs, uint restrictCount, SidAndAttributes* restrict, nint* restricted);

    [LibraryImport(Advapi32, SetLastError = true)]
    private static partial int AdjustTokenPrivileges(nint token, int disableAll, void* newState, uint length, void* prev, uint* retLength);
}
