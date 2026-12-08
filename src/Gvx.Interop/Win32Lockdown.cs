// Windows calls for pkg/hostlockdown (lockdown_windows.go, token_windows.go,
// job_windows.go, broker_windows.go, workspace_windows.go, probe_windows.go):
// access tokens, thread impersonation, job objects, process mitigation
// policy, handle-relative NT file calls, and a raw Winsock socket probe.
//
// Every call returns 0 or the Win32 error code, except the Nt* calls, which
// return the NTSTATUS. SIDs travel as self-relative SID bytes.
//
// Why unsafe: the token and NT calls take variable-length structures that
// hold pointers into the same buffer, so they are built in native memory.

using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Gvx.Interop;

/// <summary>Thin wrappers over advapi32, kernel32, ntdll, and ws2_32 for the host lockdown.</summary>
[SupportedOSPlatform("windows")]
public static unsafe partial class Win32Lockdown
{
    private const string Advapi32 = "advapi32";
    private const string Kernel32 = "kernel32";
    private const string Ntdll = "ntdll";
    private const string Ws2_32 = "ws2_32";

    /// <summary>ERROR_INSUFFICIENT_BUFFER.</summary>
    public const int ErrorInsufficientBuffer = 122;

    /// <summary>ERROR_NOT_ALL_ASSIGNED.</summary>
    public const int ErrorNotAllAssigned = 1300;

    private const uint SePrivilegeRemoved = 0x4;

    private static int Err(bool ok) => ok ? 0 : Marshal.GetLastPInvokeError();

    /// <summary>The pseudo handle of the current process.</summary>
    public static nint CurrentProcess => -1;

    /// <summary>GetCurrentProcessId.</summary>
    public static uint CurrentProcessId => GetCurrentProcessId();

    /// <summary>GetCurrentThreadId.</summary>
    public static uint CurrentThreadId => GetCurrentThreadId();

    /// <summary>CloseHandle; returns 0 or the error.</summary>
    public static int Close(nint h) => Err(CloseHandle(h) != 0);

    /// <summary>OpenProcessToken on the current process.</summary>
    public static int OpenProcessToken(uint access, out nint token)
    {
        nint t = 0;
        int err = Err(OpenProcessToken(CurrentProcess, access, &t) != 0);
        token = t;
        return err;
    }

    /// <summary>GetTokenInformation into a new native buffer that the caller frees with FreeBuffer.</summary>
    private static int TokenInformation(nint token, int cls, out nint buf, out uint len)
    {
        uint n = 256;
        while (true)
        {
            buf = Marshal.AllocHGlobal((int)n);
            uint got = 0;
            if (GetTokenInformation(token, cls, (void*)buf, n, &got) != 0)
            {
                len = got;
                return 0;
            }
            int err = Marshal.GetLastPInvokeError();
            Marshal.FreeHGlobal(buf);
            buf = 0;
            len = 0;
            if (err != ErrorInsufficientBuffer)
            {
                return err;
            }
            n = got > n ? got : n * 2;
        }
    }

    private static byte[] CopySid(nint sid) => new ReadOnlySpan<byte>((void*)sid, 8 + 4 * ((byte*)sid)[1]).ToArray();

    /// <summary>The user SID of the token (TokenUser = 1).</summary>
    public static int GetTokenUser(nint token, out byte[] sid)
    {
        sid = [];
        int err = TokenInformation(token, 1, out nint buf, out _);
        if (err != 0)
        {
            return err;
        }
        sid = CopySid(*(nint*)buf);
        Marshal.FreeHGlobal(buf);
        return 0;
    }

    /// <summary>The groups of the token (TokenGroups = 2) as SID bytes and attributes.</summary>
    public static int GetTokenGroups(nint token, out (byte[] Sid, uint Attributes)[] groups)
    {
        groups = [];
        int err = TokenInformation(token, 2, out nint buf, out _);
        if (err != 0)
        {
            return err;
        }
        uint count = *(uint*)buf;
        groups = new (byte[], uint)[count];
        for (int i = 0; i < count; i++)
        {
            byte* entry = (byte*)buf + 8 + 16 * i;
            groups[i] = (CopySid(*(nint*)entry), *(uint*)(entry + 8));
        }
        Marshal.FreeHGlobal(buf);
        return 0;
    }

    /// <summary>The number of privileges the token holds (TokenPrivileges = 3).</summary>
    public static int GetTokenPrivilegeCount(nint token, out uint count)
    {
        count = 0;
        int err = TokenInformation(token, 3, out nint buf, out _);
        if (err != 0)
        {
            return err;
        }
        count = *(uint*)buf;
        Marshal.FreeHGlobal(buf);
        return 0;
    }

    /// <summary>
    /// Marks every privilege of the token SE_PRIVILEGE_REMOVED with
    /// AdjustTokenPrivileges. Returns the error of AdjustTokenPrivileges or
    /// of reading the privileges; lastErr is the last error after a call that
    /// returned TRUE (ERROR_NOT_ALL_ASSIGNED when it skipped one).
    /// </summary>
    public static int RemoveAllPrivileges(nint token, out bool adjusted, out int lastErr)
    {
        adjusted = false;
        lastErr = 0;
        int err = TokenInformation(token, 3, out nint buf, out uint len);
        if (err != 0)
        {
            return err;
        }
        try
        {
            uint count = *(uint*)buf;
            if (count == 0)
            {
                return 0;
            }
            for (int i = 0; i < count; i++)
            {
                *(uint*)((byte*)buf + 4 + 12 * i + 8) = SePrivilegeRemoved;
            }
            adjusted = true;
            Marshal.SetLastPInvokeError(0);
            if (AdjustTokenPrivileges(token, 0, (void*)buf, len, null, null) == 0)
            {
                return Marshal.GetLastPInvokeError();
            }
            lastErr = Marshal.GetLastPInvokeError();
            return 0;
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    /// <summary>
    /// Builds a DACL that merges grant entries (GENERIC_ALL, no inheritance,
    /// one per SID, in order) into the token's default DACL with
    /// SetEntriesInAclW, and stores it as the TokenDefaultDacl (class 21).
    /// step reports which call failed: 1 read, 2 build, 3 store.
    /// </summary>
    public static int GrantDefaultDacl(nint token, IReadOnlyList<byte[]> sids, uint mask, out int step)
    {
        step = 1;
        int err = TokenInformation(token, 21, out nint buf, out _);
        if (err != 0)
        {
            return err;
        }
        var pins = new GCHandle[sids.Count];
        byte* entries = stackalloc byte[48 * sids.Count];
        new Span<byte>(entries, 48 * sids.Count).Clear();
        nint merged = 0;
        try
        {
            for (int i = 0; i < sids.Count; i++)
            {
                pins[i] = GCHandle.Alloc(sids[i], GCHandleType.Pinned);
                byte* e = entries + 48 * i;
                *(uint*)e = mask;                  // grfAccessPermissions
                *(int*)(e + 4) = 1;               // GRANT_ACCESS
                *(uint*)(e + 8) = 0;              // NO_INHERITANCE
                *(int*)(e + 16 + 12) = 0;         // TRUSTEE_IS_SID
                *(int*)(e + 16 + 16) = 0;         // TRUSTEE_IS_UNKNOWN
                *(nint*)(e + 16 + 24) = pins[i].AddrOfPinnedObject();
            }
            step = 2;
            nint old = *(nint*)buf;
            err = (int)SetEntriesInAclW((uint)sids.Count, entries, old, &merged);
            if (err != 0)
            {
                return err;
            }
            step = 3;
            nint tdd = merged;
            return Err(SetTokenInformation(token, 21, &tdd, (uint)sizeof(nint)) != 0);
        }
        finally
        {
            foreach (GCHandle h in pins)
            {
                if (h.IsAllocated)
                {
                    h.Free();
                }
            }
            if (merged != 0)
            {
                LocalFree(merged);
            }
            Marshal.FreeHGlobal(buf);
        }
    }

    /// <summary>Sets the TokenIntegrityLevel (class 25) to the label SID with SE_GROUP_INTEGRITY.</summary>
    public static int SetIntegrityLevel(nint token, byte[] sid)
    {
        fixed (byte* s = sid)
        {
            byte* tml = stackalloc byte[16];
            *(nint*)tml = (nint)s;
            *(uint*)(tml + 8) = 0x20; // SE_GROUP_INTEGRITY
            return Err(SetTokenInformation(token, 25, tml, (uint)(16 + sid.Length)) != 0);
        }
    }

    /// <summary>Reads the TokenIntegrityLevel label SID.</summary>
    public static int GetIntegrityLevel(nint token, out byte[] sid)
    {
        sid = [];
        int err = TokenInformation(token, 25, out nint buf, out _);
        if (err != 0)
        {
            return err;
        }
        sid = CopySid(*(nint*)buf);
        Marshal.FreeHGlobal(buf);
        return 0;
    }

    /// <summary>DuplicateTokenEx to an impersonation token at SecurityImpersonation.</summary>
    public static int DuplicateImpersonation(nint token, uint access, out nint dup)
    {
        nint d = 0;
        int err = Err(DuplicateTokenEx(token, access, null, 2, 2, &d) != 0);
        dup = d;
        return err;
    }

    /// <summary>CreateRestrictedToken with deny-only SIDs and restricting SIDs (attributes 0).</summary>
    public static int CreateRestrictedToken(nint token, uint flags, IReadOnlyList<(byte[] Sid, uint Attributes)> deny, IReadOnlyList<byte[]> restrict, out nint restricted)
    {
        var pins = new List<GCHandle>(deny.Count + restrict.Count);
        byte* d = stackalloc byte[16 * Math.Max(1, deny.Count)];
        byte* r = stackalloc byte[16 * Math.Max(1, restrict.Count)];
        try
        {
            for (int i = 0; i < deny.Count; i++)
            {
                GCHandle h = GCHandle.Alloc(deny[i].Sid, GCHandleType.Pinned);
                pins.Add(h);
                *(nint*)(d + 16 * i) = h.AddrOfPinnedObject();
                *(ulong*)(d + 16 * i + 8) = deny[i].Attributes;
            }
            for (int i = 0; i < restrict.Count; i++)
            {
                GCHandle h = GCHandle.Alloc(restrict[i], GCHandleType.Pinned);
                pins.Add(h);
                *(nint*)(r + 16 * i) = h.AddrOfPinnedObject();
                *(ulong*)(r + 16 * i + 8) = 0;
            }
            nint t = 0;
            int err = Err(CreateRestrictedToken(token, flags, (uint)deny.Count, d, 0, null, (uint)restrict.Count, r, &t) != 0);
            restricted = t;
            return err;
        }
        finally
        {
            foreach (GCHandle h in pins)
            {
                h.Free();
            }
        }
    }

    /// <summary>IsTokenRestricted.</summary>
    public static bool IsTokenRestricted(nint token) => IsTokenRestrictedNative(token) != 0;

    /// <summary>SetThreadToken on the current thread (thread 0) or a thread handle.</summary>
    public static int SetThreadToken(nint thread, nint token)
    {
        if (thread == 0)
        {
            return Err(SetThreadTokenNative(null, token) != 0);
        }
        nint t = thread;
        return Err(SetThreadTokenNative(&t, token) != 0);
    }

    /// <summary>OpenThreadToken(thread, access, openAsSelf).</summary>
    public static int OpenThreadToken(nint thread, uint access, bool openAsSelf, out nint token)
    {
        nint t = 0;
        int err = Err(OpenThreadTokenNative(thread, access, openAsSelf ? 1 : 0, &t) != 0);
        token = t;
        return err;
    }

    /// <summary>OpenThread.</summary>
    public static int OpenThread(uint access, uint tid, out nint thread)
    {
        thread = OpenThreadNative(access, 0, tid);
        return thread == 0 ? Marshal.GetLastPInvokeError() : 0;
    }

    /// <summary>GetThreadId of a thread handle, or 0.</summary>
    public static uint GetThreadId(nint thread) => GetThreadIdNative(thread);

    /// <summary>
    /// Lists (thread id, owner process id) pairs from a Toolhelp32 thread
    /// snapshot. Returns 0 or the error of CreateToolhelp32Snapshot.
    /// </summary>
    public static int SnapshotThreads(List<(uint Tid, uint Pid)> into)
    {
        nint snap = CreateToolhelp32Snapshot(4, 0); // TH32CS_SNAPTHREAD
        if (snap == -1)
        {
            return Marshal.GetLastPInvokeError();
        }
        try
        {
            byte* te = stackalloc byte[28];
            *(uint*)te = 28;
            for (bool ok = Thread32First(snap, te) != 0; ok; ok = Thread32Next(snap, te) != 0)
            {
                into.Add((*(uint*)(te + 8), *(uint*)(te + 12)));
            }
            return 0;
        }
        finally
        {
            CloseHandle(snap);
        }
    }

    /// <summary>Whether ntdll exports NtGetNextThread and kernel32 exports GetThreadId.</summary>
    public static bool HasNtGetNextThread =>
        NativeLibrary.TryLoad(Ntdll, out nint nt) && NativeLibrary.TryGetExport(nt, "NtGetNextThread", out _) &&
        NativeLibrary.TryLoad(Kernel32, out nint k) && NativeLibrary.TryGetExport(k, "GetThreadId", out _);

    /// <summary>NtGetNextThread on the current process. Returns the NTSTATUS.</summary>
    public static uint NtGetNextThread(nint prev, uint access, out nint next)
    {
        nint n = 0;
        uint st = NtGetNextThreadNative(CurrentProcess, prev, access, 0, 0, &n);
        next = n;
        return st;
    }

    /// <summary>TlsAlloc; returns TLS_OUT_OF_INDEXES on failure.</summary>
    public static uint TlsAlloc() => TlsAllocNative();

    /// <summary>TlsGetValue.</summary>
    public static nint TlsGetValue(uint slot) => TlsGetValueNative(slot);

    /// <summary>TlsSetValue.</summary>
    public static void TlsSetValue(uint slot, nint value) => TlsSetValueNative(slot, value);

    /// <summary>CreateJobObjectW without attributes or a name.</summary>
    public static int CreateJobObject(out nint job)
    {
        job = CreateJobObjectW(null, null);
        return job == 0 ? Marshal.GetLastPInvokeError() : 0;
    }

    /// <summary>AssignProcessToJobObject on the current process.</summary>
    public static int AssignCurrentProcess(nint job) => Err(AssignProcessToJobObject(job, CurrentProcess) != 0);

    /// <summary>SetInformationJobObject.</summary>
    public static int SetJobInformation(nint job, int cls, ReadOnlySpan<byte> info)
    {
        fixed (byte* p = info)
        {
            return Err(SetInformationJobObject(job, cls, p, (uint)info.Length) != 0);
        }
    }

    /// <summary>QueryInformationJobObject.</summary>
    public static int QueryJobInformation(nint job, int cls, Span<byte> info)
    {
        fixed (byte* p = info)
        {
            return Err(QueryInformationJobObject(job, cls, p, (uint)info.Length, null) != 0);
        }
    }

    /// <summary>IsProcessInJob for the current process.</summary>
    public static int IsCurrentProcessInJob(nint job, out bool inJob)
    {
        int b = 0;
        int err = Err(IsProcessInJob(CurrentProcess, job, &b) != 0);
        inJob = b != 0;
        return err;
    }

    /// <summary>Whether kernel32 exports SetProcessMitigationPolicy.</summary>
    public static bool HasSetProcessMitigationPolicy =>
        NativeLibrary.TryLoad(Kernel32, out nint k) && NativeLibrary.TryGetExport(k, "SetProcessMitigationPolicy", out _);

    /// <summary>SetProcessMitigationPolicy with a 32-bit flags structure.</summary>
    public static int SetMitigationPolicy(int policy, uint flags) =>
        Err(SetProcessMitigationPolicy(policy, &flags, 4) != 0);

    /// <summary>GetProcessMitigationPolicy of the current process with a 32-bit flags structure.</summary>
    public static int GetMitigationPolicy(int policy, out uint flags)
    {
        uint f = 0;
        int err = Err(GetProcessMitigationPolicy(CurrentProcess, policy, &f, 4) != 0);
        flags = f;
        return err;
    }

    /// <summary>BY_HANDLE_FILE_INFORMATION fields the lockdown reads.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct ByHandleFileInformation
    {
        public uint FileAttributes;
        public long CreationTime;
        public long LastAccessTime;
        public long LastWriteTime;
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
        byte* b = stackalloc byte[52];
        int err = Err(GetFileInformationByHandleNative(h, b) != 0);
        info = new ByHandleFileInformation
        {
            FileAttributes = *(uint*)b,
            CreationTime = *(long*)(b + 4),
            LastAccessTime = *(long*)(b + 12),
            LastWriteTime = *(long*)(b + 20),
            VolumeSerialNumber = *(uint*)(b + 28),
            FileSizeHigh = *(uint*)(b + 32),
            FileSizeLow = *(uint*)(b + 36),
            NumberOfLinks = *(uint*)(b + 40),
            FileIndexHigh = *(uint*)(b + 44),
            FileIndexLow = *(uint*)(b + 48),
        };
        return err;
    }

    /// <summary>GetFileInformationByHandleEx into info.</summary>
    public static int GetFileInformationByHandleEx(nint h, int cls, Span<byte> info)
    {
        fixed (byte* p = info)
        {
            return Err(GetFileInformationByHandleExNative(h, cls, p, (uint)info.Length) != 0);
        }
    }

    /// <summary>SetFileInformationByHandle from info.</summary>
    public static int SetFileInformationByHandle(nint h, int cls, ReadOnlySpan<byte> info)
    {
        fixed (byte* p = info)
        {
            return Err(SetFileInformationByHandleNative(h, cls, p, (uint)info.Length) != 0);
        }
    }

    /// <summary>GetFinalPathNameByHandleW, growing the buffer as needed.</summary>
    public static int GetFinalPathName(nint h, uint flags, out string path)
    {
        path = "";
        int size = 512;
        while (true)
        {
            char[] buf = new char[size];
            uint n;
            fixed (char* p = buf)
            {
                n = GetFinalPathNameByHandleW(h, p, (uint)buf.Length, flags);
            }
            if (n == 0)
            {
                return Marshal.GetLastPInvokeError();
            }
            if (n < buf.Length)
            {
                path = new string(buf, 0, (int)n);
                return 0;
            }
            size = (int)n + 1;
        }
    }

    /// <summary>OpenFileById with an extended 128-bit file id. Returns 0 or the error.</summary>
    public static int OpenFileById(nint volumeHint, ReadOnlySpan<byte> id128, uint access, uint share, uint flags, out nint handle)
    {
        byte* desc = stackalloc byte[24];
        *(uint*)desc = 24;
        *(uint*)(desc + 4) = 2; // ExtendedFileIdType
        id128.CopyTo(new Span<byte>(desc + 8, 16));
        handle = OpenFileByIdNative(volumeHint, desc, access, share, null, flags);
        return handle == -1 ? Marshal.GetLastPInvokeError() : 0;
    }

    /// <summary>
    /// NtCreateFile relative to dir with the UTF-16 name. Returns the
    /// NTSTATUS (0 on success).
    /// </summary>
    public static uint NtCreateFile(nint dir, string name, uint access, uint fileAttrs, uint share, uint disposition, uint options, out nint handle)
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
            byte* iosb = stackalloc byte[16];
            uint st = NtCreateFileNative(&h, access, oa, iosb, null, fileAttrs, share, disposition, options, null, 0);
            handle = h;
            return st;
        }
    }

    /// <summary>NtSetInformationFile with info. Returns the NTSTATUS.</summary>
    public static uint NtSetInformationFile(nint h, ReadOnlySpan<byte> info, int cls)
    {
        byte* iosb = stackalloc byte[16];
        fixed (byte* p = info)
        {
            return NtSetInformationFileNative(h, iosb, p, (uint)info.Length, cls);
        }
    }

    /// <summary>RtlNtStatusToDosError.</summary>
    public static int NtStatusToDosError(uint status) => (int)RtlNtStatusToDosError(status);

    /// <summary>WSAStartup(2.2); Go's syscall package runs it at init. Returns the error.</summary>
    public static int WsaStartup()
    {
        byte* wsa = stackalloc byte[512];
        return WSAStartup(0x0202, wsa);
    }

    /// <summary>
    /// WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, null, 0,
    /// WSA_FLAG_OVERLAPPED). Closes a socket it gets and reports whether it
    /// got one. Call WsaStartup first.
    /// </summary>
    public static bool TryCreateTcpSocket()
    {
        nint s = WSASocketW(2, 1, 6, null, 0, 1);
        if (s == -1)
        {
            return false;
        }
        closesocket(s);
        return true;
    }

    [LibraryImport(Kernel32)]
    private static partial uint GetCurrentProcessId();

    [LibraryImport(Kernel32)]
    private static partial uint GetCurrentThreadId();

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int CloseHandle(nint h);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial nint LocalFree(nint mem);

    [LibraryImport(Advapi32, SetLastError = true)]
    private static partial int OpenProcessToken(nint process, uint access, nint* token);

    [LibraryImport(Advapi32, SetLastError = true)]
    private static partial int GetTokenInformation(nint token, int cls, void* info, uint len, uint* retLen);

    [LibraryImport(Advapi32, SetLastError = true)]
    private static partial int SetTokenInformation(nint token, int cls, void* info, uint len);

    [LibraryImport(Advapi32, SetLastError = true)]
    private static partial int AdjustTokenPrivileges(nint token, int disableAll, void* newState, uint len, void* prev, uint* retLen);

    [LibraryImport(Advapi32)]
    private static partial uint SetEntriesInAclW(uint count, void* entries, nint oldAcl, nint* newAcl);

    [LibraryImport(Advapi32, SetLastError = true)]
    private static partial int DuplicateTokenEx(nint token, uint access, void* sa, int level, int type, nint* newToken);

    [LibraryImport(Advapi32, SetLastError = true)]
    private static partial int CreateRestrictedToken(nint token, uint flags, uint disableCount, void* disable, uint deletePrivCount, void* deletePrivs, uint restrictCount, void* restrict, nint* newToken);

    [LibraryImport(Advapi32, EntryPoint = "IsTokenRestricted")]
    private static partial int IsTokenRestrictedNative(nint token);

    [LibraryImport(Advapi32, EntryPoint = "SetThreadToken", SetLastError = true)]
    private static partial int SetThreadTokenNative(nint* thread, nint token);

    [LibraryImport(Advapi32, EntryPoint = "OpenThreadToken", SetLastError = true)]
    private static partial int OpenThreadTokenNative(nint thread, uint access, int openAsSelf, nint* token);

    [LibraryImport(Kernel32, EntryPoint = "OpenThread", SetLastError = true)]
    private static partial nint OpenThreadNative(uint access, int inherit, uint tid);

    [LibraryImport(Kernel32, EntryPoint = "GetThreadId")]
    private static partial uint GetThreadIdNative(nint thread);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial nint CreateToolhelp32Snapshot(uint flags, uint pid);

    [LibraryImport(Kernel32)]
    private static partial int Thread32First(nint snap, byte* entry);

    [LibraryImport(Kernel32)]
    private static partial int Thread32Next(nint snap, byte* entry);

    [LibraryImport(Ntdll, EntryPoint = "NtGetNextThread")]
    private static partial uint NtGetNextThreadNative(nint process, nint thread, uint access, uint attrs, uint flags, nint* next);

    [LibraryImport(Kernel32, EntryPoint = "TlsAlloc")]
    private static partial uint TlsAllocNative();

    [LibraryImport(Kernel32, EntryPoint = "TlsGetValue")]
    private static partial nint TlsGetValueNative(uint slot);

    [LibraryImport(Kernel32, EntryPoint = "TlsSetValue")]
    private static partial int TlsSetValueNative(uint slot, nint value);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial nint CreateJobObjectW(void* sa, char* name);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int AssignProcessToJobObject(nint job, nint process);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int SetInformationJobObject(nint job, int cls, void* info, uint len);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int QueryInformationJobObject(nint job, int cls, void* info, uint len, uint* retLen);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int IsProcessInJob(nint process, nint job, int* result);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int SetProcessMitigationPolicy(int policy, void* buf, nuint len);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int GetProcessMitigationPolicy(nint process, int policy, void* buf, nuint len);

    [LibraryImport(Kernel32, EntryPoint = "GetFileInformationByHandle", SetLastError = true)]
    private static partial int GetFileInformationByHandleNative(nint h, byte* info);

    [LibraryImport(Kernel32, EntryPoint = "GetFileInformationByHandleEx", SetLastError = true)]
    private static partial int GetFileInformationByHandleExNative(nint h, int cls, void* info, uint len);

    [LibraryImport(Kernel32, EntryPoint = "SetFileInformationByHandle", SetLastError = true)]
    private static partial int SetFileInformationByHandleNative(nint h, int cls, void* info, uint len);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial uint GetFinalPathNameByHandleW(nint h, char* buf, uint len, uint flags);

    [LibraryImport(Kernel32, EntryPoint = "OpenFileById", SetLastError = true)]
    private static partial nint OpenFileByIdNative(nint hint, byte* desc, uint access, uint share, void* sa, uint flags);

    [LibraryImport(Ntdll, EntryPoint = "NtCreateFile")]
    private static partial uint NtCreateFileNative(nint* handle, uint access, byte* attrs, byte* iosb, long* allocSize, uint fileAttrs, uint share, uint disposition, uint options, void* ea, uint eaLen);

    [LibraryImport(Ntdll, EntryPoint = "NtSetInformationFile")]
    private static partial uint NtSetInformationFileNative(nint h, byte* iosb, void* info, uint len, int cls);

    [LibraryImport(Ntdll)]
    private static partial uint RtlNtStatusToDosError(uint status);

    [LibraryImport(Ws2_32)]
    private static partial int WSAStartup(ushort version, byte* data);

    [LibraryImport(Ws2_32, SetLastError = true)]
    private static partial nint WSASocketW(int af, int type, int protocol, void* info, uint group, uint flags);

    [LibraryImport(Ws2_32)]
    private static partial int closesocket(nint s);
}
