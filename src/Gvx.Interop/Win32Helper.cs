// kernel32 and advapi32 calls of the Windows helper processes of pkg/gvx
// (helper_proc_windows.go): CreateProcessAsUserW with a restricted token,
// AssignProcessToJobObject, ResumeThread, TerminateJobObject, and the Low
// integrity label of the token (ConvertStringSidToSidW, SetTokenInformation,
// LocalFree).
//
// Why unsafe: the calls take pointers to locals, to a pinned environment
// block, and to a SID that LocalFree releases.

using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Gvx.Interop;

/// <summary>Process, job, and token calls of the Windows helper processes.</summary>
[SupportedOSPlatform("windows")]
public static unsafe partial class Win32Helper
{
    private const string Kernel32 = "kernel32";
    private const string Advapi32 = "advapi32";
    private const int TokenIntegrityLevel = 25;
    private const uint SeGroupIntegrity = 0x20;

    private static int Err(bool ok) => ok ? 0 : Marshal.GetLastPInvokeError();

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public nint Process;
        public nint Thread;
        public uint ProcessId;
        public uint ThreadId;
    }

    /// <summary>
    /// CreateProcessAsUserW with an empty STARTUPINFOW, no inherited handles,
    /// and env as a UTF-16 environment block (null inherits). dir may be null.
    /// Returns 0 or the Win32 error code.
    /// </summary>
    public static int CreateProcessAsUser(nint token, string app, string cmdLine, char[]? env, string? dir, uint flags, out nint process, out nint thread, out uint pid)
    {
        // STARTUPINFOW is 104 bytes on 64-bit Windows; cb is its first field.
        byte* si = stackalloc byte[104];
        new Span<byte>(si, 104).Clear();
        *(uint*)si = 104;
        char[] cmd = (cmdLine + "\0").ToCharArray();
        var pi = default(ProcessInformation);
        int err;
        fixed (char* a = app)
        fixed (char* c = cmd)
        fixed (char* e = env)
        fixed (char* d = dir)
        {
            err = Err(CreateProcessAsUserW(token, a, c, null, null, 0, flags, e, d, si, &pi) != 0);
        }
        process = pi.Process;
        thread = pi.Thread;
        pid = pi.ProcessId;
        return err;
    }

    /// <summary>AssignProcessToJobObject. Returns 0 or the Win32 error code.</summary>
    public static int AssignProcess(nint job, nint process) => Err(AssignProcessToJobObject(job, process) != 0);

    /// <summary>ResumeThread. Returns 0 or the Win32 error code.</summary>
    public static int Resume(nint thread) => ResumeThreadNative(thread) == 0xFFFFFFFF ? Marshal.GetLastPInvokeError() : 0;

    /// <summary>TerminateJobObject. Returns 0 or the Win32 error code.</summary>
    public static int TerminateJob(nint job, uint code) => Err(TerminateJobObject(job, code) != 0);

    /// <summary>
    /// Sets the mandatory label of token to the SID sddl with
    /// SE_GROUP_INTEGRITY. Returns 0 or the Win32 error code.
    /// </summary>
    public static int SetIntegrityLevel(nint token, string sddl)
    {
        void* sid;
        fixed (char* s = sddl)
        {
            if (ConvertStringSidToSidW(s, &sid) == 0)
            {
                return Marshal.GetLastPInvokeError();
            }
        }
        try
        {
            // TOKEN_MANDATORY_LABEL: a SID_AND_ATTRIBUTES (pointer, attributes).
            nint* tml = stackalloc nint[2];
            tml[0] = (nint)sid;
            tml[1] = (nint)SeGroupIntegrity;
            uint len = (uint)(2 * sizeof(nint)) + GetLengthSid(sid);
            return Err(SetTokenInformation(token, TokenIntegrityLevel, tml, len) != 0);
        }
        finally
        {
            LocalFree(sid);
        }
    }

    [LibraryImport(Advapi32, SetLastError = true)]
    private static partial int CreateProcessAsUserW(nint token, char* app, char* cmd, void* pa, void* ta, int inherit, uint flags, char* env, char* dir, byte* si, ProcessInformation* pi);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int AssignProcessToJobObject(nint job, nint process);

    [LibraryImport(Kernel32, EntryPoint = "ResumeThread", SetLastError = true)]
    private static partial uint ResumeThreadNative(nint thread);

    [LibraryImport(Kernel32, SetLastError = true)]
    private static partial int TerminateJobObject(nint job, uint code);

    [LibraryImport(Advapi32, SetLastError = true)]
    private static partial int ConvertStringSidToSidW(char* sid, void** outSid);

    [LibraryImport(Advapi32)]
    private static partial uint GetLengthSid(void* sid);

    [LibraryImport(Advapi32, SetLastError = true)]
    private static partial int SetTokenInformation(nint token, int cls, void* info, uint len);

    [LibraryImport(Kernel32)]
    private static partial void* LocalFree(void* mem);
}
