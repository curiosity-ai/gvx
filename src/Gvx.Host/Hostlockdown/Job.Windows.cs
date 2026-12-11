// Port of pkg/hostlockdown/job_windows.go and probe_windows.go.

using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.Versioning;
using Gvx.Interop;
using static Gvx.Hostlockdown.Hostlockdown;

namespace Gvx.Hostlockdown;

internal static partial class WinLockdown
{
    // JOBOBJECT_EXTENDED_LIMIT_INFORMATION on 64-bit Windows: LimitFlags at
    // 16 and ActiveProcessLimit at 40 of the basic limits, 144 bytes in all.
    private const int ExtendedLimitSize = 144;

    /// <summary>
    /// Creates an anonymous job, assigns the current process, limits the job
    /// to one active process, and isolates USER handles and the clipboard.
    /// The caller keeps the handle open for the process lifetime.
    /// </summary>
    private static nint CreateContainmentJob(long cpuQuotaMillis)
    {
        int err = Win32Lockdown.CreateJobObject(out nint job);
        if (err != 0)
        {
            throw new LockdownException($"hostlockdown: CreateJobObject: {WinErrText(err)}");
        }
        try
        {
            err = Win32Lockdown.AssignCurrentProcess(job);
            if (err != 0)
            {
                throw new LockdownException($"hostlockdown: AssignProcessToJobObject: {WinErrText(err)}");
            }
            Span<byte> limits = stackalloc byte[ExtendedLimitSize];
            limits.Clear();
            BinaryPrimitives.WriteUInt32LittleEndian(limits[16..], JobLimitFlags);
            BinaryPrimitives.WriteUInt32LittleEndian(limits[40..], 1);
            err = Win32Lockdown.SetJobInformation(job, JobObjectExtendedLimitInformation, limits);
            if (err != 0)
            {
                throw new LockdownException($"hostlockdown: SetInformationJobObject(ExtendedLimit): {WinErrText(err)}");
            }

            if (cpuQuotaMillis > 0)
            {
                uint rate = JobCPURate(cpuQuotaMillis, Environment.ProcessorCount);
                uint flags = JobCPURateControlEnable | JobCPURateControlHardCap;
                Span<byte> info = stackalloc byte[8];
                BinaryPrimitives.WriteUInt32LittleEndian(info, flags);
                BinaryPrimitives.WriteUInt32LittleEndian(info[4..], rate);
                err = Win32Lockdown.SetJobInformation(job, JobObjectCPURateControlInformation, info);
                if (err != 0)
                {
                    throw new LockdownException($"hostlockdown: SetInformationJobObject(CpuRateControl): {WinErrText(err)}");
                }
                Span<byte> got = stackalloc byte[8];
                err = Win32Lockdown.QueryJobInformation(job, JobObjectCPURateControlInformation, got);
                if (err != 0)
                {
                    throw new LockdownException($"hostlockdown: QueryInformationJobObject(CpuRateControl): {WinErrText(err)}");
                }
                uint gotFlags = BinaryPrimitives.ReadUInt32LittleEndian(got);
                uint gotRate = BinaryPrimitives.ReadUInt32LittleEndian(got[4..]);
                if ((gotFlags & flags) != flags || gotRate != rate)
                {
                    throw new LockdownException(string.Create(CultureInfo.InvariantCulture,
                        $"hostlockdown: the job CPU cap reads back as {{ControlFlags:{gotFlags} CPURate:{gotRate}}}, want {{ControlFlags:{flags} CPURate:{rate}}}"));
                }
            }

            Span<byte> ui = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(ui, JobUILimits);
            err = Win32Lockdown.SetJobInformation(job, JobObjectBasicUIRestrictions, ui);
            if (err != 0)
            {
                throw new LockdownException($"hostlockdown: SetInformationJobObject(BasicUIRestrictions): {WinErrText(err)}");
            }
            VerifyContainmentJob(job);
            return job;
        }
        catch
        {
            Win32Lockdown.Close(job);
            throw;
        }
    }

    /// <summary>Reads the limits back and confirms that the current process belongs to the job.</summary>
    private static void VerifyContainmentJob(nint job)
    {
        int err = Win32Lockdown.IsCurrentProcessInJob(job, out bool inJob);
        if (err != 0)
        {
            throw new LockdownException($"hostlockdown: IsProcessInJob: {WinErrText(err)}");
        }
        if (!inJob)
        {
            throw new LockdownException("hostlockdown: current process is not in the containment job");
        }
        Span<byte> limits = stackalloc byte[ExtendedLimitSize];
        err = Win32Lockdown.QueryJobInformation(job, JobObjectExtendedLimitInformation, limits);
        if (err != 0)
        {
            throw new LockdownException($"hostlockdown: QueryInformationJobObject(ExtendedLimit): {WinErrText(err)}");
        }
        uint flags = BinaryPrimitives.ReadUInt32LittleEndian(limits[16..]);
        uint active = BinaryPrimitives.ReadUInt32LittleEndian(limits[40..]);
        if ((flags & JobLimitFlags) != JobLimitFlags || active != 1)
        {
            throw new LockdownException(string.Create(CultureInfo.InvariantCulture,
                $"hostlockdown: job limits read back as flags {GoText.Hx(flags)}, active process limit {active}"));
        }
        Span<byte> ui = stackalloc byte[4];
        err = Win32Lockdown.QueryJobInformation(job, JobObjectBasicUIRestrictions, ui);
        if (err != 0)
        {
            throw new LockdownException($"hostlockdown: QueryInformationJobObject(BasicUIRestrictions): {WinErrText(err)}");
        }
        uint uiClass = BinaryPrimitives.ReadUInt32LittleEndian(ui);
        if ((uiClass & JobUILimits) != JobUILimits)
        {
            throw new LockdownException($"hostlockdown: job UI limits read back as {GoText.Hx(uiClass)}");
        }
    }

    /// <summary>Disallows win32k system calls and reads the policy back.</summary>
    private static void DisableWin32kSystemCalls()
    {
        if (!Win32Lockdown.HasSetProcessMitigationPolicy)
        {
            throw new LockdownException("hostlockdown: SetProcessMitigationPolicy is unavailable: The specified procedure could not be found.");
        }
        int err = Win32Lockdown.SetMitigationPolicy(ProcessSystemCallDisablePolicy, DisallowWin32kSystemCalls);
        if (err != 0)
        {
            throw new LockdownException($"hostlockdown: SetProcessMitigationPolicy(ProcessSystemCallDisablePolicy): {WinErrText(err)}");
        }
        err = Win32Lockdown.GetMitigationPolicy(ProcessSystemCallDisablePolicy, out uint got);
        if (err != 0)
        {
            throw new LockdownException($"hostlockdown: GetProcessMitigationPolicy(ProcessSystemCallDisablePolicy): {WinErrText(err)}");
        }
        if ((got & DisallowWin32kSystemCalls) == 0)
        {
            throw new LockdownException($"hostlockdown: win32k system call policy reads back as {GoText.Hx(got)}");
        }
    }

    /// <summary>
    /// Runs fn on a scratch thread that impersonates token. The thread exits
    /// when fn returns, which drops the impersonation.
    /// </summary>
    private static void RunOnRestrictedThread(nint token, string threadDesc, Action fn)
    {
        Exception? failure = null;
        var t = new Thread(() =>
        {
            int err = Win32Lockdown.SetThreadToken(0, token);
            if (err != 0)
            {
                failure = new LockdownException($"hostlockdown: SetThreadToken on {threadDesc}: {WinErrText(err)}");
                return;
            }
            try
            {
                fn();
            }
            catch (Exception e)
            {
                failure = e;
            }
        });
        t.Start();
        t.Join();
        if (failure is not null)
        {
            throw failure;
        }
    }

    /// <summary>
    /// Binds the restricted token to a scratch thread and opens host paths
    /// that no mount covers; each existing one must answer ERROR_ACCESS_DENIED.
    /// </summary>
    private static void ProbeRestrictedOpenBlocked(nint token, List<string> mountsReal) =>
        RunOnRestrictedThread(token, "probe thread", () => OpenUnlistedPaths(UnlistedProbeTargets(mountsReal, Environment.GetEnvironmentVariable)));

    private static void OpenUnlistedPaths(List<string> paths)
    {
        const int errorFileNotFound = 2, errorPathNotFound = 3, errorAccessDenied = 5;
        const uint openExisting = 3, fileFlagBackupSemantics = 0x02000000;
        int denied = 0;
        foreach (string p in paths)
        {
            int err = Win32.CreateFile(p, GenericRead, FileShareAll, openExisting, fileFlagBackupSemantics, out nint h);
            switch (err)
            {
                case 0:
                    Win32.Close(h);
                    throw new LockdownException($"hostlockdown: restricted token opened unlisted path {GoText.Quote(p)}");
                case errorAccessDenied:
                    denied++;
                    break;
                case errorFileNotFound or errorPathNotFound:
                    break;
                default:
                    throw new LockdownException($"hostlockdown: open probe of {GoText.Quote(p)} failed for an unrelated reason: {WinErrText(err)}");
            }
        }
        if (denied == 0)
        {
            throw new LockdownException("hostlockdown: no probe path exists to verify the restricted token");
        }
    }

    /// <summary>Verifies on a restricted scratch thread that creating a TCP socket with WSASocket fails.</summary>
    private static void ProbeRestrictedSocketBlocked(nint token) =>
        RunOnRestrictedThread(token, "socket probe thread", () =>
        {
            if (Win32Lockdown.TryCreateTcpSocket())
            {
                throw new LockdownException("hostlockdown: restricted token created a TCP socket");
            }
        });
}
