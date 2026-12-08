// Port of pkg/sentry/platform/systrap/nt_windows.go: the constants of the
// Windows engine, the debug record parse, and the wrappers of the NT and
// Win32 calls that return Go-style errors as exceptions with Go's text.
// The calls themselves live in Gvx.Interop.Nt.

using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.Versioning;
using Gvx.Interop;

namespace Gvx.Sentry.Platform.Systrap.Windows;

/// <summary>An error that wraps other errors, as Go's %w does (Go: fmt.Errorf with %w).</summary>
public class WinWrapError(string message, params Exception[] wrapped) : Exception(message, wrapped.Length > 0 ? wrapped[0] : null)
{
    /// <summary>The wrapped errors.</summary>
    public Exception[] Wrapped { get; } = wrapped;
}

/// <summary>A failed Win32 call: the error code and Go's syscall.Errno text.</summary>
public sealed class Win32Error(int code) : Exception(Win32Text(code))
{
    /// <summary>The Win32 error code.</summary>
    public int Code { get; } = code;

    private static string Win32Text(int code) =>
        OperatingSystem.IsWindows() ? Win32.ErrorText((uint)code) : "winapi error #" + code.ToString(CultureInfo.InvariantCulture);
}

/// <summary>A failed NT call (Go: ntError).</summary>
public sealed class NtError(string op, uint status) : Exception(Text(op, status))
{
    /// <summary>The call name.</summary>
    public string Op { get; } = op;

    /// <summary>The NTSTATUS.</summary>
    public uint Status { get; } = status;

    private static string Text(string op, uint status) =>
        $"{op}: {(OperatingSystem.IsWindows() ? Nt.StatusText(status) : "NTSTATUS 0x" + status.ToString("x8", CultureInfo.InvariantCulture))} (status {WinNt.Hex(status)})";
}

/// <summary>Error helpers of the Windows engine (Go: errors.Is, errors.As, and fmt.Errorf).</summary>
public static class WinErrors
{
    /// <summary>Reports whether target is e or an error that e wraps (Go: errors.Is).</summary>
    public static bool Is(Exception? e, Exception target)
    {
        while (e is not null)
        {
            if (ReferenceEquals(e, target))
            {
                return true;
            }
            if (e is WinWrapError w)
            {
                foreach (Exception x in w.Wrapped)
                {
                    if (Is(x, target))
                    {
                        return true;
                    }
                }
                return false;
            }
            if (e is AggregateException a)
            {
                foreach (Exception x in a.InnerExceptions)
                {
                    if (Is(x, target))
                    {
                        return true;
                    }
                }
                return false;
            }
            e = e.InnerException;
        }
        return false;
    }

    /// <summary>The first error of type T in the chain of e (Go: errors.As).</summary>
    public static T? As<T>(Exception? e)
        where T : Exception
    {
        while (e is not null)
        {
            if (e is T t)
            {
                return t;
            }
            if (e is WinWrapError w)
            {
                foreach (Exception x in w.Wrapped)
                {
                    if (As<T>(x) is { } f)
                    {
                        return f;
                    }
                }
                return null;
            }
            e = e.InnerException;
        }
        return null;
    }

    /// <summary>Returns "msg: inner" wrapping inner (Go: fmt.Errorf("msg: %w", inner)).</summary>
    public static Exception Wrap(string msg, Exception inner) => new WinWrapError(msg + ": " + inner.Message, inner);

    /// <summary>Joins errors as Go's errors.Join does, or returns null.</summary>
    public static Exception? Join(List<Exception?> errs)
    {
        var list = errs.Where(e => e is not null).Select(e => e!).ToArray();
        return list.Length == 0 ? null : new WinWrapError(string.Join("\n", list.Select(e => e.Message)), list);
    }
}

/// <summary>The parsed part of a DBGUI_WAIT_STATE_CHANGE record (Go: debugEvent).</summary>
public struct DebugEvent
{
    public uint State;
    public uint PID;
    public uint TID;

    /// <summary>The exception code of an exception state.</summary>
    public uint Code;

    /// <summary>ExceptionAddress.</summary>
    public ulong Addr;

    /// <summary>The first three ExceptionInformation words.</summary>
    public ulong Info0;
    public ulong Info1;
    public ulong Info2;

    /// <summary>The FirstChance word.</summary>
    public uint FirstChance;
}

/// <summary>The constants and calls of the Windows engine (Go: nt_windows.go).</summary>
public static class WinNt
{
    public const uint MemReserve = 0x2000;
    public const uint MemRelease = 0x8000;
    public const uint MemCommit = 0x1000;
    public const uint MemReservePlaceholder = 0x00040000;
    public const uint MemReplacePlaceholder = 0x00004000;
    public const uint MemPreservePlaceholder = 0x00000002;
    public const uint MemCoalescePlaceholders = 0x00000001;

    public const uint PageNoAccess = 0x01;
    public const uint PageReadOnly = 0x02;
    public const uint PageReadWrite = 0x04;
    public const uint PageExecuteRead = 0x20;
    public const uint PageExecuteReadWrite = 0x40;

    public const uint DebugKillOnClose = 0x1;
    public const uint DebugAllAccess = 0x1F000F;
    public const uint DbgContinue = 0x00010002;
    public const uint DbgNotHandled = 0x80010001;
    public const uint StatusTimeout = 0x00000102;
    public const uint StatusAlerted = 0x00000101;
    public const uint StatusUserAPC = 0x000000C0;
    public const uint StatusBreakpoint = 0x80000003;
    public const uint StatusSingleStep = 0x80000004;
    public const uint StatusAccessViol = 0xC0000005;
    public const uint StatusIllegalInsn = 0xC000001D;
    public const uint StatusPrivInsn = 0xC0000096;
    public const uint StatusIntDivZero = 0xC0000094;
    public const uint StatusFltDivZero = 0xC000008E;
    public const uint StatusFltInvalid = 0xC0000090;
    public const uint StatusFltOverflow = 0xC0000091;
    public const uint StatusFltUnderflow = 0xC0000093;
    public const uint StatusFltInexact = 0xC000008F;
    public const uint StatusFltDenormal = 0xC000008D;
    public const uint StatusFltStack = 0xC0000092;
    public const uint StatusIntOverflow = 0xC0000095;
    public const uint StatusInPageError = 0xC0000006;
    public const uint StatusDatatypeMis = 0x80000002;
    public const uint StatusGuardPage = 0x80000001;
    public const uint StatusStackOverflw = 0xC00000FD;
    public const uint StatusThreadIsTerminating = 0xC000004B;
    public const uint StatusProcessIsTerminating = 0xC000010A;

    public const uint ThreadAllAccess = 0x1FFFFF;
    public const uint ThreadCreateSuspend = 0x00000001;
    public const uint ThreadSkipAttach = 0x00000002;
    public const uint ThreadSkipLoaderInit = 0x00000020;
    public const uint ThreadAlert = 0x0004;

    public const uint DbgStateIdle = 0;
    public const uint DbgStateCreateThread = 2;
    public const uint DbgStateCreateProc = 3;
    public const uint DbgStateExitThread = 4;
    public const uint DbgStateExitProc = 5;
    public const uint DbgStateException = 6;
    public const uint DbgStateBreakpoint = 7;
    public const uint DbgStateSingleStep = 8;
    public const uint DbgStateLoadDll = 9;
    public const uint DbgStateUnloadDll = 10;

    /// <summary>The size of a debug record buffer.</summary>
    public const int DebugRecordSize = 1024;

    public const uint WaitObject0 = 0;

    /// <summary>Go's %#x of an unsigned value.</summary>
    public static string Hex(ulong v) => "0x" + v.ToString("x", CultureInfo.InvariantCulture);

    /// <summary>Parses a DBGUI_WAIT_STATE_CHANGE record (Go: parseDebugEvent).</summary>
    public static DebugEvent ParseDebugEvent(ReadOnlySpan<byte> b)
    {
        var ev = new DebugEvent
        {
            State = BinaryPrimitives.ReadUInt32LittleEndian(b),
            PID = (uint)BinaryPrimitives.ReadUInt64LittleEndian(b[8..]),
            TID = (uint)BinaryPrimitives.ReadUInt64LittleEndian(b[16..]),
        };
        if (ev.State >= DbgStateException && ev.State <= DbgStateSingleStep)
        {
            ev.Code = BinaryPrimitives.ReadUInt32LittleEndian(b[24..]);
            ev.Addr = BinaryPrimitives.ReadUInt64LittleEndian(b[40..]);
            ev.Info0 = BinaryPrimitives.ReadUInt64LittleEndian(b[56..]);
            ev.Info1 = BinaryPrimitives.ReadUInt64LittleEndian(b[64..]);
            ev.Info2 = BinaryPrimitives.ReadUInt64LittleEndian(b[72..]);
            ev.FirstChance = BinaryPrimitives.ReadUInt32LittleEndian(b[176..]);
        }
        return ev;
    }

    /// <summary>Returns null for a success or informational status (Go: ntCheck).</summary>
    public static NtError? Check(string op, uint status) => (status & 0x80000000) == 0 ? null : new NtError(op, status);

    /// <summary>Throws the NtError of a failed status.</summary>
    public static void Must(string op, uint status)
    {
        if (Check(op, status) is { } e)
        {
            throw e;
        }
    }

    [SupportedOSPlatform("windows")]
    public static nint CreateDebugObject()
    {
        Must("NtCreateDebugObject", Nt.CreateDebugObject(out nint h));
        return h;
    }

    [SupportedOSPlatform("windows")]
    public static void DebugActiveProcess(nint proc, nint dbg) => Must("NtDebugActiveProcess", Nt.DebugActiveProcess(proc, dbg));

    /// <summary>Waits up to timeoutNs for one event; false on a timeout or an alert (Go: ntWaitForDebugEvent).</summary>
    [SupportedOSPlatform("windows")]
    public static bool WaitForDebugEvent(nint dbg, long timeoutNs, Span<byte> buf)
    {
        uint st = Nt.WaitForDebugEvent(dbg, timeoutNs / 100, buf);
        switch (st)
        {
            case 0:
                return true;
            case StatusTimeout or StatusAlerted or StatusUserAPC:
                return false;
        }
        Must("NtWaitForDebugEvent", st);
        return false;
    }

    [SupportedOSPlatform("windows")]
    public static void AlertThread(nint h) => Must("NtAlertThread", Nt.AlertThread(h));

    [SupportedOSPlatform("windows")]
    public static NtError? DebugContinue(nint dbg, uint pid, uint tid, uint status) =>
        Check("NtDebugContinue", Nt.DebugContinue(dbg, pid, tid, status));

    /// <summary>Creates a thread in proc without loader initialization (Go: ntCreateThreadEx).</summary>
    [SupportedOSPlatform("windows")]
    public static nint CreateThreadEx(nint proc, nint start, bool suspended)
    {
        uint flags = ThreadSkipAttach | ThreadSkipLoaderInit;
        if (suspended)
        {
            flags |= ThreadCreateSuspend;
        }
        Must("NtCreateThreadEx", Nt.CreateThreadEx(proc, start, flags, out nint h));
        return h;
    }

    [SupportedOSPlatform("windows")]
    public static NtError? SuspendThread(nint h) => Check("NtSuspendThread", Nt.SuspendThread(h));

    [SupportedOSPlatform("windows")]
    public static NtError? ResumeThread(nint h) => Check("NtResumeThread", Nt.ResumeThread(h));

    [SupportedOSPlatform("windows")]
    public static NtError? TerminateThread(nint h) => Check("NtTerminateThread", Nt.TerminateThread(h));

    [SupportedOSPlatform("windows")]
    public static NtError? TerminateProcess(nint h) => Check("NtTerminateProcess", Nt.TerminateProcess(h));

    [SupportedOSPlatform("windows")]
    public static uint GetThreadID(nint h)
    {
        uint id = Nt.GetThreadId(h, out int err);
        if (id == 0)
        {
            throw WinErrors.Wrap("GetThreadId", new Win32Error(err));
        }
        return id;
    }

    /// <summary>The address of ntdll!DbgBreakPoint (Go: dbgBreakPointAddr).</summary>
    [SupportedOSPlatform("windows")]
    public static nint DbgBreakPointAddr()
    {
        nint a = Nt.NtdllExport("DbgBreakPoint");
        if (a == 0)
        {
            throw new Exception("Failed to find DbgBreakPoint procedure in ntdll.dll: The specified procedure could not be found.");
        }
        return a;
    }

    /// <summary>Reserves [addr, addr+size) in proc as one placeholder (Go: virtualAllocPlaceholder).</summary>
    [SupportedOSPlatform("windows")]
    public static void VirtualAllocPlaceholder(nint proc, ulong addr, ulong size)
    {
        int err = Nt.VirtualAllocPlaceholder(proc, addr, size, out ulong got);
        if (err != 0)
        {
            throw WinErrors.Wrap($"VirtualAlloc2(placeholder {Hex(addr)}+{Hex(size)})", new Win32Error(err));
        }
        if (got != addr)
        {
            throw new Exception($"VirtualAlloc2(placeholder {Hex(addr)}+{Hex(size)}) returned {Hex(got)}");
        }
    }

    /// <summary>Makes [addr, addr+size) its own placeholder (Go: splitPlaceholder).</summary>
    [SupportedOSPlatform("windows")]
    public static void SplitPlaceholder(nint proc, ulong addr, ulong size)
    {
        int err = Nt.VirtualFreeEx(proc, addr, size, MemRelease | MemPreservePlaceholder);
        if (err != 0)
        {
            throw WinErrors.Wrap($"VirtualFreeEx(split {Hex(addr)}+{Hex(size)})", new Win32Error(err));
        }
    }

    /// <summary>Merges the adjacent placeholders that tile the range (Go: coalescePlaceholders).</summary>
    [SupportedOSPlatform("windows")]
    public static void CoalescePlaceholders(nint proc, ulong addr, ulong size)
    {
        int err = Nt.VirtualFreeEx(proc, addr, size, MemRelease | MemCoalescePlaceholders);
        if (err != 0)
        {
            throw WinErrors.Wrap($"VirtualFreeEx(coalesce {Hex(addr)}+{Hex(size)})", new Win32Error(err));
        }
    }

    /// <summary>Replaces the placeholder with a view of section at offset (Go: mapViewIntoPlaceholder).</summary>
    [SupportedOSPlatform("windows")]
    public static void MapViewIntoPlaceholder(nint section, nint proc, ulong addr, ulong size, ulong offset, uint prot)
    {
        int err = Nt.MapViewOfFile3(section, proc, addr, offset, size, MemReplacePlaceholder, prot);
        if (err != 0)
        {
            throw WinErrors.Wrap($"MapViewOfFile3({Hex(addr)}+{Hex(size)}, offset {Hex(offset)})", new Win32Error(err));
        }
    }

    /// <summary>Turns the whole view at addr into a placeholder (Go: unmapViewToPlaceholder).</summary>
    [SupportedOSPlatform("windows")]
    public static void UnmapViewToPlaceholder(nint proc, ulong addr)
    {
        int err = Nt.UnmapViewOfFile2(proc, addr, MemPreservePlaceholder);
        if (err != 0)
        {
            throw WinErrors.Wrap($"UnmapViewOfFile2({Hex(addr)})", new Win32Error(err));
        }
    }

    [SupportedOSPlatform("windows")]
    public static void FlushInstructionCache(nint proc, ulong addr, ulong size)
    {
        int err = Nt.FlushInstructionCache(proc, addr, size);
        if (err != 0)
        {
            throw WinErrors.Wrap($"FlushInstructionCache({Hex(addr)}+{Hex(size)})", new Win32Error(err));
        }
    }

    /// <summary>NtCreateEvent of an auto-reset event (Go: ntCreateAutoResetEvent).</summary>
    [SupportedOSPlatform("windows")]
    public static nint CreateAutoResetEvent()
    {
        Must("NtCreateEvent", Nt.CreateAutoResetEvent(out nint h));
        return h;
    }

    /// <summary>The TEB address of a thread (Go: threadTEB).</summary>
    [SupportedOSPlatform("windows")]
    public static ulong ThreadTEB(nint h)
    {
        Must("NtQueryInformationThread", Nt.ThreadTeb(h, out ulong teb));
        return teb;
    }

    /// <summary>WaitForSingleObject; throws on WAIT_FAILED.</summary>
    [SupportedOSPlatform("windows")]
    public static uint Wait(nint h, uint ms)
    {
        uint r = Nt.WaitForSingleObject(h, ms, out int err);
        if (r == 0xFFFFFFFF)
        {
            throw new Win32Error(err);
        }
        return r;
    }
}
