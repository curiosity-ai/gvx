// Compares the Windows systrap engine's NT wrappers with Go on the same host.
// The data comes from the systrapwin step of oracle/hostgolden, which runs
// oracle/systrapwinhostshadow/emit.go next to the Go engine's nt_windows.go.
// This test builds the same lines through WinNt, Nt, and WorkingSet.

using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Gvx.Interop;
using Gvx.Sentry.Platform.Systrap;
using Gvx.Sentry.Platform.Systrap.Windows;

namespace Gvx.Tests;

[Trait("Category", HostGolden.Category)]
public sealed class SystrapWinHostGoldenTests
{
    private const ulong Block = 0x10000;

    private static string X(ulong v) => v.ToString("x", CultureInfo.InvariantCulture);

    private static string T(bool b) => b ? "true" : "false";

    [Fact]
    public void SystrapWinMatchesHostGo()
    {
        string[] golden = HostGolden.Lines("systrapwin");
        if (!OperatingSystem.IsWindows())
        {
            Assert.Empty(golden);
            Assert.Skip("the systrap NT wrappers exist only on Windows");
        }
        List<string> got = OperatingSystem.IsWindows() ? Emit() : [];
        for (int i = 0; i < Math.Min(golden.Length, got.Count); i++)
        {
            Assert.Equal(golden[i], got[i]);
        }
        Assert.Equal(golden.Length, got.Count);
    }

    [SupportedOSPlatform("windows")]
    private static List<string> Emit()
    {
        var got = new List<string>();
        Views(got);
        Context(got);
        WorkingSetBits(got);
        Nt.FlushProcessWriteBuffers();
        got.Add($"flushwb {T(Nt.Kernel32Export("FlushProcessWriteBuffers") != 0)}");
        foreach (uint st in new uint[] { 0xC0000005, 0xC0000008, 0xC000000D, 0x80000003, 0xC0000022, 0xC0000018, 0xDEAD0001 })
        {
            got.Add($"nterr {GoText.Quote(new NtError("NtTest", st).Message)}");
        }
        got.Add($"ntcheck {T(WinNt.Check("x", 0) is null)} {T(WinNt.Check("x", 0x103) is null)} {T(WinNt.Check("x", 0x80000003) is null)}");
        return got;
    }

    [SupportedOSPlatform("windows")]
    private static void Query(List<string> got, string tag, ulong b)
    {
        nint cur = Nt.CurrentProcess();
        for (ulong off = 0; off < 4 * Block; off += Block)
        {
            Assert.Equal(0, Nt.VirtualQueryEx(cur, b + off, out Nt.MemoryBasicInformation m));
            string Rel(ulong a) => a == 0 ? "-" : X(a - b);
            got.Add($"query {tag} {X(off)} {Rel(m.BaseAddress)} {Rel(m.AllocationBase)} {X(m.RegionSize)} {X(m.State)} {X(m.Protect)} {X(m.Type)} {X(m.AllocationProtect)}");
        }
    }

    [SupportedOSPlatform("windows")]
    private static void Views(List<string> got)
    {
        nint cur = Nt.CurrentProcess();
        const ulong size = 4 * Block;
        Assert.Equal(0, Nt.VirtualAllocEx(cur, 0, size, 0x2000, 0x01, out ulong b));
        Assert.Equal(0, Nt.VirtualFreeEx(cur, b, 0, 0x8000));
        WinNt.VirtualAllocPlaceholder(cur, b, size);
        Query(got, "placeholder", b);
        WinNt.SplitPlaceholder(cur, b + Block, Block);
        WinNt.SplitPlaceholder(cur, b + (2 * Block), Block);
        Query(got, "split", b);
        Assert.Equal(0, Win32.CreateFileMapping(Win32.InvalidHandle, 0x40 | 0x8000000, size, out nint sec));
        try
        {
            WinNt.MapViewIntoPlaceholder(sec, cur, b + Block, Block, 2 * Block, 0x04);
            WinNt.MapViewIntoPlaceholder(sec, cur, b + (2 * Block), Block, 2 * Block, 0x20);
            Query(got, "mapped", b);
            Assert.Equal(0, Win32.MapViewOfFile(sec, 0x2 | 0x4, 0, (nuint)size, out nint local));
            Span<byte> all = HostMemory.Span(local, (int)size);
            Span<byte> rw = HostMemory.Span((nint)(b + Block), (int)Block);
            Span<byte> rx = HostMemory.Span((nint)(b + (2 * Block)), (int)Block);
            rw[5] = 0xab;
            all[(int)(2 * Block) + 6] = 0xcd;
            got.Add($"alias {X(all[(int)(2 * Block) + 5])} {X(rx[5])} {X(rw[6])} {X(rx[6])}");
            Assert.Equal(0, Win32.UnmapViewOfFile(local));
            string ic = "<nil>";
            try
            {
                WinNt.FlushInstructionCache(cur, b + (2 * Block), Block);
            }
            catch (Exception e)
            {
                ic = e.Message;
            }
            got.Add($"flushic {ic}");
            WinNt.UnmapViewToPlaceholder(cur, b + Block);
            WinNt.UnmapViewToPlaceholder(cur, b + (2 * Block));
            Query(got, "unmapped", b);
            WinNt.CoalescePlaceholders(cur, b, size);
            Query(got, "coalesced", b);
            Assert.Equal(0, Nt.VirtualFreeEx(cur, b, 0, 0x8000));
        }
        finally
        {
            Win32.Close(sec);
        }
    }

    [SupportedOSPlatform("windows")]
    private static void Context(List<string> got)
    {
        nint start = WinNt.DbgBreakPointAddr();
        nint h = WinNt.CreateThreadEx(Nt.CurrentProcess(), start, suspended: true);
        try
        {
            bool arm = RuntimeInformation.ProcessArchitecture == Architecture.Arm64;
            HostContext hc = arm ? new HostContextArm64() : new HostContextAmd64();
            uint flags = arm ? HostContextArm64.FlagControl | HostContextArm64.FlagInteger : HostContextAmd64.FlagControl | HostContextAmd64.FlagInteger;
            int offX = arm ? HostContextArm64.OffX : HostContextAmd64.OffRax;
            int offPS = arm ? HostContextArm64.OffCpsr : HostContextAmd64.OffEFlags;
            uint step = arm ? HostContextArm64.PstateSS : HostContextAmd64.EflagsTrap;
            int nregs = arm ? 29 : 16;
            bool Skip(int i) => !arm && i == 4;
            void Get()
            {
                hc.Buf.Clear();
                hc.SetFlags(flags);
                Assert.Equal(0, Nt.GetThreadContext(h, hc.Ptr));
            }
            Get();
            got.Add($"ctx get {X(hc.U32(hc.FlagsOffset) & flags)}");
            for (int i = 0; i < nregs; i++)
            {
                if (!Skip(i))
                {
                    hc.Put64(offX + (8 * i), (0x1111111111111111UL * (ulong)((i % 15) + 1)) + (ulong)i);
                }
            }
            hc.SetPC((ulong)start + 4);
            hc.Put32(offPS, hc.U32(offPS) | step);
            hc.SetFlags(flags);
            Assert.Equal(0, Nt.SetThreadContext(h, hc.Ptr));
            Get();
            for (int i = 0; i < nregs; i++)
            {
                if (!Skip(i))
                {
                    got.Add($"ctx reg {i} {X(hc.U64(offX + (8 * i)))}");
                }
            }
            got.Add($"ctx pc {X(hc.PC() - (ulong)start)} step {T((hc.U32(offPS) & step) != 0)}");
        }
        finally
        {
            WinNt.TerminateThread(h);
            Nt.WaitForSingleObject(h, 0xFFFFFFFF, out _);
            Win32.Close(h);
        }
    }

    [SupportedOSPlatform("windows")]
    private static void WorkingSetBits(List<string> got)
    {
        nint cur = Nt.CurrentProcess();
        const int pages = 4;
        Assert.Equal(0, Nt.VirtualAllocEx(cur, 0, pages * 4096, 0x3000, 0x04, out ulong a));
        try
        {
            Span<byte> mem = HostMemory.Span((nint)a, pages * 4096);
            mem[0] = 1;
            mem[2 * 4096] = 1;
            Span<byte> vec = stackalloc byte[pages];
            Assert.Equal(0, WorkingSet.QueryRange(cur, a, vec));
            got.Add("ws " + string.Join(' ', vec.ToArray().Select(v => T(v != 0))));
        }
        finally
        {
            Nt.VirtualFreeEx(cur, a, 0, 0x8000);
        }
    }
}
