// Compares host-dependent behavior with Go run on the same machine. The data
// comes from oracle/hostgolden (see HostGolden); each test mirrors one step of
// oracle/hostgolden/steps.go and builds the same lines.

using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Memutil;
using Gvx.Sentry;
using Gvx.Sync;
using M = Gvx.Memutil.Memutil;

namespace Gvx.Tests;

[Trait("Category", HostGolden.Category)]
public sealed class HostGoldenTests
{
    private static string Q(string s) => GoText.Quote(s);

    [Fact]
    public void HostcertsMatchesHostGo()
    {
        string[] golden = HostGolden.Lines("hostcerts");
        List<string> lines = HostcertsGoldenTests.Emit(golden);
        Assert.Equal(golden.Length, lines.Count);
        for (int i = 0; i < golden.Length; i++)
        {
            Assert.Equal(golden[i], lines[i]);
        }
    }

    [Fact]
    public void FutexMatchesHostGo()
    {
        string[] golden = HostGolden.Lines("futex");
        var got = new List<string>();
        nint word = Marshal.AllocHGlobal(4);
        try
        {
            HostMemory.Ref<uint>(word) = 7;
            static string ErrText(GoError? err) => err is null
                ? "<nil>"
                : $"{B(err.Is(Futex.ErrFutexAgain))} {B(err.Is(Futex.ErrFutexTimedOut))} {Q(err.Message)}";
            got.Add("again " + ErrText(Futex.Wait(word, 99, 1_000_000_000)));
            got.Add("timeout " + ErrText(Futex.Wait(word, 7, 1_000_000)));
            got.Add("timeout0 " + ErrText(Futex.Wait(word, 7, 0)));
            got.Add($"nil {Q(Futex.Wait(0, 0, 1_000_000_000)!.Message)} {Futex.Wake(0, 1)} {Futex.WakeAll(0)}");
            got.Add($"nowaiters {Futex.Wake(word, 1)} {Futex.Wake(word, 0)} {Futex.WakeAll(word)}");
            foreach (bool all in new[] { false, true })
            {
                HostMemory.Ref<uint>(word) = 0;
                GoError? result = null;
                var waiter = new Thread(() =>
                {
                    while (Volatile.Read(ref HostMemory.Ref<uint>(word)) == 0)
                    {
                        GoError? err = Futex.Wait(word, 0, -1);
                        if (err is not null && !err.Is(Futex.ErrFutexAgain))
                        {
                            result = err;
                            return;
                        }
                    }
                });
                waiter.Start();
                Thread.Sleep(20);
                Volatile.Write(ref HostMemory.Ref<uint>(word), 1);
                while (true)
                {
                    if (all)
                    {
                        Futex.WakeAll(word);
                    }
                    else
                    {
                        Futex.Wake(word, 1);
                    }
                    if (waiter.Join(10))
                    {
                        break;
                    }
                }
                got.Add($"wakeup all={B(all)} {ErrText(result)}");
            }
        }
        finally
        {
            Marshal.FreeHGlobal(word);
        }
        Assert.Equal(golden, got);
    }

    [Fact]
    public void HostcpuMatchesHostGo()
    {
        string[] golden = HostGolden.Lines("hostcpu");
        uint max = HostCpu.MaxPossibleCPU();
        Assert.Equal(golden, new[] { $"max {max}", $"getcpu_le_max {B(HostCpu.GetCPU() <= max)}" });
    }

    [Fact]
    public void Win32ErrorTextMatchesHostGo()
    {
        string[] golden = HostGolden.Lines("winerr");
        if (!OperatingSystem.IsWindows())
        {
            Assert.Empty(golden);
            Assert.Skip("Win32 error texts exist only on Windows");
        }
        foreach (string line in golden)
        {
            uint code = uint.Parse(line[..line.IndexOf(' ')], System.Globalization.CultureInfo.InvariantCulture);
            Assert.Equal(line, $"{code} {Q(Win32.ErrorText(code))}");
        }
    }

    [Fact]
    public void MemutilMatchesHostGo()
    {
        string[] golden = HostGolden.Lines("memutil");
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsMacOS())
        {
            Assert.Empty(golden);
            Assert.Skip("memutil arenas exist only on macOS and Windows");
        }
        var got = new List<string>();
        static string ErrText(Exception? e) => e is null
            ? "<nil>"
            : $"{B(e is MemutilException { Cause: var c } && c == M.ErrNotArena)} {B(e is MemutilException { Cause: var d } && d == M.ErrNotMapped)} {Q(e.Message)}";
        static Exception? Try(Action a)
        {
            try
            {
                a();
                return null;
            }
            catch (MemutilException e)
            {
                return e;
            }
        }
        foreach (long n in new long[] { 0, -4096, 4095, 6000 })
        {
            got.Add($"alloc {n} {ErrText(Try(() => M.AllocateAnonymousArena(n)))}");
        }
        HostSlice arena = M.AllocateAnonymousArena(3 * 4096);
        Span<byte> a = arena.Span;
        for (int i = 0; i < a.Length; i++)
        {
            a[i] = (byte)(i * 7);
        }
        got.Add($"arena {arena.Length}");
        HostSlice v = M.RemapAnonymousView(arena, 4096, 8192);
        bool same = v.Span[0] == arena.Span[4096] && v.Span[8191] == arena.Span[(3 * 4096) - 1];
        v.Span[1] = 0xab;
        arena.Span[4096 + 2] = 0xcd;
        got.Add($"remap {v.Length} {B(same)} {B(arena.Span[4097] == 0xab)} {B(v.Span[2] == 0xcd)}");
        foreach ((long off, long size) in new (long, long)[] { (100, 4096), (0, 0), (-4096, 4096), (4096, 3 * 4096), (0, 4 * 4096) })
        {
            got.Add($"badremap {off} {size} {ErrText(Try(() => M.RemapAnonymousView(arena, off, size)))}");
        }
        nint plain = Marshal.AllocHGlobal(4096);
        try
        {
            Exception? e = Try(() => M.RemapAnonymousView(new HostSlice(plain, 4096), 0, 4096));
            got.Add($"notarena {B(e is MemutilException { Cause: var c } && c == M.ErrNotArena)}");
        }
        finally
        {
            Marshal.FreeHGlobal(plain);
        }
        got.Add($"unmapview {ErrText(Try(() => M.UnmapView(v)))}");
        Exception? again = Try(() => M.UnmapView(v));
        got.Add($"unmapagain {B(again is MemutilException { Cause: var c1 } && c1 == M.ErrNotArena)} {B(again is MemutilException { Cause: var c2 } && c2 == M.ErrNotMapped)}");
        got.Add($"unmapempty {ErrText(Try(() => M.UnmapView(default)))}");
        HostSlice sub = new(arena.Address + 4096, arena.Length - 4096);
        HostSlice v2 = M.RemapAnonymousView(sub, 0, 4096);
        got.Add($"subremap {B(v2.Span[5] == arena.Span[4096 + 5])}");
        got.Add($"unmaparena {ErrText(Try(() => M.UnmapView(arena)))}");
        if (OperatingSystem.IsWindows())
        {
            const ulong rw = 0x3, shared = 0x1, priv = 0x2, fixedFlag = 0x10, anon = 0x20, none = ulong.MaxValue;
            foreach ((string name, ulong addr, ulong size, ulong flags, ulong offset) in new (string, ulong, ulong, ulong, ulong)[]
            {
                ("size0", 0, 0, shared | anon, 0),
                ("fixed", 0x10000, 4096, shared | anon | fixedFlag, 0),
                ("flags", 0, 4096, shared | anon | 0x40000, 0),
                ("both", 0, 4096, shared | priv | anon, 0),
                ("neither", 0, 4096, anon, 0),
                ("anonoffset", 0, 4096, shared | anon, 4096),
            })
            {
                got.Add($"mapfile {name} {ErrText(Try(() => M.MapFile(addr, size, rw, flags, none, offset, out _)))}");
            }
            Assert.Equal(Errno.NOERRNO, M.MapSlice(0, 8192, rw, shared | anon, none, 0, out HostSlice m));
            m.Span[8191] = 1;
            got.Add($"mapslice {m.Length} {m.Span[8191]}");
            got.Add($"unmapslice {ErrText(Try(() => Assert.Equal(Errno.NOERRNO, M.UnmapSlice(m))))}");
        }
        Assert.Equal(golden, got);
    }

    private static string B(bool b) => b ? "true" : "false";
}
