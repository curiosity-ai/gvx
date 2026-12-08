// Compares host-dependent behavior with Go run on the same machine. The data
// comes from oracle/hostgolden (see HostGolden); each test mirrors one step of
// oracle/hostgolden/steps.go and builds the same lines.

using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry;
using Gvx.Sync;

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

    private static string B(bool b) => b ? "true" : "false";
}
