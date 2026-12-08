// Twins of oracle/syscallsgolden/strace_bench_test.go: a getpid through the
// kernel's syscall dispatch with strace disabled, and the entry line of a
// typical openat. The task is the one of SyscallsBench.

using System.Globalization;
using BenchmarkDotNet.Attributes;
using Gvx.Abi;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Strace;
using KTask = Gvx.Sentry.Kernel.Task;
using StracePkg = Gvx.Sentry.Strace.Strace;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class StraceBench
{
    private KTask _t = null!;
    private SyscallInfo _openat = null!;
    private SyscallArguments _args;

    [GlobalSetup]
    public void GlobalSetup()
    {
        var sb = new SyscallsBench();
        sb.GlobalSetup();
        _t = sb.Task;
        StracePkg.Lookup(Gvx.Abi.OS.Linux, Gvx.Sentry.Arch.Arch.AMD64, out var m);
        _openat = m![257];
        // openat(AT_FDCWD, "/bench", O_RDONLY|O_CLOEXEC, 0).
        _args[0] = new SyscallArgument(unchecked((ulong)(long)Linux.AT_FDCWD));
        _args[1] = new SyscallArgument(0x10000000);
        _args[2] = new SyscallArgument((ulong)(Linux.O_RDONLY | Linux.O_CLOEXEC));
        _args[3] = new SyscallArgument(0);
    }

    [Benchmark(Description = "Strace/SyscallEntryDisabled")]
    public void SyscallEntryDisabled()
    {
        var args = default(SyscallArguments);
        for (int j = 0; j < 1024; j++)
        {
            _t.ExecuteSyscall(39, args, out _, out _);
        }
    }

    [Benchmark(Description = "Strace/FormatOpenat")]
    public string FormatOpenat()
    {
        var o = StracePkg.Pre(_openat, _t, _args, StracePkg.LogMaximumSize, false);
        return string.Create(CultureInfo.InvariantCulture, $"{_t.Name()} E openat({o[0]}, {o[1]}, {o[2]}, {o[3]})");
    }
}
