using BenchmarkDotNet.Attributes;
using Gvx.Runsc.Boot.Filter.Config;
using Gvx.Seccomp;
using Gvx.Seccomp.PrecompiledSeccomp;
using Gvx.Sentry.Platform.Systrap;
using FilterConfig = Gvx.Runsc.Boot.Filter.Config.Config;
using Options = Gvx.Runsc.Boot.Filter.Config.Options;
using SeccompProgram = Gvx.Seccomp.Program;

namespace Gvx.Benchmarks;

// Twin of oracle/bench_bootfilter_test.go: the Sentry rules for systrap with
// host networking and read-write host filesystem access, with pinned
// variables, built into a BPF program.

[Config(typeof(PortConfig))]
public class BootFilterBench
{
    private Options _opt;
    private Values _vars = new();

    [GlobalSetup]
    public void Setup()
    {
        _opt = new Options { Platform = new SystrapSeccomp(), HostNetwork = true, HostFS = HostFSAccess.ReadWrite };
        string[] names = [.. _opt.Vars().Keys.Order(StringComparer.Ordinal)];
        for (int i = 0; i < names.Length; i++)
        {
            _vars[names[i]] = (uint)(0x40 + 3 * i);
        }
    }

    [Benchmark(Description = "BootFilter/Build")]
    public int Build()
    {
        var (rules, deny) = FilterConfig.RulesWith(_opt, _vars);
        var p = new SeccompProgram
        {
            RuleSets =
            [
                new RuleSet { Rules = deny },
                new RuleSet { Rules = rules, Action = SeccompAction.Allow },
            ],
            Options = FilterConfig.SeccompOptions(_opt),
        };
        return p.Build(out _).Length;
    }
}
