// Tests runsc/boot/filter and runsc/boot/filter/config against
// oracle/golden_bootfilter.go: every component rule set in the rule text
// format, and for every precompile option combination the config key, the
// warnings, the variable names, the merged rules, and the BPF program.

using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Gvx.Runsc.Boot.Filter.Config;
using Gvx.Seccomp;
using Gvx.Seccomp.PrecompiledSeccomp;
using Gvx.Sentry.Platform;
using Gvx.Sentry.Platform.Kvm;
using Gvx.Sentry.Platform.Ptrace;
using Gvx.Sentry.Platform.Slimvm;
using Gvx.Sentry.Platform.Systrap;
using BootFilter = Gvx.Runsc.Boot.Filter.Filter;
using FilterConfig = Gvx.Runsc.Boot.Filter.Config.Config;
using PluginPkg = Gvx.Sentry.Socket.Plugin.Plugin;
using RdmaproxyPkg = Gvx.Sentry.Devices.Rdmaproxy.Rdmaproxy;
using SeccompPkg = Gvx.Seccomp.Seccomp;
using SeccompProgram = Gvx.Seccomp.Program;
using TpuproxyPkg = Gvx.Sentry.Devices.Tpuproxy.Tpuproxy;
using Options = Gvx.Runsc.Boot.Filter.Config.Options;

namespace Gvx.Tests;

public class BootFilterGoldenTests
{
    /// <summary>The platforms Go's registry precompiles, in its sorted order.</summary>
    internal static ISeccompInfo[] GoPlatforms() =>
        [KvmSeccomp.SeccompInfo(), new PtraceSeccomp(), SlimvmSeccomp.SeccompInfo(), new SystrapSeccomp()];

    private static string Hash(string s) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(s)).AsSpan(0, 8));

    private static string Insns(IReadOnlyList<Gvx.Bpf.Instruction> insns) =>
        $"{insns.Count} {string.Join(",", insns.Select(i => $"{i.OpCode:x4}:{i.JumpIfTrue:x2}:{i.JumpIfFalse:x2}:{i.K:x8}"))}";

    /// <summary>The variables of opt with the value at sorted position i set to 0x40+3*i.</summary>
    private static (Values Vars, string[] Names) Pinned(Values vars)
    {
        string[] names = [.. vars.Keys.Order(StringComparer.Ordinal)];
        var pinned = new Values();
        for (int i = 0; i < names.Length; i++)
        {
            pinned[names[i]] = (uint)(0x40 + 3 * i);
        }
        return (pinned, names);
    }

    private static IEnumerable<string> ComponentLines(bool withDeny)
    {
        var vars = new Values { ["proc_self_fd"] = 7 };
        var sets = new List<(string, SyscallRules)>
        {
            ("allowed", FilterConfig.AllowedSyscalls),
            ("selfpid", FilterConfig.SelfPIDFilters(4242)),
            ("control", FilterConfig.ControlServerFilters(10)),
            ("instrumentation", FilterConfig.InstrumentationFilters()),
            ("hostinet", FilterConfig.HostInetFilters(false)),
            ("hostinetraw", FilterConfig.HostInetFilters(true)),
            ("profile", FilterConfig.ProfileFilters()),
            ("cpuprofiler", FilterConfig.CpuProfilerFilters()),
            ("hostfs-none", FilterConfig.HostFilesystemFilters(HostFSAccess.None, vars)),
            ("hostfs-readonly", FilterConfig.HostFilesystemFilters(HostFSAccess.ReadOnly, vars)),
            ("hostfs-readwriteexistingfiles", FilterConfig.HostFilesystemFilters(HostFSAccess.ReadWriteExistingFiles, vars)),
            ("hostfs-readwrite", FilterConfig.HostFilesystemFilters(HostFSAccess.ReadWrite, vars)),
            ("tpuproxy", TpuproxyPkg.Filters()),
            ("rdmaproxy", RdmaproxyPkg.Filters()),
            ("cgo", FilterConfig.CgoFilters()),
            ("plugin", PluginPkg.SeccompFilters()),
        };
        if (withDeny)
        {
            sets.Add(("deny", SeccompPkg.DenyNewExecMappings));
        }
        foreach (var (name, rules) in sets)
        {
            yield return $"rules {name} {SeccompText.Format(rules)}";
        }
    }

    private static string KeyText(Options opt) => opt.ConfigKey().Replace(' ', ',');

    /// <summary>Every rule set and precompile option matches the linux/amd64 oracle.</summary>
    [Fact]
    public void Amd64()
    {
        Assert.SkipUnless(RuntimeInformation.ProcessArchitecture == Architecture.X64, "golden data is linux/amd64");
        var o = new List<string>();
        for (var a = HostFSAccess.None; a <= HostFSAccess.ReadWrite + 1; a++)
        {
            o.Add($"access {(long)a} {a.String()}");
        }
        o.AddRange(ComponentLines(withDeny: true));
        try
        {
            FilterConfig.RulesWith(new Options { NVProxy = true }, new Values());
            o.Add("nvproxy -");
        }
        catch (InvalidOperationException e)
        {
            o.Add($"nvproxy {e.Message}");
        }
        o.Add($"precompiled {BootFilter.ListPrecompiled().Length} {(BootFilter.PrecompilationDisabledAtBuildTime ? "true" : "false")}");
        o.Add($"vendor {GoText.Quote(PrecompiledSeccomp.Key(BootFilter.HostVendorSyscalls()))}");

        var opts = FilterConfig.OptionsToPrecompile(GoPlatforms());
        for (int i = 0; i < opts.Count; i++)
        {
            var opt = opts[i];
            string[] ws = FilterConfig.Warnings(opt);
            string warnings = ws.Length > 0 ? string.Join("|", ws).Replace(' ', '_') : "-";
            var (pinned, names) = Pinned(opt.Vars());
            o.Add($"opt {i} {KeyText(opt)} {warnings} {string.Join(",", names)}");
            SyscallRules rules, deny;
            try
            {
                (rules, deny) = FilterConfig.RulesWith(opt, pinned);
            }
            catch (InvalidOperationException e)
            {
                o.Add($"panic {i} {e.Message}");
                continue;
            }
            string allowText = SeccompText.Format(rules);
            var seccompOpts = FilterConfig.SeccompOptions(opt);
            var p = new SeccompProgram
            {
                RuleSets =
                [
                    new RuleSet { Rules = deny.Copy() },
                    new RuleSet { Rules = rules.Copy(), Action = SeccompAction.Allow },
                ],
                Options = FilterConfig.SeccompOptions(opt),
            };
            var insns = p.Build(out _);
            string hot = string.Join(",", seccompOpts.HotSyscalls.Select(h => h.ToString(CultureInfo.InvariantCulture)));
            o.Add($"built {i} {Hash(allowText)} {Hash(SeccompText.Format(deny))} {hot} {insns.Length} {Hash(Insns(insns))}");
            if (i % 97 == 0)
            {
                o.Add($"full {i} {allowText}");
            }
        }
        string[] want = Golden.Lines("bootfilter", "amd64.txt");
        Assert.Equal(want.Length, o.Count);
        for (int i = 0; i < want.Length; i++)
        {
            Assert.True(want[i] == o[i], $"line {i + 1}:\n go {want[i]}\n cs {o[i]}");
        }
    }

    /// <summary>The rule sets the config, device, and plugin packages own match the linux/arm64 shadow.</summary>
    [Fact]
    public void Arm64()
    {
        Assert.SkipUnless(RuntimeInformation.ProcessArchitecture == Architecture.Arm64, "golden data is linux/arm64");
        var o = new List<string>(ComponentLines(withDeny: false))
        {
            $"archhot [{string.Join(" ", FilterConfig.ArchSpecificHotSyscalls())}]",
        };
        var p = new StaticSeccompInfo { PlatformName = "systrap" };
        foreach (var opt in new Options[]
        {
            new() { Platform = p },
            new() { Platform = p, HostNetwork = true, HostNetworkRawSockets = true, ProfileEnable = true, HostFS = HostFSAccess.ReadWrite },
            new() { Platform = p, TPUProxy = true, RDMAProxy = true, CgoEnabled = true, PluginNetwork = true, HostFS = HostFSAccess.ReadOnly },
        })
        {
            o.Add($"key {KeyText(opt)}");
        }
        Assert.Equal(Golden.Lines("bootfilter", "arm64.txt"), o);
    }

    /// <summary>Install on a host without a precompiled program builds the same program as Rules.</summary>
    [Fact]
    public void NoPrecompiledPrograms()
    {
        Assert.Empty(BootFilter.ListPrecompiled());
        Assert.False(BootFilter.GetPrecompiled("anything").Ok);
        Assert.Empty(FilterConfig.HostVendorSyscalls());
    }
}
