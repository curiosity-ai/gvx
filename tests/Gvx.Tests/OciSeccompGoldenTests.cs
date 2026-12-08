// Tests runsc/specutils/seccomp against oracle/golden_ociseccomp.go: for
// each OCI profile (hand-written cases, containerd's docker-shaped default
// profile, and random profiles) the default action, the converted rules in
// the rule text format, the per-syscall actions, the filter text, and the
// raw BPF instructions.

using System.Globalization;
using System.Text;
using Gvx.Runsc.Specutils.Seccomp;
using Gvx.Seccomp;
using Gvx.Specs;

namespace Gvx.Tests;

public class OciSeccompGoldenTests
{
    private const uint Amd64 = Gvx.Abi.Linux.AUDIT_ARCH_X86_64;

    private static string ActionText(SeccompAction a) => a == SeccompAction.Default ? "-" : a.Value;

    private static List<string> Replay(string name, string json)
    {
        var o = new List<string> { "case " + name, "json " + json };
        var s = new LinuxSeccomp();
        Assert.Null(SpecJson.Unmarshal(Encoding.UTF8.GetBytes(json), s));
        bool defOk = false;
        SeccompAction def = default;
        try
        {
            def = OciSeccomp.ConvertAction(s.DefaultAction, s.DefaultErrnoRet);
            defOk = true;
            o.Add("default " + ActionText(def));
        }
        catch (OciSeccompException e)
        {
            o.Add("default err " + e.Message);
        }
        try
        {
            var rules = OciSeccomp.ConvertRules(s, Amd64);
            foreach (var r in rules)
            {
                string sl = r.Sysnos.Length == 0 ? "-" : string.Join(",", r.Sysnos.Select(n => n.ToString(CultureInfo.InvariantCulture)));
                string text = SeccompText.Format(r.Rule);
                // The text format round-trips.
                Assert.Equal(text, SeccompText.Format(SeccompText.ParseRule(text)));
                o.Add($"rule {ActionText(r.Action)} {sl} {text}");
            }
            if (defOk)
            {
                var acts = OciSeccomp.SyscallActions(rules, def.BPF(Gvx.Abi.Linux.SECCOMP_RET_KILL_PROCESS));
                var sb = new StringBuilder("actions");
                foreach (ulong k in acts.Keys.Order())
                {
                    var a = acts[k];
                    sb.Append(CultureInfo.InvariantCulture, $" {k}:{a.Action.Value:x}:{(a.Fixed ? "true" : "false")}:{(a.Final ? "true" : "false")}");
                }
                o.Add(sb.ToString());
            }
        }
        catch (OciSeccompException e)
        {
            o.Add("rules err " + e.Message);
        }
        Gvx.Sentry.Kernel.SyscallFilter filter;
        try
        {
            filter = OciSeccomp.BuildFilter(s, Amd64);
        }
        catch (OciSeccompException e)
        {
            o.Add("filter err " + e.Message);
            o.Add("end");
            return o;
        }
        o.Add("filter-begin");
        o.AddRange(filter.ToString().TrimEnd('\n').Split('\n'));
        o.Add("filter-end");
        var raw = new StringBuilder("bpf ");
        foreach (var i in filter.Program.Instructions)
        {
            raw.Append(CultureInfo.InvariantCulture, $"{i.OpCode & 0xff:x2}{i.OpCode >> 8:x2}{i.JumpIfTrue:x2}{i.JumpIfFalse:x2}");
            raw.Append(CultureInfo.InvariantCulture, $"{i.K & 0xff:x2}{(i.K >> 8) & 0xff:x2}{(i.K >> 16) & 0xff:x2}{i.K >> 24:x2}");
        }
        o.Add(raw.ToString());
        o.Add("end");
        return o;
    }

    [Fact]
    public void ProfilesMatchGo()
    {
        string[] want = Golden.Lines("ociseccomp", "ociseccomp.txt");
        int cases = 0;
        for (int i = 0; i < want.Length;)
        {
            Assert.StartsWith("case ", want[i]);
            int end = Array.IndexOf(want, "end", i);
            string name = want[i]["case ".Length..];
            string json = want[i + 1]["json ".Length..];
            var got = Replay(name, json);
            Assert.Equal(want[i..(end + 1)], got.ToArray());
            i = end + 1;
            cases++;
        }
        Assert.Equal(59, cases);
    }

    [Fact]
    public void ContainerdDefaultIsFixedForMostSyscalls()
    {
        string[] want = Golden.Lines("ociseccomp", "ociseccomp.txt");
        int i = Array.IndexOf(want, "case containerd-default");
        var s = new LinuxSeccomp();
        Assert.Null(SpecJson.Unmarshal(Encoding.UTF8.GetBytes(want[i + 1]["json ".Length..]), s));
        var filter = OciSeccomp.BuildFilter(s, Amd64);
        // The program covers only the syscalls with argument conditions.
        Assert.True(filter.Program.Instructions.Length < 200);
    }
}
