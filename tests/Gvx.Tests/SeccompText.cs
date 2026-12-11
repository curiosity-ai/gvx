using System.Globalization;
using Gvx.Seccomp;
using Gvx.Seccomp.PrecompiledSeccomp;
using SeccompPkg = Gvx.Seccomp.Seccomp;

namespace Gvx.Tests;

/// <summary>
/// Parses the rule text format of oracle/golden_seccomp.go, so the tests
/// build the same rule objects as the oracle.
/// </summary>
internal sealed class SeccompText(string s, Values? vals)
{
    private int _i;

    private bool Peek(string prefix) => string.CompareOrdinal(s, _i, prefix, 0, prefix.Length) == 0;

    private void Expect(string t)
    {
        if (!Peek(t))
        {
            throw new FormatException($"want {t} at {_i} in {s}");
        }
        _i += t.Length;
    }

    private ulong Num()
    {
        if (Peek("{"))
        {
            int end = s.IndexOf('}', _i);
            string name = s[(_i + 1)..end];
            _i = end + 1;
            return vals![name];
        }
        if (Peek("["))
        {
            int end = s.IndexOf(']', _i);
            string name = s[(_i + 1)..end];
            _i = end + 1;
            return vals!.GetUint64(name);
        }
        int j = _i;
        while (j < s.Length && "0123456789abcdef".Contains(s[j], StringComparison.Ordinal))
        {
            j++;
        }
        ulong v = ulong.Parse(s.AsSpan(_i, j - _i), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        _i = j;
        return v;
    }

    private IValueMatcher? Matcher()
    {
        if (Peek("_"))
        {
            _i++;
            return null;
        }
        if (Peek("*"))
        {
            _i++;
            return new AnyValue();
        }
        if (Peek("fd"))
        {
            _i += 2;
            return new NonNegativeFD();
        }
        string op = s.Substring(_i, 2);
        _i += 2;
        switch (op)
        {
            case "eq":
                return new EqualTo(Num());
            case "ne":
                return new NotEqual(Num());
            case "gt":
                return new GreaterThan(Num());
            case "ge":
                return new GreaterThanOrEqual(Num());
            case "lt":
                return new LessThan(Num());
            case "le":
                return new LessThanOrEqual(Num());
            case "me":
                ulong mask = Num();
                Expect("/");
                return SeccompPkg.MaskedEqual(mask, Num());
        }
        throw new FormatException("bad matcher " + op);
    }

    private ISyscallRule Rule()
    {
        if (Peek("A"))
        {
            _i++;
            return new MatchAll();
        }
        if (Peek("P("))
        {
            _i += 2;
            var pa = new PerArg();
            for (int k = 0; k < PerArg.Length; k++)
            {
                if (k > 0)
                {
                    Expect(",");
                }
                pa[k] = Matcher();
            }
            Expect(")");
            return pa;
        }
        bool isOr = Peek("O(");
        if (!isOr && !Peek("N("))
        {
            throw new FormatException($"bad rule at {_i} in {s}");
        }
        _i += 2;
        var rules = new List<ISyscallRule>();
        while (!Peek(")"))
        {
            if (rules.Count > 0)
            {
                Expect(",");
            }
            rules.Add(Rule());
        }
        Expect(")");
        return isOr ? new Or([.. rules]) : new And([.. rules]);
    }

    /// <summary>Formats a matcher in the rule text format (twin of bfMatcherText in oracle/golden_bootfilter.go).</summary>
    public static string Format(IValueMatcher? vm) => vm switch
    {
        null => "_",
        AnyValue => "*",
        NonNegativeFD => "fd",
        EqualTo m => "eq" + m.Value.ToString("x", CultureInfo.InvariantCulture),
        NotEqual m => "ne" + m.Value.ToString("x", CultureInfo.InvariantCulture),
        GreaterThan m => "gt" + m.Value.ToString("x", CultureInfo.InvariantCulture),
        GreaterThanOrEqual m => "ge" + m.Value.ToString("x", CultureInfo.InvariantCulture),
        LessThan m => "lt" + m.Value.ToString("x", CultureInfo.InvariantCulture),
        LessThanOrEqual m => "le" + m.Value.ToString("x", CultureInfo.InvariantCulture),
        MaskedEqualMatcher m => "me" + m.Mask.ToString("x", CultureInfo.InvariantCulture) + "/" + m.Value.ToString("x", CultureInfo.InvariantCulture),
        _ => throw new FormatException("matcher " + vm.GetType().Name),
    };

    /// <summary>Formats a rule in the rule text format (twin of bfRuleText in oracle/golden_bootfilter.go).</summary>
    public static string Format(ISyscallRule r)
    {
        switch (r)
        {
            case MatchAll:
                return "A";
            case PerArg pa:
                var parts = new string[PerArg.Length];
                for (int k = 0; k < PerArg.Length; k++)
                {
                    parts[k] = Format(pa[k]);
                }
                return "P(" + string.Join(",", parts) + ")";
            case CompoundRule c:
                var subs = new string[c.Count];
                for (int k = 0; k < c.Count; k++)
                {
                    subs[k] = Format(c[k]);
                }
                return (c is Or ? "O(" : "N(") + string.Join(",", subs) + ")";
        }
        throw new FormatException("rule " + r.GetType().Name);
    }

    /// <summary>Formats rules as "sysno=rule" entries in sysno order, or "-" when empty.</summary>
    public static string Format(SyscallRules sr)
    {
        var parts = new List<string>();
        foreach (ulong sysno in sr.Sysnos())
        {
            parts.Add(sysno.ToString(CultureInfo.InvariantCulture) + "=" + Format(sr.Get(sysno)!));
        }
        return parts.Count == 0 ? "-" : string.Join(" ", parts);
    }

    public static ISyscallRule ParseRule(string s, Values? vals = null)
    {
        var p = new SeccompText(s, vals);
        ISyscallRule r = p.Rule();
        return p._i == s.Length ? r : throw new FormatException("trailing data in " + s);
    }

    public static SeccompAction ParseAction(string s) => s == "-" ? SeccompAction.Default : new SeccompAction(s);

    /// <summary>Parses an "rs" line without its prefix.</summary>
    public static RuleSet ParseRuleSet(string line, Values? vals = null)
    {
        string[] f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var rs = new RuleSet { Action = ParseAction(f[0]), Vsyscall = f[1] == "1" };
        foreach (string e in f[2..])
        {
            int eq = e.IndexOf('=', StringComparison.Ordinal);
            ulong sysno = e.StartsWith('{') ? vals![e[1..(eq - 1)]] : ulong.Parse(e.AsSpan(0, eq), CultureInfo.InvariantCulture);
            rs.Rules.Add(sysno, ParseRule(e[(eq + 1)..], vals));
        }
        return rs;
    }

    /// <summary>Parses an "opt" line without its prefix.</summary>
    /// <summary>The oracle runs on linux/amd64, so its filters check AUDIT_ARCH_X86_64.</summary>
    public const uint GoldenAuditArch = Gvx.Abi.Linux.AUDIT_ARCH_X86_64;

    public static ProgramOptions ParseOptions(string line, OptimizedRuleCache? cache)
    {
        string[] f = line.Split(' ');
        var o = new ProgramOptions
        {
            AuditArch = GoldenAuditArch,
            DefaultAction = ParseAction(f[0]),
            BadArchAction = ParseAction(f[1]),
            SkipOptimizations = f[2] == "1",
        };
        if (f[3] != "-")
        {
            o.HotSyscalls = [.. f[3].Split(',').Select(h => ulong.Parse(h, CultureInfo.InvariantCulture))];
        }
        if (f[4] == "1")
        {
            o.RuleCache = cache;
        }
        return o;
    }
}
