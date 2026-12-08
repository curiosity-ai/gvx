// Port of pkg/seccomp/seccomp_optimizer.go.

using System.Text;

namespace Gvx.Seccomp;

/// <summary>Memoizes rule optimization by the rule's Repr (Go: seccomp.OptimizedRuleCache).</summary>
public sealed class OptimizedRuleCache
{
    internal readonly Lock Mu = new();
    internal Dictionary<string, ISyscallRule>? Rules;
}

public static partial class Seccomp
{
    /// <summary>An optimizer pass: returns the rule and whether it changed.</summary>
    private delegate ISyscallRule RuleOptimizer(ISyscallRule rule, out bool changed);

    /// <summary>
    /// Losslessly optimizes rule. With a cache, results are memoized by the
    /// rule's Repr and copies are returned. Like Go, the passes may rewrite
    /// Or and And rules inside rule in place.
    /// </summary>
    public static ISyscallRule OptimizeSyscalls(ISyscallRule rule, OptimizedRuleCache? c)
    {
        if (c is null)
        {
            return OptimizeSyscallRule(rule);
        }
        var sb = new StringBuilder();
        rule.Repr(sb);
        string key = sb.ToString();
        ISyscallRule? cached;
        lock (c.Mu)
        {
            cached = c.Rules?.GetValueOrDefault(key);
        }
        if (cached is not null)
        {
            return cached.Copy();
        }
        ISyscallRule optimized = OptimizeSyscallRule(rule);
        lock (c.Mu)
        {
            (c.Rules ??= [])[key] = optimized.Copy();
        }
        return optimized;
    }

    private static readonly RuleOptimizer[] s_ruleOptimizers =
    [
        // Single-branch Or and And become that branch.
        ConvertSingleCompoundRuleToThatRule<Or>,
        ConvertSingleCompoundRuleToThatRule<And>,
        // Flatten nested Or and And.
        FlattenCompoundRules<Or>,
        FlattenCompoundRules<And>,
        // MatchAll handling works best after flattening.
        ConvertMatchAllOrXToMatchAll,
        ConvertMatchAllAndXToX,
        // Later PerArg passes assume no nil slots.
        NilInPerArgToAnyValue,
        DeduplicatePerArgs<Or>,
        DeduplicatePerArgs<And>,
        ConvertUselessPerArgToMatchAll,
        // Split-aware passes follow.
        SplitMatchers,
        SimplifyHalfValueMatchers,
        AnySplitMatchersToAnyValue,
        // Allocates even when it cannot optimize, so it runs last.
        ExtractRepeatedMatchers,
    ];

    /// <summary>
    /// Runs the passes in order. A pass is exhausted before the next runs,
    /// and a change restarts from the first pass (Go: optimizationRun).
    /// </summary>
    private static ISyscallRule OptimizeSyscallRule(ISyscallRule rule)
    {
        var run = new OptimizationRun();
        for (run.Changed = true; run.Changed;)
        {
            for (int i = 0; i < s_ruleOptimizers.Length; i++)
            {
                run.Changed = false;
                rule = run.Apply(rule, i);
                if (run.Changed)
                {
                    break;
                }
            }
        }
        return rule;
    }

    private sealed class OptimizationRun
    {
        public bool Changed;
        private readonly Func<ISyscallRule, ISyscallRule>[] _recurse;

        public OptimizationRun()
        {
            _recurse = new Func<ISyscallRule, ISyscallRule>[s_ruleOptimizers.Length];
            for (int i = 0; i < _recurse.Length; i++)
            {
                int index = i;
                _recurse[i] = sub => Apply(sub, index);
            }
        }

        /// <summary>Applies pass index to rule's children, then to rule unless something changed.</summary>
        public ISyscallRule Apply(ISyscallRule rule, int index)
        {
            rule.Recurse(_recurse[index]);
            if (Changed)
            {
                return rule;
            }
            return s_ruleOptimizers[index](rule, out Changed);
        }
    }

    private static T Make<T>(ISyscallRule[] rules) where T : CompoundRule =>
        typeof(T) == typeof(Or) ? (T)(CompoundRule)new Or(rules) : (T)(CompoundRule)new And(rules);

    private static ISyscallRule ConvertSingleCompoundRuleToThatRule<T>(ISyscallRule rule, out bool changed) where T : CompoundRule
    {
        if (rule is T t && t.Count == 1)
        {
            changed = true;
            return t[0];
        }
        changed = false;
        return rule;
    }

    private static ISyscallRule FlattenCompoundRules<T>(ISyscallRule rule, out bool changed) where T : CompoundRule
    {
        changed = false;
        if (rule is not T t)
        {
            return rule;
        }
        bool anySub = false;
        foreach (ISyscallRule sub in t.Rules)
        {
            if (sub is T)
            {
                anySub = true;
                break;
            }
        }
        if (!anySub)
        {
            return rule;
        }
        var newRules = new List<ISyscallRule>();
        foreach (ISyscallRule sub in t.Rules)
        {
            if (sub is T subT)
            {
                newRules.AddRange(subT.Rules);
            }
            else
            {
                newRules.Add(sub);
            }
        }
        changed = true;
        return Make<T>([.. newRules]);
    }

    private static ISyscallRule ConvertMatchAllOrXToMatchAll(ISyscallRule rule, out bool changed)
    {
        changed = false;
        if (rule is not Or or)
        {
            return rule;
        }
        foreach (ISyscallRule sub in or.Rules)
        {
            if (sub is MatchAll)
            {
                changed = true;
                return new MatchAll();
            }
        }
        return or;
    }

    private static ISyscallRule ConvertMatchAllAndXToX(ISyscallRule rule, out bool changed)
    {
        changed = false;
        if (rule is not And and)
        {
            return rule;
        }
        bool hasMatchAll = false;
        foreach (ISyscallRule sub in and.Rules)
        {
            if (sub is MatchAll)
            {
                hasMatchAll = true;
                break;
            }
        }
        if (!hasMatchAll)
        {
            return rule;
        }
        var newRules = new List<ISyscallRule>();
        foreach (ISyscallRule sub in and.Rules)
        {
            if (sub is not MatchAll)
            {
                newRules.Add(sub);
            }
        }
        changed = true;
        // An empty And is invalid.
        return newRules.Count == 0 ? new MatchAll() : new And([.. newRules]);
    }

    /// <summary>Replaces nil PerArg slots with AnyValue so later passes need not handle nil.</summary>
    private static ISyscallRule NilInPerArgToAnyValue(ISyscallRule rule, out bool changed)
    {
        changed = false;
        if (rule is not PerArg pa)
        {
            return rule;
        }
        for (int i = 0; i < PerArg.Length; i++)
        {
            if (pa[i] is null)
            {
                pa[i] = new AnyValue();
                changed = true;
            }
        }
        return pa;
    }

    private static ISyscallRule ConvertUselessPerArgToMatchAll(ISyscallRule rule, out bool changed)
    {
        changed = false;
        if (rule is not PerArg pa)
        {
            return rule;
        }
        for (int i = 0; i < PerArg.Length; i++)
        {
            if (pa[i] is not AnyValue)
            {
                return rule;
            }
        }
        changed = true;
        return new MatchAll();
    }

    /// <summary>Drops PerArg rules whose signature already appeared in the same Or or And.</summary>
    private static ISyscallRule DeduplicatePerArgs<T>(ISyscallRule rule, out bool changed) where T : CompoundRule
    {
        changed = false;
        if (rule is not T t || t.Count < 2)
        {
            return rule;
        }
        var known = new HashSet<string>(t.Count);
        var newRules = new List<ISyscallRule>(t.Count);
        foreach (ISyscallRule sub in t.Rules)
        {
            if (sub is not PerArg pa)
            {
                newRules.Add(sub);
                continue;
            }
            if (!known.Add(pa.Signature()))
            {
                changed = true;
                continue;
            }
            newRules.Add(pa);
        }
        return changed ? Make<T>([.. newRules]) : rule;
    }

    /// <summary>Replaces every splittable matcher with its split form.</summary>
    private static ISyscallRule SplitMatchers(ISyscallRule rule, out bool changed)
    {
        changed = false;
        if (rule is not PerArg pa)
        {
            return rule;
        }
        for (int i = 0; i < PerArg.Length; i++)
        {
            if (pa[i] is SplitMatcher)
            {
                continue;
            }
            if (pa[i] is ISplittableValueMatcher s)
            {
                pa[i] = s.Split();
                changed = true;
            }
        }
        return pa;
    }

    private static IHalfValueMatcher SimplifyHalfValueMatcher(IHalfValueMatcher hvm)
    {
        switch (hvm)
        {
            case HalfNotSet ns when ns.Mask == 0:
                return new HalfAnyValue();
            case HalfMaskedEqual me:
                if (me.Mask == 0 && me.Value == 0)
                {
                    return new HalfAnyValue();
                }
                if (me.Mask == 0xffffffff)
                {
                    return new HalfEqualTo(me.Value);
                }
                if (me.Value == 0)
                {
                    return new HalfNotSet(me.Mask);
                }
                break;
        }
        return hvm;
    }

    private static ISyscallRule SimplifyHalfValueMatchers(ISyscallRule rule, out bool changed)
    {
        changed = false;
        if (rule is not PerArg pa)
        {
            return rule;
        }
        for (int i = 0; i < PerArg.Length; i++)
        {
            if (pa[i] is not SplitMatcher sm)
            {
                continue;
            }
            IHalfValueMatcher high = SimplifyHalfValueMatcher(sm.High);
            if (MatcherRepr.Repr(high) != MatcherRepr.Repr(sm.High))
            {
                sm = sm.WithHigh(high);
                pa[i] = sm;
                changed = true;
            }
            IHalfValueMatcher low = SimplifyHalfValueMatcher(sm.Low);
            if (MatcherRepr.Repr(low) != MatcherRepr.Repr(sm.Low))
            {
                sm = sm.WithLow(low);
                pa[i] = sm;
                changed = true;
            }
        }
        return pa;
    }

    private static ISyscallRule AnySplitMatchersToAnyValue(ISyscallRule rule, out bool changed)
    {
        changed = false;
        if (rule is not PerArg pa)
        {
            return rule;
        }
        for (int i = 0; i < PerArg.Length; i++)
        {
            if (pa[i] is SplitMatcher { High: HalfAnyValue, Low: HalfAnyValue })
            {
                pa[i] = new AnyValue();
                changed = true;
            }
        }
        return pa;
    }

    /// <summary>The result of extracting one matcher from a PerArg.</summary>
    private struct ExtractData
    {
        public IValueMatcher ExtractedMatcher;

        /// <summary>The PerArg with the extracted slot matching anything.</summary>
        public PerArg OtherMatchers;

        /// <summary>The signature of the PerArg with the extracted slot replaced by an invalid stand-in.</summary>
        public string OtherMatchersSig;

        public bool ExtractedMatcherIsAnyValue;
        public bool OtherMatchersAreAllAnyValue;
    }

    private delegate bool Extractor(PerArg pa, int argNum, out ExtractData data);

    private static readonly Extractor[] s_extractors = [ExtractWhole, ExtractHigh, ExtractLow];

    private static bool ExtractWhole(PerArg pa, int argNum, out ExtractData ed)
    {
        IValueMatcher extracted = pa[argNum]!;
        PerArg other = pa.Clone();
        other[argNum] = new InvalidValueMatcher();
        string sig = other.Signature();
        other[argNum] = new AnyValue();
        bool allAny = true;
        for (int i = 0; i < PerArg.Length; i++)
        {
            if (other[i] is not AnyValue)
            {
                allAny = false;
                break;
            }
        }
        ed = new ExtractData
        {
            ExtractedMatcher = extracted,
            OtherMatchers = other,
            OtherMatchersSig = sig,
            ExtractedMatcherIsAnyValue = extracted is AnyValue,
            OtherMatchersAreAllAnyValue = allAny,
        };
        return true;
    }

    private static bool ExtractHigh(PerArg pa, int argNum, out ExtractData ed)
    {
        if (pa[argNum] is not SplitMatcher split)
        {
            ed = default;
            return false;
        }
        PerArg other = pa.Clone();
        other[argNum] = new SplitMatcher(null, new InvalidHalfValueMatcher(), split.Low);
        string sig = other.Signature();
        other[argNum] = SplitMatcher.Low32BitsMatch(split.Low);
        ed = new ExtractData
        {
            ExtractedMatcher = SplitMatcher.High32BitsMatch(split.High),
            OtherMatchers = other,
            OtherMatchersSig = sig,
            ExtractedMatcherIsAnyValue = split.High is HalfAnyValue,
            OtherMatchersAreAllAnyValue = split.Low is HalfAnyValue && OthersAreAny(other, argNum),
        };
        return true;
    }

    private static bool ExtractLow(PerArg pa, int argNum, out ExtractData ed)
    {
        if (pa[argNum] is not SplitMatcher split)
        {
            ed = default;
            return false;
        }
        PerArg other = pa.Clone();
        other[argNum] = new SplitMatcher(null, split.High, new InvalidHalfValueMatcher());
        string sig = other.Signature();
        other[argNum] = SplitMatcher.High32BitsMatch(split.High);
        ed = new ExtractData
        {
            ExtractedMatcher = SplitMatcher.Low32BitsMatch(split.Low),
            OtherMatchers = other,
            OtherMatchersSig = sig,
            ExtractedMatcherIsAnyValue = split.Low is HalfAnyValue,
            OtherMatchersAreAllAnyValue = split.High is HalfAnyValue && OthersAreAny(other, argNum),
        };
        return true;
    }

    private static bool OthersAreAny(PerArg pa, int skip)
    {
        for (int i = 0; i < PerArg.Length; i++)
        {
            if (i != skip && pa[i] is not AnyValue)
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>
    /// Finds an argument whose matchers repeat across every combination of
    /// the other arguments in an Or of PerArgs, and rewrites the Or as an And
    /// of an Or over that argument and an Or over the rest. See Go's comment
    /// on extractRepeatedMatchers for a worked example.
    /// </summary>
    private static ISyscallRule ExtractRepeatedMatchers(ISyscallRule rule, out bool changed)
    {
        changed = false;
        if (rule is not Or or || or.Count < 2)
        {
            return rule;
        }
        foreach (ISyscallRule sub in or.Rules)
        {
            if (sub is not PerArg)
            {
                return rule;
            }
        }
        var allOtherSigs = new HashSet<string>(or.Count);
        var argExprToOtherSigs = new Dictionary<string, HashSet<string>>(or.Count);
        var sb = new StringBuilder();
        for (int argNum = 0; argNum < PerArg.Length; argNum++)
        {
            foreach (Extractor extract in s_extractors)
            {
                allOtherSigs.Clear();
                argExprToOtherSigs.Clear();
                bool allExtractable = true, allArgAny = true, allOtherAny = true;
                foreach (ISyscallRule sub in or.Rules)
                {
                    if (!extract((PerArg)sub, argNum, out ExtractData ed))
                    {
                        allExtractable = false;
                        break;
                    }
                    allArgAny = allArgAny && ed.ExtractedMatcherIsAnyValue;
                    allOtherAny = allOtherAny && ed.OtherMatchersAreAllAnyValue;
                    ed.ExtractedMatcher.Repr(sb);
                    string repr = sb.ToString();
                    sb.Clear();
                    allOtherSigs.Add(ed.OtherMatchersSig);
                    if (!argExprToOtherSigs.TryGetValue(repr, out HashSet<string>? sigs))
                    {
                        argExprToOtherSigs[repr] = sigs = new HashSet<string>(or.Count);
                    }
                    sigs.Add(ed.OtherMatchersSig);
                }
                if (!allExtractable || allArgAny || allOtherAny)
                {
                    continue;
                }
                bool same = true;
                foreach (HashSet<string> sigs in argExprToOtherSigs.Values)
                {
                    if (!sigs.SetEquals(allOtherSigs))
                    {
                        same = false;
                        break;
                    }
                }
                if (!same)
                {
                    continue;
                }
                // Split the Or into one over argNum and one over the rest;
                // deduplicatePerArgs removes the many duplicates later.
                var argNumMatch = new ISyscallRule[or.Count];
                var otherArgsMatch = new ISyscallRule[or.Count];
                for (int i = 0; i < or.Count; i++)
                {
                    extract((PerArg)or[i], argNum, out ExtractData ed);
                    var onlyArg = new PerArg(new AnyValue(), new AnyValue(), new AnyValue(), new AnyValue(), new AnyValue(), new AnyValue(), new AnyValue());
                    onlyArg[argNum] = ed.ExtractedMatcher;
                    argNumMatch[i] = onlyArg;
                    otherArgsMatch[i] = ed.OtherMatchers;
                }
                ISyscallRule otherOpt = ExtractRepeatedMatchers(new Or(otherArgsMatch), out _);
                changed = true;
                return new And(new Or(argNumMatch), otherOpt);
            }
        }
        return rule;
    }
}
