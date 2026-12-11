package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/bpf"
	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/seccomp/precompiledseccomp"
)

func init() { registerGolden("seccomp", goldenSeccomp) }

// The golden scripts describe rules in a small text format that both the
// oracle and the C# tests parse, so both sides build identical objects:
//
//	rule    := "A" | "O(" rules ")" | "N(" rules ")" | "P(" m,m,m,m,m,m,m ")"
//	m       := "_" (nil) | "*" (AnyValue) | "fd" (NonNegativeFD)
//	         | ("eq"|"ne"|"gt"|"ge"|"lt"|"le") num | "me" num "/" num
//	num     := hex digits | "{name}" (a 32-bit variable) | "[name]" (Values.GetUint64)
//
// O is Or and N is And. A ruleset line is
//
//	rs <action> <vsyscall 0|1> <sysno>=<rule> ...
//
// where sysno is decimal or "{name}". Actions are Go Action strings with
// "-" for Default.

// scParser parses the rule text format.
type scParser struct {
	s    string
	i    int
	vals precompiledseccomp.Values
}

func (p *scParser) peek(prefix string) bool { return strings.HasPrefix(p.s[p.i:], prefix) }

func (p *scParser) expect(t string) {
	if !p.peek(t) {
		panic(fmt.Sprintf("seccomp text: want %q at %d in %q", t, p.i, p.s))
	}
	p.i += len(t)
}

func (p *scParser) num() uint64 {
	switch {
	case p.peek("{"):
		end := strings.IndexByte(p.s[p.i:], '}')
		name := p.s[p.i+1 : p.i+end]
		p.i += end + 1
		v, ok := p.vals[name]
		if !ok {
			panic("seccomp text: unknown variable " + name)
		}
		return uint64(v)
	case p.peek("["):
		end := strings.IndexByte(p.s[p.i:], ']')
		name := p.s[p.i+1 : p.i+end]
		p.i += end + 1
		return p.vals.GetUint64(name)
	}
	j := p.i
	for j < len(p.s) && strings.IndexByte("0123456789abcdef", p.s[j]) >= 0 {
		j++
	}
	v, err := strconv.ParseUint(p.s[p.i:j], 16, 64)
	if err != nil {
		panic(err)
	}
	p.i = j
	return v
}

func (p *scParser) matcher() seccomp.ValueMatcher {
	switch {
	case p.peek("_"):
		p.i++
		return nil
	case p.peek("*"):
		p.i++
		return seccomp.AnyValue{}
	case p.peek("fd"):
		p.i += 2
		return seccomp.NonNegativeFD{}
	}
	op := p.s[p.i : p.i+2]
	p.i += 2
	switch op {
	case "eq":
		return seccomp.EqualTo(p.num())
	case "ne":
		return seccomp.NotEqual(p.num())
	case "gt":
		return seccomp.GreaterThan(p.num())
	case "ge":
		return seccomp.GreaterThanOrEqual(p.num())
	case "lt":
		return seccomp.LessThan(p.num())
	case "le":
		return seccomp.LessThanOrEqual(p.num())
	case "me":
		mask := p.num()
		p.expect("/")
		return seccomp.MaskedEqual(uintptr(mask), uintptr(p.num()))
	}
	panic("seccomp text: bad matcher " + op)
}

func (p *scParser) rule() seccomp.SyscallRule {
	switch {
	case p.peek("A"):
		p.i++
		return seccomp.MatchAll{}
	case p.peek("P("):
		p.i += 2
		var pa seccomp.PerArg
		for k := 0; k < len(pa); k++ {
			if k > 0 {
				p.expect(",")
			}
			pa[k] = p.matcher()
		}
		p.expect(")")
		return pa
	case p.peek("O("), p.peek("N("):
		isOr := p.peek("O(")
		p.i += 2
		var rules []seccomp.SyscallRule
		for !p.peek(")") {
			if len(rules) > 0 {
				p.expect(",")
			}
			rules = append(rules, p.rule())
		}
		p.expect(")")
		if isOr {
			return seccomp.Or(rules)
		}
		return seccomp.And(rules)
	}
	panic(fmt.Sprintf("seccomp text: bad rule at %d in %q", p.i, p.s))
}

func scParseRule(s string, vals precompiledseccomp.Values) seccomp.SyscallRule {
	p := &scParser{s: s, vals: vals}
	r := p.rule()
	if p.i != len(s) {
		panic("seccomp text: trailing data in " + s)
	}
	return r
}

func scParseAction(s string) seccomp.Action {
	if s == "-" {
		return seccomp.Default
	}
	return seccomp.Action(s)
}

// scParseRuleSet parses an "rs" line (without the "rs " prefix).
func scParseRuleSet(line string, vals precompiledseccomp.Values) seccomp.RuleSet {
	f := strings.Fields(line)
	rs := seccomp.RuleSet{Rules: seccomp.NewSyscallRules(), Action: scParseAction(f[0]), Vsyscall: f[1] == "1"}
	for _, e := range f[2:] {
		eq := strings.IndexByte(e, '=')
		var sysno uintptr
		if strings.HasPrefix(e, "{") {
			sysno = uintptr(vals[e[1:eq-1]])
		} else {
			n, err := strconv.ParseUint(e[:eq], 10, 64)
			if err != nil {
				panic(err)
			}
			sysno = uintptr(n)
		}
		rs.Rules.Add(sysno, scParseRule(e[eq+1:], vals))
	}
	return rs
}

// scParseOptions parses an "opt" line: <default> <badarch> <skip> <hot,...|-> <cache 0|1>.
func scParseOptions(line string, cache *seccomp.OptimizedRuleCache) seccomp.ProgramOptions {
	f := strings.Fields(line)
	o := seccomp.ProgramOptions{DefaultAction: scParseAction(f[0]), BadArchAction: scParseAction(f[1]), SkipOptimizations: f[2] == "1"}
	if f[3] != "-" {
		for _, h := range strings.Split(f[3], ",") {
			n, _ := strconv.ParseUint(h, 10, 64)
			o.HotSyscalls = append(o.HotSyscalls, uintptr(n))
		}
	}
	if f[4] == "1" {
		o.RuleCache = cache
	}
	return o
}

// scValues are the interesting argument values of generated matchers.
var scValues = []uint64{0, 1, 2, 3, 4, 7, 0x40, 0x80, 0x800, 0x7fffffff, 0x80000000, 0xffffffff, 0x100000000, 0x1ffffffff, 0xffffffff00000000, 1 << 63, 0xffffffffffffffff}

func scNum(r *rand.Rand) uint64 {
	if r.IntN(6) == 0 {
		return r.Uint64() >> uint(r.IntN(64))
	}
	return scValues[r.IntN(len(scValues))]
}

func scMatcherText(r *rand.Rand) string {
	h := func(v uint64) string { return strconv.FormatUint(v, 16) }
	switch r.IntN(12) {
	case 0:
		return "fd"
	case 1:
		return "ne" + h(scNum(r))
	case 2:
		return "gt" + h(scNum(r))
	case 3:
		return "ge" + h(scNum(r))
	case 4:
		return "lt" + h(scNum(r))
	case 5:
		return "le" + h(scNum(r))
	case 6, 7:
		mask := scNum(r)
		if r.IntN(3) == 0 {
			mask = ^scNum(r) // BitsAllowlist
			return "me" + h(mask) + "/0"
		}
		return "me" + h(mask) + "/" + h(scNum(r)&mask)
	default:
		return "eq" + h(scNum(r))
	}
}

// scPerArgText returns a PerArg with a few argument matchers.
func scPerArgText(r *rand.Rand, fixed map[int]string) string {
	var ms [7]string
	for k := range ms {
		switch r.IntN(4) {
		case 0:
			ms[k] = "*"
		default:
			ms[k] = "_"
		}
	}
	for n := r.IntN(3); n > 0; n-- {
		ms[r.IntN(7)] = scMatcherText(r)
	}
	for k, v := range fixed {
		ms[k] = v
	}
	return "P(" + strings.Join(ms[:], ",") + ")"
}

// scRuleText returns a random rule. Cross products of argument matchers
// exercise extractRepeatedMatchers.
func scRuleText(r *rand.Rand, depth int) string {
	c := r.IntN(100)
	switch {
	case depth > 2 || c < 40:
		return scPerArgText(r, nil)
	case c < 50:
		return "A"
	case c < 65:
		// Cross product over two or three arguments.
		args := r.Perm(7)[:2+r.IntN(2)]
		choices := make([][]string, len(args))
		for i := range choices {
			for n := 1 + r.IntN(3); n > 0; n-- {
				choices[i] = append(choices[i], scMatcherText(r))
			}
		}
		common := map[int]string{}
		if r.IntN(2) == 0 {
			k := r.IntN(7)
			common[k] = scMatcherText(r)
		}
		var subs []string
		var rec func(i int, fixed map[int]string)
		rec = func(i int, fixed map[int]string) {
			if i == len(args) {
				f := map[int]string{}
				for k, v := range common {
					f[k] = v
				}
				for k, v := range fixed {
					f[k] = v
				}
				var ms [7]string
				for k := range ms {
					ms[k] = "*"
					if v, ok := f[k]; ok {
						ms[k] = v
					}
				}
				subs = append(subs, "P("+strings.Join(ms[:], ",")+")")
				return
			}
			for _, ch := range choices[i] {
				f := map[int]string{}
				for k, v := range fixed {
					f[k] = v
				}
				f[args[i]] = ch
				rec(i+1, f)
			}
		}
		rec(0, map[int]string{})
		r.Shuffle(len(subs), func(i, j int) { subs[i], subs[j] = subs[j], subs[i] })
		if r.IntN(3) == 0 && len(subs) > 0 {
			subs = append(subs, subs[r.IntN(len(subs))])
		}
		return "O(" + strings.Join(subs, ",") + ")"
	case c < 88:
		var subs []string
		for n := 1 + r.IntN(4); n > 0; n-- {
			subs = append(subs, scRuleText(r, depth+1))
		}
		return "O(" + strings.Join(subs, ",") + ")"
	default:
		var subs []string
		for n := 1 + r.IntN(3); n > 0; n-- {
			subs = append(subs, scRuleText(r, depth+1))
		}
		return "N(" + strings.Join(subs, ",") + ")"
	}
}

var scActions = []string{"allow", "return_error:0001", "trap", "kill_thread", "log", "trace:0005", "-", "user_notify", "kill_process", "return_error:0026"}

func scRepr(r seccomp.SyscallRule) string {
	var sb strings.Builder
	r.Repr(&sb)
	return sb.String()
}

// scDataBytes marshals d.
func scDataBytes(d linux.SeccompData) []byte {
	b := make([]byte, d.SizeBytes())
	d.MarshalUnsafe(b)
	return b
}

// scMaxUseful bounds the UsefulTestCases that the golden data expands.
const scMaxUseful = 20000

// scTestInputs returns the sorted, deduplicated UsefulTestCases of all rule
// sets with at most scMaxUseful cases, thinned evenly to at most limit entries.
func scTestInputs(sets []seccomp.RuleSet, limit int) [][]byte {
	seen := map[string]bool{}
	var all [][]byte
	for _, rs := range sets {
		if scUsefulCount(rs.Rules) > scMaxUseful {
			continue
		}
		for _, d := range rs.Rules.UsefulTestCases() {
			b := scDataBytes(d)
			if !seen[string(b)] {
				seen[string(b)] = true
				all = append(all, b)
			}
		}
	}
	sort.Slice(all, func(i, j int) bool { return bytes.Compare(all[i], all[j]) < 0 })
	if len(all) <= limit {
		return all
	}
	out := make([][]byte, 0, limit)
	for i := 0; i < limit; i++ {
		out = append(out, all[i*len(all)/limit])
	}
	return out
}

// scUsefulCount returns the number of cases UsefulTestCases would return,
// without building them; the count grows as a product over arguments.
func scUsefulCount(sr seccomp.SyscallRules) uint64 {
	var total uint64
	for _, sysno := range sr.Sysnos() {
		vals := map[int]map[uint64]bool{}
		seen := map[int]map[string]bool{}
		var walk func(seccomp.SyscallRule) seccomp.SyscallRule
		walk = func(r seccomp.SyscallRule) seccomp.SyscallRule {
			r.Recurse(walk)
			pa, ok := r.(seccomp.PerArg)
			if !ok {
				return r
			}
			for k, vm := range pa {
				if vm == nil {
					vm = seccomp.AnyValue{}
				}
				var sb strings.Builder
				vm.Repr(&sb)
				if seen[k] == nil {
					seen[k] = map[string]bool{}
					vals[k] = map[uint64]bool{0: true}
				}
				if seen[k][sb.String()] {
					continue
				}
				seen[k][sb.String()] = true
				for _, v := range vm.InterestingValues() {
					vals[k][v] = true
				}
			}
			return r
		}
		walk(sr.Get(sysno).Copy())
		n := uint64(1)
		for _, vs := range vals {
			n *= uint64(len(vs))
			if n > 1<<40 {
				return n
			}
		}
		total += n
	}
	return total
}

// scSortedCasesHash returns the count and sha256 of a rule set's sorted UsefulTestCases.
func scSortedCasesHash(sr seccomp.SyscallRules) (int, string) {
	var all [][]byte
	for _, d := range sr.UsefulTestCases() {
		all = append(all, scDataBytes(d))
	}
	sort.Slice(all, func(i, j int) bool { return bytes.Compare(all[i], all[j]) < 0 })
	h := sha256.New()
	for _, b := range all {
		h.Write(b)
	}
	return len(all), hex.EncodeToString(h.Sum(nil))
}

func scPanicText(fn func()) (msg string) {
	defer func() {
		if p := recover(); p != nil {
			msg = fmt.Sprint(p)
		}
	}()
	fn()
	return ""
}

// scRandomCase returns the "opt" and "rs" lines of a random build case.
func scRandomCase(r *rand.Rand) (string, []string) {
	defaults := []string{"return_error:0026", "kill_process", "-", "trap"}
	badArch := []string{"kill_process", "kill_thread", "-"}
	pool := []int{0, 1, 2, 3, 4, 5, 8, 9, 10, 11, 12, 13, 16, 17, 20, 21, 22, 23, 24, 28, 39, 41, 60, 62, 72, 202, 228, 230, 231, 232, 257, 318, 435, 1000}
	nSets := 1 + r.IntN(3)
	var lines []string
	var used []int // non-vsyscall sysnos, in first-use order
	conflict := r.IntN(25) == 0
	for s := 0; s < nSets; s++ {
		vsys := r.IntN(8) == 0
		var entries []string
		for n := 1 + r.IntN(12); n > 0; n-- {
			sysno := pool[r.IntN(len(pool))]
			if vsys {
				sysno = 300 + r.IntN(6)
				if conflict && len(used) > 0 {
					// Exactly one conflicting sysno keeps Go's error independent of map order.
					sysno = used[0]
					conflict = false
				}
			} else {
				used = append(used, sysno)
			}
			entries = append(entries, fmt.Sprintf("%d=%s", sysno, scRuleText(r, 0)))
		}
		v := "0"
		if vsys {
			v = "1"
		}
		lines = append(lines, fmt.Sprintf("%s %s %s", scActions[r.IntN(len(scActions)-2)], v, strings.Join(entries, " ")))
	}
	hot := "-"
	if r.IntN(3) == 0 {
		var hs []string
		for n := 1 + r.IntN(4); n > 0; n-- {
			hs = append(hs, strconv.Itoa(pool[r.IntN(len(pool))]))
		}
		hot = strings.Join(hs, ",")
	}
	skip, cache := "0", "0"
	if r.IntN(4) == 0 {
		skip = "1"
	}
	if r.IntN(2) == 0 {
		cache = "1"
	}
	opt := fmt.Sprintf("%s %s %s %s %s", defaults[r.IntN(len(defaults))], badArch[r.IntN(len(badArch))], skip, hot, cache)
	return opt, lines
}

// scRealisticOpt and scRealisticRules describe the filter of the
// seccomp benchmarks, modelled on the sentry's host filters.
const scRealisticOpt = "return_error:0026 kill_process 0 202,0,1,232 0"

var scRealisticRules = []string{
	"return_error:0001 0 101=A 62=P(*,eq9,_,_,_,_,_)",
	"allow 0 " + strings.Join([]string{
		"0=A", "1=A", "3=A", "7=A", "8=A",
		"9=O(P(*,*,me7/3,eq22,_,_,_),P(*,*,me7/1,eq22,_,_,_),P(*,*,me7/3,eq32,_,_,_),P(*,*,me7/1,eq32,_,_,_))",
		"10=P(*,*,le7,_,_,_,_)", "11=A", "13=A", "14=A",
		"16=O(P(fd,eq5401,_,_,_,_,_),P(fd,eq5413,_,_,_,_,_),P(fd,eq541b,_,_,_,_,_))",
		"17=A", "18=A", "19=A", "20=A", "24=A",
		"28=P(*,*,eq4,_,_,_,_)", "39=A",
		"41=O(P(eq1,mefffffffffff7f7fe/0,eq0,_,_,_,_),P(eq2,eq80801,eq0,_,_,_,_),P(eqa,eq80801,eq0,_,_,_,_))",
		"45=P(fd,*,*,eq40,_,_,_)", "46=P(fd,*,eq40,_,_,_,_)", "47=P(fd,*,eq40,_,_,_,_)",
		"56=P(eq50f00,*,*,*,*,*,_)", "60=A",
		"72=O(P(*,eq1,_,_,_,_,_),P(*,eq2,_,_,_,_,_),P(*,eq3,_,_,_,_,_),P(*,eq406,_,_,_,_,_))",
		"186=A",
		"202=O(P(*,eq80,_,_,_,_,_),P(*,eq81,_,_,_,_,_),P(*,eq89,*,*,eq0,eqffffffff,_),P(*,eq189,*,*,eq0,eqffffffff,_))",
		"228=A", "230=P(gt0,ne1,_,_,_,_,_)", "232=A", "233=P(*,ge1,*,_,_,_,_)",
		"257=P(*,*,me3/0,_,_,_,_)", "262=P(*,*,*,eq1000,_,_,_)", "281=A",
		"293=P(*,eq80800,_,_,_,_,_)", "318=P(*,*,lt2,_,_,_,_)",
	}, " "),
}

// scRealisticProgram builds the benchmark filter with the real pkg/seccomp.
func scRealisticProgram() *seccomp.Program {
	var sets []seccomp.RuleSet
	for _, l := range scRealisticRules {
		sets = append(sets, scParseRuleSet(l, nil))
	}
	return &seccomp.Program{RuleSets: sets, Options: scParseOptions(scRealisticOpt, nil)}
}

// goldenSeccomp writes the pkg/seccomp vectors:
//
//	matchers.txt     String, Repr, and InterestingValues of value matchers
//	rules.txt        rule String and Repr before and after OptimizeSyscalls
//	builds.txt       Program.Build output and its results over SeccompData
//	actions.txt      Action Code, String, and BPF
//	single.txt       SyscallRules.ForSingleArgument
//	precompiled.txt  precompiledseccomp Precompile, Expr, and RenderInstructions
//	bench_rules.txt  the benchmark filter, as text, and its built bytecode
func goldenSeccomp(dir string) error {
	steps := []func(string) error{scGoldenMatchers, scGoldenRules, scGoldenBuilds, scGoldenActions, scGoldenSingle, scGoldenPrecompiled, scGoldenBench}
	for _, s := range steps {
		if err := s(dir); err != nil {
			return err
		}
	}
	return nil
}

func scU64List(vs []uint64) string {
	var s []string
	for _, v := range vs {
		s = append(s, strconv.FormatUint(v, 16))
	}
	return strings.Join(s, ",")
}

// scGoldenMatchers writes "m <token> | <String> | <Repr> | <InterestingValues>".
func scGoldenMatchers(dir string) error {
	r := rand.New(rand.NewPCG(81, 82))
	toks := []string{"*", "fd", "eq0", "ne0", "me0/0", "meffffffff/0", "meffffffffffffffff/3", "me0/0", "gt0", "lt0"}
	for i := 0; i < 400; i++ {
		toks = append(toks, scMatcherText(r))
	}
	return createText(filepath.Join(dir, "matchers.txt"), func(w *bufio.Writer) {
		for _, t := range toks {
			vm := scParseRule("P("+t+",_,_,_,_,_,_)", nil).(seccomp.PerArg)[0]
			var sb strings.Builder
			vm.Repr(&sb)
			fmt.Fprintf(w, "m %s|%s|%s|%s\n", t, vm.String(), sb.String(), scU64List(vm.InterestingValues()))
		}
	})
}

// scGoldenRules writes, per rule: "r <text>", "s <String>", "p <Repr>",
// "o <optimized String>", "q <optimized Repr>". Odd rules go through a
// shared OptimizedRuleCache, and some are optimized twice to hit it.
func scGoldenRules(dir string) error {
	r := rand.New(rand.NewPCG(83, 84))
	var cache seccomp.OptimizedRuleCache
	texts := []string{"A", "O(A)", "N(A)", "N(A,A)", "O(P(_,_,_,_,_,_,_))", "P(*,*,*,*,*,*,*)", "P(me0/0,meffffffff/1,me80000000/0,_,_,_,_)",
		"O(P(eq1,eq2,_,_,_,_,_),P(eq3,eq2,_,_,_,_,_),P(eq1,eq4,_,_,_,_,_),P(eq3,eq4,_,_,_,_,_))",
		"O(O(A,P(eq1,_,_,_,_,_,_)),N(N(P(eq2,_,_,_,_,_,_))))"}
	for i := 0; i < 700; i++ {
		texts = append(texts, scRuleText(r, 0))
	}
	return createText(filepath.Join(dir, "rules.txt"), func(w *bufio.Writer) {
		for i, t := range texts {
			rule := scParseRule(t, nil)
			fmt.Fprintf(w, "r %s\ns %s\np %s\n", t, rule.String(), scRepr(rule))
			var c *seccomp.OptimizedRuleCache
			if i%2 == 1 {
				c = &cache
			}
			opt := seccomp.OptimizeSyscalls(rule, c)
			fmt.Fprintf(w, "o %s\nq %s\n", opt.String(), scRepr(opt))
			if i%5 == 1 {
				again := seccomp.OptimizeSyscalls(scParseRule(t, nil), c)
				fmt.Fprintf(w, "q %s\n", scRepr(again))
			}
		}
	})
}

// scGoldenBuilds writes one block per case:
//
//	case <n>
//	opt <line>
//	rs <line>                   (one per rule set)
//	str <SyscallRules.String() of each rule set, newlines as "|">
//	tc <count> <sha256>         sorted UsefulTestCases of each rule set,
//	                            or "tc skip" past scMaxUseful cases
//	ok <hex> <before> <after> | err <message> | panic <message>
//	in <hex>                    extra random inputs
//	res <results>               Exec results over the test inputs, then the extra inputs
//	again same | again <hex>    a second Build of the same Program
func scGoldenBuilds(dir string) error {
	r := rand.New(rand.NewPCG(85, 86))
	var cache seccomp.OptimizedRuleCache
	type tcase struct {
		opt   string
		lines []string
	}
	cases := []tcase{
		{scRealisticOpt, scRealisticRules},
		{"- - 0 - 0", []string{"allow 0 1=A"}},
		{"kill_process kill_process 0 - 0", []string{"allow 1 1=A 2=P(eq1,_,_,_,_,_,_)"}},
		{"kill_process kill_process 0 - 0", []string{"allow 0 1=A", "trap 1 1=A"}},
		{"trap - 0 0,1,2 0", []string{"allow 0 0=A 1=A 2=A 3=A 4=A 5=A 6=A 7=A 8=A 9=A 10=A", "log 0 0=A 4=P(eq1,_,_,_,_,_,_)"}},
		{"- - 1 - 0", []string{"allow 0 4294967295=A 0=P(eqffffffffffffffff,_,_,_,_,_,_)"}},
	}
	for i := 0; i < 220; i++ {
		opt, lines := scRandomCase(r)
		cases = append(cases, tcase{opt, lines})
	}
	return createText(filepath.Join(dir, "builds.txt"), func(w *bufio.Writer) {
		for n, c := range cases {
			fmt.Fprintf(w, "case %d\nopt %s\n", n, c.opt)
			var sets []seccomp.RuleSet
			for _, l := range c.lines {
				fmt.Fprintf(w, "rs %s\n", l)
				sets = append(sets, scParseRuleSet(l, nil))
			}
			for _, rs := range sets {
				fmt.Fprintf(w, "str %s\n", strings.ReplaceAll(rs.Rules.String(), "\n", "|"))
				if n := scUsefulCount(rs.Rules); n > scMaxUseful {
					fmt.Fprintf(w, "tc skip\n")
					continue
				}
				cnt, h := scSortedCasesHash(rs.Rules)
				fmt.Fprintf(w, "tc %d %s\n", cnt, h)
			}
			// Inputs come from the rules before Build, which may rewrite them.
			inputs := scTestInputs(sets, 150)
			prog := &seccomp.Program{RuleSets: sets, Options: scParseOptions(c.opt, &cache)}
			var insns []bpf.Instruction
			var stats seccomp.BuildStats
			var err error
			if msg := scPanicText(func() { insns, stats, err = prog.Build() }); msg != "" {
				fmt.Fprintf(w, "panic %s\n", msg)
				continue
			}
			if err != nil {
				fmt.Fprintf(w, "err %v\n", err)
				continue
			}
			fmt.Fprintf(w, "ok %s %d %d\n", bpfHex(insns), stats.SizeBeforeOptimizations, stats.SizeAfterOptimizations)
			for k := 0; k < 8; k++ {
				d := bpfSeccompData(1, uint64(1000*n+k))[0]
				if k%2 == 0 {
					d.Arch = seccomp.LINUX_AUDIT_ARCH
				}
				b := scDataBytes(d)
				fmt.Fprintf(w, "in %s\n", hex.EncodeToString(b))
				inputs = append(inputs, b)
			}
			p, err := bpf.Compile(insns, false)
			if err != nil {
				panic(err)
			}
			var res []string
			for _, in := range inputs {
				res = append(res, bpfResult(bpf.Exec[bpf.NativeEndian](p, in)))
			}
			fmt.Fprintf(w, "res %s\n", strings.Join(res, ","))
			again, _, err := prog.Build()
			if err != nil {
				panic(err)
			}
			if bpfHex(again) == bpfHex(insns) {
				fmt.Fprintf(w, "again same\n")
			} else {
				fmt.Fprintf(w, "again %s\n", bpfHex(again))
			}
		}
	})
}

// scGoldenActions writes "a <action> | <String> | <BPF(default) or panic> | <Code(0x2a)>".
func scGoldenActions(dir string) error {
	actions := append([]string(nil), scActions...)
	actions = append(actions, "allow:0001", "return_error:zz", "return_error:10000", "bogus", "trace", "trace:ffff", "return_error:ab:cd", ":0001", "-:0001")
	return createText(filepath.Join(dir, "actions.txt"), func(w *bufio.Writer) {
		for _, s := range actions {
			a := scParseAction(s)
			var bpfText string
			if msg := scPanicText(func() { bpfText = fmt.Sprint(uint32(a.BPF(linux.SECCOMP_RET_ERRNO | 0x26))) }); msg != "" {
				bpfText = "panic " + msg
			}
			fmt.Fprintf(w, "a %s|%s|%s|%s\n", s, a.String(), bpfText, a.Code(0x2a))
		}
	})
}

// scGoldenSingle writes ForSingleArgument results:
// "f <sysno> <arg> <rule>|<visited matchers>|<error or ->".
// The callback rejects NotEqual matchers.
func scGoldenSingle(dir string) error {
	r := rand.New(rand.NewPCG(87, 88))
	return createText(filepath.Join(dir, "single.txt"), func(w *bufio.Writer) {
		for i := 0; i < 300; i++ {
			text := scRuleText(r, 0)
			if i%7 == 0 {
				text = "O(" + text + ",A)"
			}
			sr := seccomp.NewSyscallRules().Add(5, scParseRule(text, nil))
			sysno := uintptr(5)
			if i%11 == 0 {
				sysno = 6
			}
			arg := r.IntN(8)
			if i%13 == 0 {
				arg = -1
			}
			var seen []string
			err := sr.ForSingleArgument(sysno, arg, func(vm seccomp.ValueMatcher) error {
				seen = append(seen, fmt.Sprint(vm))
				if _, ok := vm.(seccomp.NotEqual); ok {
					return fmt.Errorf("no NotEqual")
				}
				return nil
			})
			e := "-"
			if err != nil {
				e = err.Error()
			}
			fmt.Fprintf(w, "f %d %d %s|%s|%s\n", sysno, arg, text, strings.Join(seen, ";"), e)
		}
	})
}

// scPrecompiledTemplate is a precompile case: variable names, an "opt"
// line, and "rs" lines with variable references.
type scPrecompiledTemplate struct {
	name  string
	vars  []string
	opt   string
	lines []string
}

var scPrecompiledTemplates = []scPrecompiledTemplate{
	{"plain", nil, "kill_process - 0 - 0", []string{"allow 0 1=A 2=P(eq5,_,_,_,_,_,_)"}},
	{"fd", []string{"fd"}, "kill_process - 0 - 0", []string{"allow 0 0=P(eq{fd},_,_,_,_,_,_) 1=P(eq{fd},*,_,_,_,_,_) 3=A"}},
	{"two", []string{"b", "a"}, "return_error:0001 kill_thread 0 - 0", []string{"allow 0 7=O(P(eq{a},_,_,_,_,_,_),P(eq{b},_,_,_,_,_,_)) 9=P(*,eq{b},_,_,_,_,_)"}},
	{"addr64", []string{"addr_high32bits", "addr_low32bits"}, "kill_process - 0 - 0", []string{"allow 0 9=P(eq[addr],_,_,_,_,_,_) 11=A"}},
	{"optimized_away", []string{"x"}, "kill_process - 0 - 0", []string{"allow 0 4=O(A,P(eq{x},_,_,_,_,_,_))"}},
	{"unused", []string{"x"}, "kill_process - 0 - 0", []string{"allow 0 4=A"}},
	{"dupe", []string{"x", "x"}, "kill_process - 0 - 0", []string{"allow 0 4=A"}},
	{"sysvars", []string{"sysno_foo", "sysno_bar", "flag"}, "kill_process - 0 - 0", []string{"allow 0 {sysno_bar}=A {sysno_foo}=P(eq{flag},_,_,_,_,_,_) 3=A 60=A"}},
	{"sysvar_conflict", []string{"sysno_foo"}, "kill_process - 0 - 0", []string{"allow 0 {sysno_foo}=A 600=A"}},
}

// scPrecompileFn returns the Precompile callback for a template.
func scPrecompileFn(t scPrecompiledTemplate) func(precompiledseccomp.Values) *seccomp.Program {
	return func(vals precompiledseccomp.Values) *seccomp.Program {
		var sets []seccomp.RuleSet
		for _, l := range t.lines {
			sets = append(sets, scParseRuleSet(l, vals))
		}
		return &seccomp.Program{RuleSets: sets, Options: scParseOptions(t.opt, nil)}
	}
}

func scValuesText(v precompiledseccomp.Values) string {
	var keys []string
	for k := range v {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, v[k]))
	}
	if parts == nil {
		return "-"
	}
	return strings.Join(parts, ",")
}

// scGoldenPrecompiled writes, per template: "t <name>", then
// "pre err <msg>" or "pre ok <hex of Expr>", then for each value set
// "render <values> ok <hex>" or "render <values> err <msg>".
func scGoldenPrecompiled(dir string) error {
	return createText(filepath.Join(dir, "precompiled.txt"), func(w *bufio.Writer) {
		for _, t := range scPrecompiledTemplates {
			fmt.Fprintf(w, "t %s\n", t.name)
			p, err := precompiledseccomp.Precompile(t.name, t.vars, scPrecompileFn(t))
			if err != nil {
				fmt.Fprintf(w, "pre err %v\n", err)
				continue
			}
			fmt.Fprintf(w, "pre ok %s\n", hex.EncodeToString([]byte(p.Expr("\t", "precompiledseccomp"))))
			fmt.Fprintf(w, "case %s\n", hex.EncodeToString([]byte(p.SwitchCase("pcs"))))
			var sets []precompiledseccomp.Values
			base := precompiledseccomp.Values{}
			for i, v := range t.vars {
				base[v] = uint32(7 + 3*i)
				if strings.HasPrefix(v, "sysno_") {
					base[v] = uint32(500 + 10*i)
				}
			}
			sets = append(sets, base)
			bad := base.Copy()
			bad["extra"] = 1
			sets = append(sets, bad)
			if len(t.vars) > 0 {
				missing := base.Copy()
				delete(missing, t.vars[0])
				missing["other"] = 3
				sets = append(sets, missing)
			}
			for _, v := range t.vars {
				if strings.HasPrefix(v, "sysno_") {
					low := base.Copy()
					low[v] = 499
					sets = append(sets, low)
					swap := base.Copy()
					swap["sysno_bar"], swap["sysno_foo"] = base["sysno_foo"], base["sysno_bar"]
					sets = append(sets, swap)
					break
				}
			}
			for _, v := range sets {
				insns, err := p.RenderInstructions(v.Copy())
				if err != nil {
					fmt.Fprintf(w, "render %s err %v\n", scValuesText(v), err)
					continue
				}
				fmt.Fprintf(w, "render %s ok %s\n", scValuesText(v), bpfHex(insns))
			}
		}
	})
}

// scBenchInputs returns the 16 SeccompData inputs of BenchmarkSeccomp.
func scBenchInputs() [][]byte {
	var out [][]byte
	for _, d := range bpfSeccompData(16, 99) {
		out = append(out, scDataBytes(d))
	}
	return out
}

// scGoldenBench writes bench_rules.txt (opt and rs lines) and
// bench_filter.bin (the built filter).
func scGoldenBench(dir string) error {
	if err := createText(filepath.Join(dir, "bench_rules.txt"), func(w *bufio.Writer) {
		fmt.Fprintf(w, "opt %s\n", scRealisticOpt)
		for _, l := range scRealisticRules {
			fmt.Fprintf(w, "rs %s\n", l)
		}
	}); err != nil {
		return err
	}
	insns, _, err := scRealisticProgram().Build()
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "bench_filter.bin"), bpf.ToBytecode(insns), 0o644)
}
