package main

// Golden data for runsc/boot/filter and runsc/boot/filter/config, the
// seccomp allow-list of the Sentry.
//
//   - amd64.txt comes from the real config package on the linux/amd64
//     oracle host. It holds every component rule set in the rule text
//     format of golden_seccomp.go, then one entry per option combination
//     that optionsToPrecompile expands (without kvm and slimvm, which the
//     port lacks): the config key, the warnings, the variable names, and
//     either the panic text or hashes of the merged rules and of the
//     compiled BPF program. A few combinations also print
//     their merged rules in full.
//   - arm64.txt comes from bootfiltershadow, a copy of the config sources
//     with the arm64 build files, built on the amd64 host against the arm64
//     constants of internal/xsys/unix. It holds the rule sets that the
//     config, tpuproxy, rdmaproxy and plugin packages own.
//
// Variables are pinned: the key at sorted position i holds 0x40+3*i.

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/constant"
	"go/types"
	"os"
	"path/filepath"
	"sort"
	"strings"
	_ "unsafe" // for go:linkname

	"golang.org/x/tools/go/packages"

	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/seccomp/precompiledseccomp"
	"z.gfire.dev/gvx/pkg/sentry/devices/rdmaproxy"
	"z.gfire.dev/gvx/pkg/sentry/devices/tpuproxy"
	"z.gfire.dev/gvx/pkg/sentry/socket/plugin"
	"z.gfire.dev/gvx/runsc/boot/filter"
	"z.gfire.dev/gvx/runsc/boot/filter/config"
)

func init() { registerGolden("bootfilter", goldenBootFilter) }

//go:linkname bfRules z.gfire.dev/gvx/runsc/boot/filter/config.rules
func bfRules(opt config.Options, vars precompiledseccomp.Values) (seccomp.SyscallRules, seccomp.SyscallRules)

//go:linkname bfOptionsToPrecompile z.gfire.dev/gvx/runsc/boot/filter/config.optionsToPrecompile
func bfOptionsToPrecompile() ([]config.Options, error)

//go:linkname bfHostInetFilters z.gfire.dev/gvx/runsc/boot/filter/config.hostInetFilters
func bfHostInetFilters(allowRawSockets bool) seccomp.SyscallRules

//go:linkname bfHostFilesystemFilters z.gfire.dev/gvx/runsc/boot/filter/config.hostFilesystemFilters
func bfHostFilesystemFilters(access config.HostFSAccess, vars precompiledseccomp.Values) seccomp.SyscallRules

//go:linkname bfProfileFilters z.gfire.dev/gvx/runsc/boot/filter/config.profileFilters
func bfProfileFilters() seccomp.SyscallRules

//go:linkname bfCPUProfilerFilters z.gfire.dev/gvx/runsc/boot/filter/config.cpuProfilerFilters
func bfCPUProfilerFilters() seccomp.SyscallRules

//go:linkname bfCgoFilters z.gfire.dev/gvx/runsc/boot/filter/config.cgoFilters
func bfCgoFilters() seccomp.SyscallRules

//go:linkname bfSelfPIDFilters z.gfire.dev/gvx/runsc/boot/filter/config.selfPIDFilters
func bfSelfPIDFilters(pid uint64) seccomp.SyscallRules

//go:linkname bfControlServerFilters z.gfire.dev/gvx/runsc/boot/filter/config.controlServerFilters
func bfControlServerFilters(fd uint32) seccomp.SyscallRules

//go:linkname bfInstrumentationFilters z.gfire.dev/gvx/runsc/boot/filter/config.instrumentationFilters
func bfInstrumentationFilters() seccomp.SyscallRules

//go:linkname bfAllowedSyscalls z.gfire.dev/gvx/runsc/boot/filter/config.allowedSyscalls
var bfAllowedSyscalls seccomp.SyscallRules

func goldenBootFilter(dir string) error {
	if err := bootFilterAmd64(filepath.Join(dir, "amd64.txt")); err != nil {
		return err
	}
	return bootFilterArm64(filepath.Join(dir, "arm64.txt"))
}

// bfMatcherText formats a value matcher in the rule text format.
func bfMatcherText(vm seccomp.ValueMatcher) string {
	switch m := vm.(type) {
	case nil:
		return "_"
	case seccomp.AnyValue:
		return "*"
	case seccomp.NonNegativeFD:
		return "fd"
	case seccomp.EqualTo:
		return fmt.Sprintf("eq%x", uint64(m))
	case seccomp.NotEqual:
		return fmt.Sprintf("ne%x", uint64(m))
	case seccomp.GreaterThan:
		return fmt.Sprintf("gt%x", uint64(m))
	case seccomp.GreaterThanOrEqual:
		return fmt.Sprintf("ge%x", uint64(m))
	case seccomp.LessThan:
		return fmt.Sprintf("lt%x", uint64(m))
	case seccomp.LessThanOrEqual:
		return fmt.Sprintf("le%x", uint64(m))
	}
	// maskedEqual is unexported; its Repr is "& <mask> == <value>".
	var sb strings.Builder
	vm.Repr(&sb)
	var mask, value uint64
	if _, err := fmt.Sscanf(sb.String(), "& %v == %v", &mask, &value); err != nil {
		panic(fmt.Sprintf("bootfilter: matcher %T %q: %v", vm, sb.String(), err))
	}
	return fmt.Sprintf("me%x/%x", mask, value)
}

// bfRuleText formats a syscall rule in the rule text format.
func bfRuleText(r seccomp.SyscallRule) string {
	switch v := r.(type) {
	case seccomp.MatchAll:
		return "A"
	case seccomp.PerArg:
		parts := make([]string, len(v))
		for i, m := range v {
			parts[i] = bfMatcherText(m)
		}
		return "P(" + strings.Join(parts, ",") + ")"
	case seccomp.Or:
		parts := make([]string, len(v))
		for i, s := range v {
			parts[i] = bfRuleText(s)
		}
		return "O(" + strings.Join(parts, ",") + ")"
	case seccomp.And:
		parts := make([]string, len(v))
		for i, s := range v {
			parts[i] = bfRuleText(s)
		}
		return "N(" + strings.Join(parts, ",") + ")"
	}
	panic(fmt.Sprintf("bootfilter: rule %T", r))
}

// bfRulesText formats rules as "<sysno>=<rule>" entries in sysno order.
func bfRulesText(sr seccomp.SyscallRules) string {
	var parts []string
	for _, sysno := range sr.Sysnos() {
		parts = append(parts, fmt.Sprintf("%d=%s", sysno, bfRuleText(sr.Get(sysno))))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, " ")
}

func bfHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:8])
}

// bfPinnedVars returns opt.Vars() with every value replaced by 0x40+3*i,
// where i is the key's position in sorted order.
func bfPinnedVars(vars precompiledseccomp.Values) (precompiledseccomp.Values, []string) {
	var names []string
	for n := range vars {
		names = append(names, n)
	}
	sort.Strings(names)
	out := precompiledseccomp.Values{}
	for i, n := range names {
		out[n] = uint32(0x40 + 3*i)
	}
	return out, names
}

func bfPanicText(fn func()) (msg string) {
	defer func() {
		if p := recover(); p != nil {
			msg = fmt.Sprint(p)
		}
	}()
	fn()
	return ""
}

func bfHostFSName(a config.HostFSAccess) string { return a.String() }

// bootFilterAmd64 writes amd64.txt:
//
//	access <n> <String()>
//	rules <name> <rules>                   a component rule set
//	opt <i> <key> <warnings> <var names>  key and warnings with ' ' as ','
//	panic <i> <text>                       when the rules panic
//	built <i> <allow hash> <deny hash> <hot> <insn count> <bpf hash>
//	full <i> <rules>                       the merged allow rules of some options
func bootFilterAmd64(path string) error {
	var ferr error
	err := createText(path, func(w *bufio.Writer) {
		for a := config.HostFSNone; a <= config.HostFSReadWrite+1; a++ {
			fmt.Fprintf(w, "access %d %s\n", int(a), bfHostFSName(a))
		}
		vars := precompiledseccomp.Values{"proc_self_fd": 7}
		for _, r := range []struct {
			name  string
			rules seccomp.SyscallRules
		}{
			{"allowed", bfAllowedSyscalls},
			{"selfpid", bfSelfPIDFilters(4242)},
			{"control", bfControlServerFilters(10)},
			{"instrumentation", bfInstrumentationFilters()},
			{"hostinet", bfHostInetFilters(false)},
			{"hostinetraw", bfHostInetFilters(true)},
			{"profile", bfProfileFilters()},
			{"cpuprofiler", bfCPUProfilerFilters()},
			{"hostfs-none", bfHostFilesystemFilters(config.HostFSNone, vars)},
			{"hostfs-readonly", bfHostFilesystemFilters(config.HostFSReadOnly, vars)},
			{"hostfs-readwriteexistingfiles", bfHostFilesystemFilters(config.HostFSReadWriteExistingFiles, vars)},
			{"hostfs-readwrite", bfHostFilesystemFilters(config.HostFSReadWrite, vars)},
			{"tpuproxy", tpuproxy.Filters()},
			{"rdmaproxy", rdmaproxy.Filters()},
			{"cgo", bfCgoFilters()},
			{"plugin", plugin.SeccompFilters()},
			{"deny", seccomp.DenyNewExecMappings},
		} {
			fmt.Fprintf(w, "rules %s %s\n", r.name, bfRulesText(r.rules))
		}
		fmt.Fprintf(w, "nvproxy %s\n", bfPanicText(func() { bfRules(config.Options{NVProxy: true}, precompiledseccomp.Values{}) }))
		fmt.Fprintf(w, "precompiled %d %v\n", len(filter.ListPrecompiled()), filter.PrecompilationDisabledAtBuildTime)
		fmt.Fprintf(w, "vendor %q\n", filter.HostVendorSyscalls().Key())

		all, err := bfOptionsToPrecompile()
		if err != nil {
			ferr = err
			return
		}
		// The port does not have the kvm and slimvm engines (CLAUDE.md,
		// docs/port/divergences.md), so their combinations are left out.
		var opts []config.Options
		for _, opt := range all {
			if k := opt.Platform.ConfigKey(); k != "kvm" && k != "slimvm" {
				opts = append(opts, opt)
			}
		}
		for i, opt := range opts {
			warnings := "-"
			if ws := config.Warnings(opt); len(ws) > 0 {
				warnings = strings.ReplaceAll(strings.Join(ws, "|"), " ", "_")
			}
			pinned, names := bfPinnedVars(opt.Vars())
			fmt.Fprintf(w, "opt %d %s %s %s\n", i, strings.ReplaceAll(opt.ConfigKey(), " ", ","), warnings, strings.Join(names, ","))
			var rules, deny seccomp.SyscallRules
			if msg := bfPanicText(func() { rules, deny = bfRules(opt, pinned) }); msg != "" {
				fmt.Fprintf(w, "panic %d %s\n", i, msg)
				continue
			}
			allowText := bfRulesText(rules)
			hot := config.SeccompOptions(opt).HotSyscalls
			hs := make([]string, len(hot))
			for k, h := range hot {
				hs[k] = fmt.Sprint(h)
			}
			p := &seccomp.Program{
				RuleSets: []seccomp.RuleSet{
					{Rules: deny.Copy()},
					{Rules: rules.Copy(), Action: seccomp.Allow},
				},
				Options: config.SeccompOptions(opt),
			}
			insns, _, err := p.Build()
			if err != nil {
				ferr = fmt.Errorf("build %s: %w", opt.ConfigKey(), err)
				return
			}
			out := make([]goferfsInsn, len(insns))
			for k, in := range insns {
				out[k] = goferfsInsn{in.OpCode, in.JumpIfTrue, in.JumpIfFalse, in.K}
			}
			fmt.Fprintf(w, "built %d %s %s %s %d %s\n", i, bfHash(allowText), bfHash(bfRulesText(deny)), strings.Join(hs, ","), len(insns), bfHash(goferfsInsns(out)))
			if i%97 == 0 {
				fmt.Fprintf(w, "full %d %s\n", i, allowText)
			}
		}
	})
	if err != nil {
		return err
	}
	return ferr
}

// bfArm64Files lists the files of runsc/boot/filter/config that the arm64
// shadow compiles: the linux/arm64 build without instrumentation, nvproxy,
// or the precompile list.
var bfArm64Files = []string{
	"config.go", "config_main.go", "config_arm64.go", "config_cgo.go", "config_profile.go",
	"extra_filters.go", "extra_filters_hostinet.go", "nvproxy_stub_xplat.go",
}

// bfShadowModule sits under z.gfire.dev/gvx so the copies may import the
// internal packages of the tree.
const bfShadowModule = "z.gfire.dev/gvx/bootfiltershadow"

// bootFilterArm64 writes arm64.txt through the arm64 shadow. The copies keep
// their code; their x/sys/unix import names a generated package of the
// linux/arm64 constants, and runtime.GOARCH reads "arm64".
func bootFilterArm64(path string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	refs := filepath.Join(oracleDir, "..", ".references")
	tmp, err := os.MkdirTemp(oracleDir, "bootfiltershadow_tmp_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	mod, err := os.ReadFile(filepath.Join(oracleDir, "go.mod"))
	if err != nil {
		return err
	}
	m := strings.Replace(string(mod), "module gvx.oracle\n", "module "+bfShadowModule+"\n", 1)
	m = strings.Replace(m, "=> ../.references", "=> "+refs, 1)
	if err := os.WriteFile(filepath.Join(tmp, "go.mod"), []byte(m), 0o644); err != nil {
		return err
	}
	sum, err := os.ReadFile(filepath.Join(oracleDir, "go.sum"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, "go.sum"), sum, 0o644); err != nil {
		return err
	}

	// The arm64 constants of internal/xsys/unix.
	cfg := &packages.Config{
		Mode: packages.NeedTypes | packages.NeedName,
		Env:  append(os.Environ(), "GOOS=linux", "GOARCH=arm64", "CGO_ENABLED=0"),
	}
	pkgs, err := packages.Load(cfg, "z.gfire.dev/gvx/internal/xsys/unix")
	if err != nil {
		return err
	}
	if len(pkgs) != 1 || len(pkgs[0].Errors) > 0 {
		return fmt.Errorf("load unix/arm64: %v", pkgs[0].Errors)
	}
	var consts strings.Builder
	consts.WriteString("package unix\n\n")
	scope := pkgs[0].Types.Scope()
	for _, name := range scope.Names() {
		c, ok := scope.Lookup(name).(*types.Const)
		if !ok || !c.Exported() || c.Val().Kind() != constant.Int {
			continue
		}
		fmt.Fprintf(&consts, "const %s = %s\n", name, c.Val().ExactString())
	}
	if err := os.MkdirAll(filepath.Join(tmp, "unix"), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, "unix", "unix.go"), []byte(consts.String()), 0o644); err != nil {
		return err
	}

	// The config package, as package main.
	write := func(src, dst string, rewrite func(string) string) error {
		b, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		s := buildLine.ReplaceAllString(string(b), "")
		s = strings.Replace(s, "\"z.gfire.dev/gvx/internal/xsys/unix\"", "\""+bfShadowModule+"/unix\"", 1)
		if rewrite != nil {
			s = rewrite(s)
		}
		return os.WriteFile(dst, []byte(s), 0o644)
	}
	cdir := filepath.Join(refs, "runsc", "boot", "filter", "config")
	for _, name := range bfArm64Files {
		err := write(filepath.Join(cdir, name), filepath.Join(tmp, strings.TrimSuffix(name, ".go")+"_shadow.go"), func(s string) string {
			s = strings.Replace(s, "package config", "package main", 1)
			s = strings.ReplaceAll(s, "runtime.GOARCH", "\"arm64\"")
			if name == "config.go" {
				// runtime is unused once GOARCH is a literal.
				s = strings.Replace(s, "\t\"runtime\"\n", "", 1)
			}
			return s
		})
		if err != nil {
			return err
		}
	}
	// The device and plugin filters, each in its own package.
	for _, d := range []struct{ src, pkg string }{
		{"pkg/sentry/devices/tpuproxy/seccomp_filter.go", "tpuproxy"},
		{"pkg/sentry/devices/rdmaproxy/seccomp_filter.go", "rdmaproxy"},
		{"pkg/sentry/socket/plugin/config.go", "plugin"},
	} {
		if err := os.MkdirAll(filepath.Join(tmp, d.pkg), 0o755); err != nil {
			return err
		}
		if err := write(filepath.Join(refs, d.src), filepath.Join(tmp, d.pkg, d.pkg+".go"), nil); err != nil {
			return err
		}
	}
	emit, err := os.ReadFile(filepath.Join(oracleDir, "bootfiltershadow", "emit.go"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, "zz_emit.go"), []byte(buildLine.ReplaceAllString(string(emit), "")), 0o644); err != nil {
		return err
	}
	// The copies import the real packages, except for the three filter
	// packages, which the shadow holds.
	for _, name := range bfArm64Files {
		p := filepath.Join(tmp, strings.TrimSuffix(name, ".go")+"_shadow.go")
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		s := string(b)
		for _, d := range []string{"z.gfire.dev/gvx/pkg/sentry/devices/tpuproxy", "z.gfire.dev/gvx/pkg/sentry/devices/rdmaproxy", "z.gfire.dev/gvx/pkg/sentry/socket/plugin"} {
			s = strings.Replace(s, "\""+d+"\"", "\""+bfShadowModule+"/"+filepath.Base(d)+"\"", 1)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			return err
		}
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	return ptraceRun(tmp, nil, ".", abs)
}
