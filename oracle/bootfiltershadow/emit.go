//go:build ignore

// This file is not part of the oracle build. oracle/golden_bootfilter.go
// copies it into the arm64 shadow of runsc/boot/filter/config, where the
// config sources are package main, and runs it there.
//
// It prints the rule sets of arm64.txt in the format of amd64.txt.

package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"z.gfire.dev/gvx/bootfiltershadow/plugin"
	"z.gfire.dev/gvx/bootfiltershadow/rdmaproxy"
	"z.gfire.dev/gvx/bootfiltershadow/tpuproxy"
	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/seccomp/precompiledseccomp"
	"z.gfire.dev/gvx/pkg/sentry/platform"
)

// The variable names of config_precompiled.go, which the shadow leaves out.
const (
	controllerFDVarName = "controller_fd"
	selfPIDVarName      = "self_pid"
	procSelfFDVarName   = "proc_self_fd"
)

func matcherText(vm seccomp.ValueMatcher) string {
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
	var sb strings.Builder
	vm.Repr(&sb)
	var mask, value uint64
	if _, err := fmt.Sscanf(sb.String(), "& %v == %v", &mask, &value); err != nil {
		panic(fmt.Sprintf("matcher %T %q: %v", vm, sb.String(), err))
	}
	return fmt.Sprintf("me%x/%x", mask, value)
}

func ruleText(r seccomp.SyscallRule) string {
	join := func(prefix string, rs []seccomp.SyscallRule) string {
		parts := make([]string, len(rs))
		for i, s := range rs {
			parts[i] = ruleText(s)
		}
		return prefix + "(" + strings.Join(parts, ",") + ")"
	}
	switch v := r.(type) {
	case seccomp.MatchAll:
		return "A"
	case seccomp.PerArg:
		parts := make([]string, len(v))
		for i, m := range v {
			parts[i] = matcherText(m)
		}
		return "P(" + strings.Join(parts, ",") + ")"
	case seccomp.Or:
		return join("O", v)
	case seccomp.And:
		return join("N", v)
	}
	panic(fmt.Sprintf("rule %T", r))
}

func rulesText(sr seccomp.SyscallRules) string {
	var parts []string
	for _, sysno := range sr.Sysnos() {
		parts = append(parts, fmt.Sprintf("%d=%s", sysno, ruleText(sr.Get(sysno))))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, " ")
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	vars := precompiledseccomp.Values{"proc_self_fd": 7}
	for _, r := range []struct {
		name  string
		rules seccomp.SyscallRules
	}{
		{"allowed", allowedSyscalls},
		{"selfpid", selfPIDFilters(4242)},
		{"control", controlServerFilters(10)},
		{"instrumentation", instrumentationFilters()},
		{"hostinet", hostInetFilters(false)},
		{"hostinetraw", hostInetFilters(true)},
		{"profile", profileFilters()},
		{"cpuprofiler", cpuProfilerFilters()},
		{"hostfs-none", hostFilesystemFilters(HostFSNone, vars)},
		{"hostfs-readonly", hostFilesystemFilters(HostFSReadOnly, vars)},
		{"hostfs-readwriteexistingfiles", hostFilesystemFilters(HostFSReadWriteExistingFiles, vars)},
		{"hostfs-readwrite", hostFilesystemFilters(HostFSReadWrite, vars)},
		{"tpuproxy", tpuproxy.Filters()},
		{"rdmaproxy", rdmaproxy.Filters()},
		{"cgo", cgoFilters()},
		{"plugin", plugin.SeccompFilters()},
	} {
		fmt.Fprintf(w, "rules %s %s\n", r.name, rulesText(r.rules))
	}
	fmt.Fprintf(w, "archhot %v\n", archSpecificHotSyscalls())
	p := platform.StaticSeccompInfo{PlatformName: "systrap"}
	for _, opt := range []Options{
		{Platform: p},
		{Platform: p, HostNetwork: true, HostNetworkRawSockets: true, ProfileEnable: true, HostFS: HostFSReadWrite},
		{Platform: p, TPUProxy: true, RDMAProxy: true, CgoEnabled: true, PluginNetwork: true, HostFS: HostFSReadOnly},
	} {
		fmt.Fprintf(w, "key %s\n", strings.ReplaceAll(opt.ConfigKey(), " ", ","))
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
