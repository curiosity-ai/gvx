package main

// Golden data for runsc/gofer/net/filter and its config package: the
// netgofer seccomp programs, in the format of goferfsFilters.

import (
	"bufio"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/seccomp/precompiledseccomp"
	goferfilter "z.gfire.dev/gvx/runsc/gofer/filter"
	netfilter "z.gfire.dev/gvx/runsc/gofer/net/filter"
	netfilterconfig "z.gfire.dev/gvx/runsc/gofer/net/filter/config"
)

func init() { registerGolden("netgoferfilter", goldenNetgoferFilter) }

// goldenNetgoferFilter writes filters.txt:
//
//	mode <n> <String()>
//	key <ConfigKey()> <warnings joined by '|' or ->
//	pre <name> <var names> <bytecode words>
//	render <name> <instructions>      with self_pid=4242
//	panic <mode> <message>            rules for an invalid mode
//	precompiled <count> <disabled at build time>
func goldenNetgoferFilter(dir string) error {
	var ferr error
	err := createText(filepath.Join(dir, "filters.txt"), func(w *bufio.Writer) {
		for m := netfilterconfig.Mode(0); m <= netfilterconfig.PasstMode+1; m++ {
			fmt.Fprintf(w, "mode %d %s\n", int(m), m)
		}
		for _, opt := range []netfilterconfig.Options{
			{},
			{Mode: netfilterconfig.ProxyMode, ProfileEnabled: true},
			{Mode: netfilterconfig.PasstMode, CgoEnabled: true, ProfileEnabled: true},
			{Mode: netfilterconfig.ProxyMode, ExtraRules: []seccomp.SyscallRules{seccomp.NewSyscallRules()}},
		} {
			warnings := "-"
			if ws := opt.Warnings(); len(ws) > 0 {
				warnings = strings.ReplaceAll(strings.Join(ws, "|"), " ", "_")
			}
			fmt.Fprintf(w, "key %s %s\n", strings.ReplaceAll(opt.ConfigKey(), " ", ","), warnings)
		}
		progs, err := netfilterconfig.PrecompiledPrograms()
		if err != nil {
			ferr = err
			return
		}
		for _, p := range progs {
			var names []string
			for n := range p.VarOffsets {
				names = append(names, n)
			}
			sort.Strings(names)
			name := strings.ReplaceAll(p.Name, " ", ",")
			fmt.Fprintf(w, "pre %s %s %s\n", name, strings.Join(names, ","), ptraceWords(p.Bytecode32))
			vars := precompiledseccomp.Values{}
			vars.SetUint64(goferfilter.SelfPIDVarName, 4242)
			insns, err := p.RenderInstructions(vars)
			if err != nil {
				ferr = err
				return
			}
			out := make([]goferfsInsn, len(insns))
			for i, in := range insns {
				out[i] = goferfsInsn{in.OpCode, in.JumpIfTrue, in.JumpIfFalse, in.K}
			}
			fmt.Fprintf(w, "render %s %s\n", name, goferfsInsns(out))
		}
		for _, m := range []netfilterconfig.Mode{0, netfilterconfig.PasstMode + 1} {
			func() {
				defer func() {
					fmt.Fprintf(w, "panic %d %v\n", int(m), recover())
				}()
				netfilterconfig.Options{Mode: m}.Rules()
			}()
		}
		fmt.Fprintf(w, "precompiled %d %v\n", len(netfilter.ListPrecompiled()), netfilter.PrecompilationDisabledAtBuildTime)
	})
	if err != nil {
		return err
	}
	return ferr
}
