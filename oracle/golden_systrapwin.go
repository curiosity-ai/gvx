package main

// Shadow builds of the pure logic in the Windows and macOS host files of
// pkg/sentry/platform/systrap. The host files mix bookkeeping with calls
// into golang.org/x/sys/windows, so each spec copies a file whole or keeps
// only named declarations (systrapwinKeepOnly), then runs an emitter of
// oracle/systrapshadow. Real host behavior is recorded by
// oracle/hostgolden on each CI runner instead.

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
)

func init() { registerGolden("systrapwin", goldenSystrapwin) }

func goldenSystrapwin(dir string) error {
	for _, spec := range []func() (systrapShadowSpec, error){systrapwinAmdSpec, systrapwinArmSpec, systrapwinPureSpec} {
		s, err := spec()
		if err != nil {
			return err
		}
		if err := systrapShadowRun(s, dir); err != nil {
			return err
		}
	}
	return nil
}

// systrapwinKeepOnly returns the top-level names of file that keep does not
// list, as keys for systrapShadowSpec.drop. A keep entry is a function,
// type, variable, or constant name, a method as "Type.method", or "Type.*"
// for every method of Type. Blank declarations are always kept.
func systrapwinKeepOnly(file string, keep []string) (map[string]bool, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join(systrapSourceDir(), file), nil, 0)
	if err != nil {
		return nil, err
	}
	want := make(map[string]bool, len(keep))
	for _, k := range keep {
		want[k] = true
	}
	drop := make(map[string]bool)
	seen := make(map[string]bool)
	mark := func(name string) {
		seen[name] = true
		if !want[name] {
			drop[name] = true
		}
	}
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			name := d.Name.Name
			if d.Recv != nil && len(d.Recv.List) > 0 {
				t := d.Recv.List[0].Type
				if st, ok := t.(*ast.StarExpr); ok {
					t = st.X
				}
				id, ok := t.(*ast.Ident)
				if !ok {
					return nil, fmt.Errorf("%s: receiver of %s", file, name)
				}
				if want[id.Name+".*"] {
					seen[id.Name+".*"] = true
					continue
				}
				name = id.Name + "." + name
			}
			mark(name)
		case *ast.GenDecl:
			for _, sp := range d.Specs {
				switch sp := sp.(type) {
				case *ast.TypeSpec:
					mark(sp.Name.Name)
				case *ast.ValueSpec:
					for _, n := range sp.Names {
						if n.Name != "_" {
							mark(n.Name)
						}
					}
				}
			}
		}
	}
	for _, k := range keep {
		if !seen[k] {
			return nil, fmt.Errorf("%s: no declaration %s to keep", file, k)
		}
	}
	return drop, nil
}

// systrapwinMerge adds the keep-only drops of each file to drop.
func systrapwinMerge(drop map[string]bool, keeps map[string][]string) error {
	for file, keep := range keeps {
		d, err := systrapwinKeepOnly(file, keep)
		if err != nil {
			return err
		}
		for k := range d {
			drop[k] = true
		}
	}
	return nil
}

// systrapwinAmdSpec is the shadow of the amd64 emulators, the CONTEXT
// record, the register copies of the winSysmsg, and the pure helpers of the
// amd64 engine files.
func systrapwinAmdSpec() (systrapShadowSpec, error) {
	drop := map[string]bool{"Platform.scopeOf": true}
	keeps := map[string][]string{
		"arch_windows_amd64.go": {
			"maxSlots", "trampStride", "fsRepairLimit", "slotBase", "slotStride", "guardCodeBase", "guardCodeStride",
			"guardDataBase", "guardDataStride", "fetchWindow", "trampAddr", "guardCodeAddr", "inGuardCode",
			"writeInternalCode", "nearZeroBase", "fsBaseReach", "hasFSPrefix", "putArchGPR", "hostContext.registerSum",
			"initIslandBytes", "islandBaseSafe", "islandBaseSafeForPage", "slotSeamSafe", "newWinTrap",
		},
		"address_space_windows.go": {"cleanEdgeLen", "edgeHasPatchByte", "cleanBoundarySafe"},
		"platform_windows.go": {
			"AlignmentError", "AlignmentError.Error", "blockRound", "checkAligned", "absDiff", "islandReach",
			"islandMinOffset", "probeCalls",
		},
		"stubproc_windows.go": {
			"winBase", "winLimit", "internalSize", "internalBase", "lowBase", "lowLimit", "midBase", "midLimit",
			"hotSpotSize", "windowAttempts", "codeSize", "startTimeout", "maxFreeThreads", "windowLow", "windowMid",
			"windowHotSpot", "windowHigh", "windowTakenError", "windowTakenError.*", "optionalWindows",
			"errStubDead", "errWindowTaken", "errStubReleased",
		},
	}
	if err := systrapwinMerge(drop, keeps); err != nil {
		return systrapShadowSpec{}, err
	}
	return systrapShadowSpec{
		name: "winamd",
		files: []string{
			"x86decode_xplat.go", "patcher_amd64_xplat.go", "sites_amd64_xplat.go", "islandarena_xplat.go",
			"islandslot_xplat.go", "viewmap_xplat.go", "windowlayout_xplat.go", "stubcode_amd64_xplat.go",
			"winsysmsg_xplat.go", "winsysmsg_amd64_xplat.go", "code_image_xplat.go",
			"segmem_emul_amd64_xplat.go", "hostctx_xplat_amd64.go", "hostctx_darwin_amd64.go",
			"arch_windows_amd64.go", "address_space_windows.go", "platform_windows.go", "stubproc_windows.go",
		},
		drop:     drop,
		replace: map[string]string{
			"var _ platform.AddressHolePlatform = (*Platform)(nil)": "",
			"var _ interrupt.Receiver = (*Context)(nil)":             "",
		},
		emitters: []string{"emit_systrapwin_amd.go"},
		extra: map[string]string{
			"zz_spin.go":  "package main\n\nfunc winSpinPause() {}\n",
			"zz_block.go": "package main\n\nconst blockSize = 0x1000\n",
		},
	}, nil
}

// systrapwinArmSpec is the shadow of the arm64 CONTEXT record, the register
// copies of the arm64 winSysmsg, and the pure helpers of arch_windows_arm64.go.
// The oracle builds for amd64, so a stand-in replaces the arm64 arch.Context64.
func systrapwinArmSpec() (systrapShadowSpec, error) {
	drop := map[string]bool{}
	keeps := map[string][]string{
		"arch_windows_arm64.go": {
			"arm64BRK", "brkSyscall", "brkCTR", "brkSetTLS", "brkMSRTLS", "brkMRSTLS", "arm64ICIVAU", "brkWord",
			"fetchWindow", "writeInternalCode", "newWinTrap", "initIslandBytes", "islandBaseSafe",
			"islandBaseSafeForPage", "slotSeamSafe",
		},
		"stubproc_windows.go": {"winBase", "winLimit", "internalSize", "internalBase", "codeSize"},
	}
	if err := systrapwinMerge(drop, keeps); err != nil {
		return systrapShadowSpec{}, err
	}
	return systrapShadowSpec{
		name: "winarm",
		files: []string{
			"patcher_arm64_xplat.go", "stubcode_arm64_xplat.go", "winsysmsg_xplat.go", "winsysmsg_arm64_xplat.go",
			"hostctx_xplat_arm64.go", "arch_windows_arm64.go", "stubproc_windows.go",
		},
		drop:     drop,
		replace:  map[string]string{"*arch.Context64": "*systrapwinArmCtx"},
		emitters: []string{"emit_systrapwin_a64.go"},
		extra: map[string]string{
			"zz_spin.go": "package main\n\nfunc winSpinPause() {}\n",
			"zz_ctx.go": "package main\n\ntype systrapwinArmRegs struct {\n\tRegs [31]uint64\n\tSp, Pc, Pstate, TPIDR_EL0 uint64\n}\n\n" +
				"type systrapwinArmState struct {\n\tRegs   systrapwinArmRegs\n\tOrigR0 uint64\n\tfp     []byte\n}\n\n" +
				"type systrapwinArmCtx struct{ st systrapwinArmState }\n\n" +
				"func (c *systrapwinArmCtx) StateData() *systrapwinArmState { return &c.st }\n\n" +
				"func (c *systrapwinArmCtx) FloatingPointData() *[]byte { return &c.st.fp }\n",
		},
	}, nil
}

// systrapwinPureSpec is the shadow of the bookkeeping of the Windows engine
// files: the debug record parse, the stop kinds, the spin windows, the alias
// and residency indexes, and the section cache of chunk sections. A stand-in
// addressSpace gives the indexes their owners.
func systrapwinPureSpec() (systrapShadowSpec, error) {
	drop := map[string]bool{}
	keeps := map[string][]string{
		"nt_windows.go": {
			"memReservePlaceholder", "memReplacePlaceholder", "memPreservePlaceholder", "memCoalescePlaceholders",
			"debugKillOnClose", "debugAllAccess", "dbgContinue", "dbgNotHandled", "statusTimeout", "statusAlerted",
			"statusUserAPC", "statusBreakpoint", "statusSingleStep", "statusAccessViol", "statusIllegalInsn",
			"statusPrivInsn", "statusIntDivZero", "statusFltDivZero", "statusFltInvalid", "statusFltOverflow",
			"statusFltUnderflow", "statusFltInexact", "statusFltDenormal", "statusFltStack", "statusIntOverflow",
			"statusInPageError", "statusDatatypeMis", "statusGuardPage", "statusStackOverflw", "threadAllAccess",
			"threadCreateSuspend", "threadSkipAttach", "threadSkipLoaderInit", "dbgStateIdle", "dbgStateCreateThread",
			"dbgStateCreateProc", "dbgStateExitThread", "dbgStateExitProc", "dbgStateException", "dbgStateBreakpoint",
			"dbgStateSingleStep", "dbgStateLoadDll", "dbgStateUnloadDll", "debugEvent", "debugRecordSize",
			"parseDebugEvent", "threadAlert",
		},
		"debug_windows.go": {"stopKind", "stopTrap", "stopFaultRead", "stopFaultWrite", "stopFaultExec", "stopStep", "stopOther", "stopKinds", "stopKindNames", "kindOf"},
		"context_windows.go": {"avRead", "avWrite", "avExecute", "execRetryLimit", "staleRetryLimit"},
		"spin_windows.go": {
			"defaultStubSpinNs", "defaultSentrySpinNs", "defaultYieldIntervalNs", "spinEnv", "spinWindows",
			"parseSpinEnv", "newSpinWindowsForCPUs",
		},
		"fastpath_windows.go": {"fastPathSetting", "fastPathAuto", "fastPathRequired", "fastPathOff", "parseFastPathMode"},
		"alias_windows.go": {
			"frameKey", "aliasBucketShift", "bucketKey", "copyEntry", "writeView", "viewHit", "aliasBucket",
			"aliasIndex", "aliasIndex.*", "frameBucket",
		},
		"residency_windows.go": {
			"residencyBucketShift", "residencySource", "memView", "residencyIndex", "allResidentBitsSet",
			"anyResidentBitSet", "residencyIndex.addViewLocked", "residencyIndex.removeViewLocked",
			"residencyIndex.addView", "residencyIndex.removeView", "residencyIndex.replaceViews",
		},
		"section_windows.go": {"blockSize", "sectionRef", "chunkSectionKey", "sectionCache", "sectionFileID", "sectionCache.forChunk"},
		"storestep_windows.go": {"storeFaultLimit", "storeRepeatLimit"},
	}
	if err := systrapwinMerge(drop, keeps); err != nil {
		return systrapShadowSpec{}, err
	}
	files := make([]string, 0, len(keeps))
	for f := range keeps {
		files = append(files, f)
	}
	sort.Strings(files)
	return systrapShadowSpec{
		name:     "winpure",
		files:    files,
		drop:     drop,
		replace:  map[string]string{"windows.Handle": "uintptr"},
		emitters: []string{"emit_systrapwin_pure.go"},
		extra: map[string]string{
			"zz_as.go": "package main\n\nimport \"sync\"\n\n// addressSpace stands in for the engine's address space.\n" +
				"type addressSpace struct {\n\tid          int\n\tdrops       []frameKey\n\tresidencyWG sync.WaitGroup\n}\n\n" +
				"func (as *addressSpace) dropExecCopy(e *copyEntry) error {\n\tas.drops = append(as.drops, e.key)\n\treturn nil\n}\n",
		},
	}, nil
}
