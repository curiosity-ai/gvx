package main

// Golden data for pkg/sentry/platform/systrap and its sysmsg, usertrap, and
// stubfilter packages.
//
// filters.txt and sysmsg.txt come from the importable packages. The rest
// comes from a temporary nested module under z.gfire.dev/gvx, because the
// systrap package keeps its helpers unexported and most of its pure logic
// builds only for darwin and windows. The shadow copies the files of one
// architecture without build constraints into a main package together with
// an emitter of oracle/systrapshadow.

import (
	"bufio"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"unsafe"

	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/seccomp/precompiledseccomp"
	"z.gfire.dev/gvx/pkg/sentry/platform/systrap"
	"z.gfire.dev/gvx/pkg/sentry/platform/systrap/stubfilter"
	"z.gfire.dev/gvx/pkg/sentry/platform/systrap/sysmsg"
)

func init() { registerGolden("systrap", goldenSystrap) }

func goldenSystrap(dir string) error {
	if err := systrapFilters(filepath.Join(dir, "filters.txt")); err != nil {
		return err
	}
	if err := systrapSysmsg(filepath.Join(dir, "sysmsg.txt")); err != nil {
		return err
	}
	return systrapShadow(dir)
}

// systrapFilters writes the stub programs with sample and precompile
// variables, and the checked-in precompiled programs.
func systrapFilters(path string) error {
	var ferr error
	err := createText(path, func(w *bufio.Writer) {
		type spec struct {
			name string
			vars precompiledseccomp.Values
			fn   func(precompiledseccomp.Values) *seccomp.Program
		}
		for _, s := range []spec{
			{stubfilter.StubProcessName, stubfilter.StubProcessVars(0, 0), stubfilter.StubProcess},
			{stubfilter.StubProcessName, stubfilter.StubProcessVars(0x7f0012340000, 0x5000), stubfilter.StubProcess},
			{stubfilter.SysmsgThreadName, stubfilter.SysmsgThreadVars(0, 0), stubfilter.SysmsgThread},
			{stubfilter.SysmsgThreadName, stubfilter.SysmsgThreadVars(0xff0000000000, 0xff0000001000), stubfilter.SysmsgThread},
			{stubfilter.SyscallThreadName, nil, stubfilter.SyscallThread},
		} {
			insns, _, err := s.fn(s.vars).Build()
			if err != nil {
				ferr = fmt.Errorf("%s: %w", s.name, err)
				return
			}
			var sb strings.Builder
			for i, in := range insns {
				if i > 0 {
					sb.WriteByte(',')
				}
				fmt.Fprintf(&sb, "%04x:%02x:%02x:%08x", in.OpCode, in.JumpIfTrue, in.JumpIfFalse, in.K)
			}
			keys := make([]string, 0, len(s.vars))
			for k, v := range s.vars {
				keys = append(keys, fmt.Sprintf("%s=%x", k, v))
			}
			sort.Strings(keys)
			fmt.Fprintf(w, "build %s %s %d %s\n", s.name, strings.Join(append([]string{"-"}, keys...), ","), len(insns), sb.String())
		}
		progs, err := stubfilter.PrecompiledPrograms()
		if err != nil {
			ferr = err
			return
		}
		for _, p := range progs {
			fmt.Fprintf(w, "pre %s %s %s\n", p.Name, systrapVarOffsets(p.VarOffsets), ptraceWords(p.Bytecode32))
		}
		for _, name := range []string{stubfilter.StubProcessName, stubfilter.SysmsgThreadName, stubfilter.SyscallThreadName, "nonexistent"} {
			p, ok := systrap.GetPrecompiled(name)
			if !ok {
				fmt.Fprintf(w, "checkedin %s false\n", name)
				continue
			}
			fmt.Fprintf(w, "checkedin %s true %s %s\n", p.Name, systrapVarOffsets(p.VarOffsets), ptraceWords(p.Bytecode32))
		}
	})
	if err != nil {
		return err
	}
	return ferr
}

func systrapVarOffsets(m map[string][]int) string {
	keys := make([]string, 0, len(m))
	for k, offs := range m {
		var sb strings.Builder
		sb.WriteString(k)
		for _, o := range offs {
			fmt.Fprintf(&sb, ":%d", o)
		}
		keys = append(keys, sb.String())
	}
	sort.Strings(keys)
	return strings.Join(append([]string{"-"}, keys...), ",")
}

// systrapStructLayout writes the offset and size of each field of a struct.
func systrapStructLayout(w *bufio.Writer, name string, t reflect.Type) {
	fmt.Fprintf(w, "struct %s %d", name, t.Size())
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.Name == "_" {
			continue
		}
		fmt.Fprintf(w, " %s:%d:%d", f.Name, f.Offset, f.Type.Size())
	}
	fmt.Fprintln(w)
}

// systrapSysmsg writes the sysmsg layout, the stub error messages, and the
// sighandler blobs of both architectures.
func systrapSysmsg(path string) error {
	return createText(path, func(w *bufio.Writer) {
		systrapStructLayout(w, "Msg", reflect.TypeOf(sysmsg.Msg{}))
		systrapStructLayout(w, "ThreadContext", reflect.TypeOf(sysmsg.ThreadContext{}))
		fmt.Fprintf(w, "const %d %d %d %d %d %d %d %d %d %d\n",
			sysmsg.MaxFPStateLen, sysmsg.AllocatedSizeofThreadContextStruct,
			sysmsg.PerThreadMemSize, sysmsg.GuardSize, sysmsg.PerThreadPrivateStackOffset,
			sysmsg.PerThreadPrivateStackSize, sysmsg.PerThreadSharedStackSize,
			sysmsg.PerThreadSharedStackOffset, sysmsg.MsgOffsetFromSharedStack, sysmsg.SpinningQueueMemSize)
		fmt.Fprintf(w, "addr %x %x %x\n", sysmsg.StackAddrToMsg(0x7f0000100000), sysmsg.StackAddrToSyshandlerStack(0x7f0000100000), sysmsg.MsgToStackAddr(0x7f0000106000))
		fmt.Fprintf(w, "states %d %d %d %d %d %d\n", sysmsg.ThreadStateNone, sysmsg.ThreadStateDone, sysmsg.ThreadStatePrep,
			sysmsg.ThreadStateAsleep, sysmsg.ThreadStateInitializing, sysmsg.ThreadStateTransitionToSighandler)
		fmt.Fprintf(w, "cstates %d %d %d %d %d %d %d\n", sysmsg.ContextStateNone, sysmsg.ContextStateSyscall, sysmsg.ContextStateFault,
			sysmsg.ContextStateSyscallTrap, sysmsg.ContextStateSyscallCanBePatched, sysmsg.ContextStateUnexpectedDeath, sysmsg.ContextStateInvalid)
		var as sysmsg.ArchState
		fmt.Fprintf(w, "archstate %d %s\n", unsafe.Sizeof(as), as.String())
		errs := []int32{
			int32(sysmsg.StubErrorBadSysmsg), int32(sysmsg.StubErrorBadThreadState),
			int32(sysmsg.StubErrorBadSpinningQueueDecref), int32(sysmsg.StubErrorArchPrctl),
			int32(sysmsg.StubErrorFutex), int32(sysmsg.StubErrorBadContextID),
			int32(sysmsg.StubErrorFpStateBadHeader), 0, 7, -5, 0x0bad0007, -0x80000000,
		}
		for i, e := range errs {
			m := sysmsg.Msg{
				Self:     0x7f0000106000 + uint64(i),
				AppStack: 0x7ffd00001234,
				Context:  uint64(i) * 0x1000,
				Debug:    0xdead,
				ThreadID: uint32(i + 3),
				State:    sysmsg.ThreadState(i % 6),
			}
			m.Init(uint32(i + 3))
			m.Err = e
			m.ErrAdditional = int32(i) - 6
			m.Line = int32(100 + i)
			m.Context = uint64(i) * 0x1000
			ce := m.ConvertSysmsgErr()
			fmt.Fprintf(w, "err %d %x %x %d %x %d %d %d %d %d\n", e, m.Self, m.AppStack, m.ErrAdditional, m.Context, m.ThreadID, uint32(m.State), m.Line, m.Debug, int(ce.Errno))
			fmt.Fprintf(w, "msg %s\n", ce.Err.Error())
		}
		var m sysmsg.Msg
		m.Init(9)
		fmt.Fprintf(w, "init %d %d %d %d %x\n", m.Err, m.ErrAdditional, m.Line, m.ThreadID, m.Context)
		var c sysmsg.ThreadContext
		c.Init(5)
		fmt.Fprintf(w, "cinit %d %d %d %d\n", c.FPStateChanged, c.Signo, c.State, c.ThreadID)
		fmt.Fprintf(w, "blob %d %x\n", len(sysmsg.SighandlerBlob), sha256.Sum256(sysmsg.SighandlerBlob))
		arm, err := os.ReadFile(filepath.Join("..", ".references", "pkg", "sentry", "platform", "systrap", "sysmsg", "sighandler.built-in.arm64.bin"))
		if err != nil {
			panic(err)
		}
		fmt.Fprintf(w, "blobarm64 %d %x\n", len(arm), sha256.Sum256(arm))
		fmt.Fprintf(w, "offsets %x %x %x %x %x %x %x %x %x %x\n",
			sysmsg.Sighandler_blob_offset____export_arch_state,
			sysmsg.Sighandler_blob_offset____export_context_queue_addr,
			sysmsg.Sighandler_blob_offset____export_context_region,
			sysmsg.Sighandler_blob_offset____export_deep_sleep_timeout,
			sysmsg.Sighandler_blob_offset____export_disable_syscall_patching,
			sysmsg.Sighandler_blob_offset____export_restore_rt,
			sysmsg.Sighandler_blob_offset____export_sighandler,
			sysmsg.Sighandler_blob_offset____export_spinning_queue_addr,
			sysmsg.Sighandler_blob_offset____export_stub_start,
			sysmsg.Sighandler_blob_offset____export_syshandler)
	})
}
