package main

// Checkpoints of the kernel fixtures hold each task's floating point state,
// whose size and MXCSR_MASK come from the host CPU (pkg/sentry/arch/fpu
// newX86FPStateSlice and initX86FPState). The steps that record them
// (kernelsave, restartsave, and the save goldens of tpuproxy and nvproxy)
// also write fpuhost.txt, the host values those states depend on. The C#
// tests pin their floating point state to these values
// (tests/Gvx.Tests/FpuHostPin.cs), so they replay the goldens on any CPU.
//
// The Go side cannot pin them: initX86FPState runs XSAVE on the real CPU.
// On a host whose values differ from the committed fpuhost.txt, these steps
// keep the committed checkpoints, as root-only steps do without root.

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"

	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/sentry/arch/fpu"
)

// fpuHostText returns the host values the floating point state depends on.
func fpuHostText() string {
	cpuid.Initialize()
	fs := cpuid.HostFeatureSet()
	size, _ := fs.ExtendedStateSize()
	st := fpu.NewState()
	b := st.Slice()
	xsave := 0
	if fs.UseXsave() {
		xsave = 1
	}
	return fmt.Sprintf("usexsave %d\nsize %d\namx %d\nxcr0 %#x\nmxcsrmask %#x\n",
		xsave, size, fs.AMXExtendedStateSize(), fs.ValidXCR0Mask(), binary.LittleEndian.Uint32(b[28:32]))
}

// fpuHostMatches reports whether this host's values equal those committed
// with the golden data of step (true when none are committed yet).
func fpuHostMatches(step string) (bool, string, error) {
	want, err := os.ReadFile(filepath.Join("..", "tests", "golden", step, "fpuhost.txt"))
	if os.IsNotExist(err) {
		return true, "", nil
	}
	if err != nil {
		return false, "", err
	}
	got := fpuHostText()
	if got != string(want) {
		return false, fmt.Sprintf("this CPU's floating point state differs from the recording host's:\n%s(committed:\n%s)", got, want), nil
	}
	return true, "", nil
}

// writeFPUHost writes fpuhost.txt into the output directory of a step.
func writeFPUHost(dir string) error {
	return os.WriteFile(filepath.Join(dir, "fpuhost.txt"), []byte(fpuHostText()), 0o644)
}

// keepCommitted copies the named committed files of step into dir.
func keepCommitted(step, dir string, names ...string) error {
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join("..", "tests", "golden", step, n))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o644); err != nil {
			return err
		}
	}
	return nil
}
