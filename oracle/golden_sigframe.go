package main

// Golden data for pkg/sigframe (amd64): the frame layout that
// CallWithSignalFrame builds on the signal stack. The call itself switches
// stacks in assembly and cannot run in the oracle.
//
//	layout <name> <value>

import (
	"bufio"
	"fmt"
	"path/filepath"
	"runtime"
	"unsafe"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
)

func init() { registerGolden("sigframe", goldenSigframe) }

func goldenSigframe(dir string) error {
	if runtime.GOARCH != "amd64" {
		return fmt.Errorf("sigframe golden needs amd64")
	}
	var uc arch.UContext64
	ctxOffset := (unsafe.Sizeof(uc) + 7) &^ 7
	return createText(filepath.Join(dir, "layout.txt"), func(w *bufio.Writer) {
		fmt.Fprintf(w, "layout size %d\n", unsafe.Sizeof(uc))
		fmt.Fprintf(w, "layout ctxoffset %d\n", ctxOffset)
		fmt.Fprintf(w, "layout minstack %d\n", hostarch.PageSize)
		fmt.Fprintf(w, "layout stack %d\n", unsafe.Offsetof(uc.Stack))
		fmt.Fprintf(w, "layout sigset %d\n", unsafe.Offsetof(uc.Sigset))
		fmt.Fprintf(w, "layout rax %d\n", unsafe.Offsetof(uc.MContext)+unsafe.Offsetof(uc.MContext.Rax))
		fmt.Fprintf(w, "layout fpstate %d\n", unsafe.Offsetof(uc.MContext)+unsafe.Offsetof(uc.MContext.Fpstate))
	})
}
