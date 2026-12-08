package main

import (
	"bufio"
	"os"
	"path/filepath"
	"runtime"
)

func init() { register("systrapwin", systrapwinStep) }

// systrapwinStep runs the systrapwinhostshadow emitter next to the Windows
// systrap engine's NT wrappers (nt_windows.go): placeholder and section view
// layout under VirtualQuery, a GetThreadContext and SetThreadContext round
// trip, QueryWorkingSetEx bits, FlushProcessWriteBuffers, and NTSTATUS texts.
// Other hosts write nothing: the darwin engine is disabled in Go
// (platform_darwin.go), and the Linux engine has its own steps.
func systrapwinStep(w *bufio.Writer) error {
	if runtime.GOOS != "windows" {
		return nil
	}
	tmp, err := os.MkdirTemp("", "hostgolden_systrapwin_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	out := filepath.Join(tmp, "systrapwin.txt")
	if err := runHostShadow("pkg/sentry/platform/systrap", "systrap", []string{"nt_windows.go"}, "systrapwinhostshadow", out); err != nil {
		return err
	}
	return copyFileTo(w, out)
}
