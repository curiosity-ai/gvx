package main

import (
	"bufio"
	"fmt"

	"z.gfire.dev/gvx/pkg/sentry/platform/whpx"
)

func init() {
	register("hypervisor", hypervisorStep)
}

// hypervisorStep records what the hypervisor platforms report on this host
// without a guest: whether whpx.New and hvf.New succeed, and their error
// texts. GitHub's runners usually expose neither hypervisor, so the texts
// come from capability probing (WinHvPlatform.dll loading, WHvGetCapability,
// hv_vm_create). A platform that does start is closed again at once.
func hypervisorStep(w *bufio.Writer) error {
	p, err := whpx.New()
	if err == nil {
		fmt.Fprintf(w, "whpx ok %q\n", fmt.Sprint(p.Close()))
	} else {
		fmt.Fprintf(w, "whpx err %q\n", err.Error())
	}
	return hvfStep(w)
}
