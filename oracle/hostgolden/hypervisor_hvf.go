//go:build !(darwin && amd64)

package main

import (
	"bufio"
	"fmt"
	"os"

	"z.gfire.dev/gvx/pkg/sentry/platform/hvf"
)

// hvfStep records the hvf platform. GVX_HVF_SIGNED stops hvf from
// re-executing a signed copy of this program when the framework denies the
// VM; the C# test sets it too.
func hvfStep(w *bufio.Writer) error {
	if err := os.Setenv("GVX_HVF_SIGNED", "1"); err != nil {
		return err
	}
	fmt.Fprintf(w, "hvf symbols %t\n", hvf.FrameworkSymbolsLoaded())
	p, err := hvf.New()
	if err == nil {
		fmt.Fprintf(w, "hvf ok %q\n", fmt.Sprint(p.Close()))
	} else {
		fmt.Fprintf(w, "hvf err %q\n", err.Error())
	}
	return nil
}
