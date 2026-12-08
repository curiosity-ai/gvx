//go:build darwin && amd64

package main

import (
	"bufio"
	"fmt"
)

// hvfStep: pkg/sentry/platform/hvf does not build for darwin/amd64, which the
// Go tree dropped.
func hvfStep(w *bufio.Writer) error {
	fmt.Fprintln(w, "hvf unsupported darwin/amd64")
	return nil
}
