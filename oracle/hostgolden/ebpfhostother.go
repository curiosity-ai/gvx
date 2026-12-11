//go:build !linux

package main

import (
	"bufio"
	"fmt"
)

func init() { register("ebpf", ebpfStep) }

// ebpfStep has nothing to record off Linux (see ebpfhost.go).
func ebpfStep(w *bufio.Writer) error {
	fmt.Fprintf(w, "skip eBPF runs on Linux only\n")
	return nil
}
