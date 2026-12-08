package main

import (
	"bufio"
	"crypto/sha256"
	"fmt"
	"path/filepath"

	"z.gfire.dev/gvx/runsc/sandbox/bpf"
)

func init() { registerGolden("runscbpf", goldenRunscBpf) }

// goldenRunscBpf writes the length and SHA-256 of each embedded program.
func goldenRunscBpf(dir string) error {
	return createText(filepath.Join(dir, "programs.txt"), func(w *bufio.Writer) {
		fmt.Fprintf(w, "AFXDPProgram %d %x\n", len(bpf.AFXDPProgram), sha256.Sum256(bpf.AFXDPProgram))
		fmt.Fprintf(w, "TunnelVethProgram %d %x\n", len(bpf.TunnelVethProgram), sha256.Sum256(bpf.TunnelVethProgram))
	})
}
