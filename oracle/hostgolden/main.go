// Command hostgolden writes golden data whose values depend on the host
// operating system: real Win32, Darwin, and Linux calls. The oracle golden
// step runs only on linux/amd64, so CI runs this program on every build-test
// runner before `dotnet test`, and the C# host golden tests (trait
// HostGolden) compare the port against it on the same machine.
//
// Usage, from oracle/:
//
//	go run ./hostgolden <dir>        (or set GVX_HOST_GOLDEN=<dir>)
//
// The program builds on linux, darwin, and windows for amd64 and arm64. It
// imports only packages of the Go tree that build on all of them. Steps
// that need unexported helpers rebuild a package copy on the host
// (runHostShadow), as the oracle's shadow steps do on Linux.
//
// Every step writes <name>.txt. meta.txt records GOOS and GOARCH, so a test
// can refuse data from another host.
package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
)

type step struct {
	name string
	fn   func(w *bufio.Writer) error
}

var steps []step

func register(name string, fn func(w *bufio.Writer) error) {
	steps = append(steps, step{name, fn})
}

func main() {
	dir := os.Getenv("GVX_HOST_GOLDEN")
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}
	if dir == "" {
		fmt.Fprintln(os.Stderr, "usage: hostgolden <dir> (or set GVX_HOST_GOLDEN)")
		os.Exit(2)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		fail(err)
	}
	sort.SliceStable(steps, func(i, j int) bool { return steps[i].name < steps[j].name })
	all := append([]step{{"meta", meta}}, steps...)
	for _, s := range all {
		if err := writeStep(filepath.Join(dir, s.name+".txt"), s.fn); err != nil {
			fail(fmt.Errorf("%s: %w", s.name, err))
		}
	}
}

func writeStep(path string, fn func(w *bufio.Writer) error) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	if err := fn(w); err != nil {
		f.Close()
		return err
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func meta(w *bufio.Writer) error {
	fmt.Fprintf(w, "goos %s\ngoarch %s\n", runtime.GOOS, runtime.GOARCH)
	return nil
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "hostgolden:", err)
	os.Exit(1)
}
