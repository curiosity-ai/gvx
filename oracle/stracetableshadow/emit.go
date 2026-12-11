//go:build ignore

// This file is not part of the oracle build. oracle/golden_strace.go copies
// it next to syscalls.go, linux64_amd64.go, and linux64_arm64.go of
// .references/pkg/sentry/strace into a temporary main package, so both
// architectures' tables build on the oracle host.

package main

import (
	"bufio"
	"fmt"
	"os"
	"sort"

	"z.gfire.dev/gvx/pkg/abi"
	"z.gfire.dev/gvx/pkg/sentry/arch"
)

// main writes one line per syscall: "<sysno> <name> <format numbers>".
func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	for _, a := range []arch.Arch{arch.AMD64, arch.ARM64} {
		m, ok := Lookup(abi.Linux, a)
		if !ok {
			panic(fmt.Sprintf("no table for %v", a))
		}
		fmt.Fprintf(w, "table %v\n", a)
		nums := make([]uintptr, 0, len(m))
		for n := range m {
			nums = append(nums, n)
		}
		sort.Slice(nums, func(i, j int) bool { return nums[i] < nums[j] })
		for _, n := range nums {
			info := m[n]
			fmt.Fprintf(w, "%d %s %v\n", n, info.name, info.format)
		}
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
