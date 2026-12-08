package main

// Go side of the pkg/shim/v1/runsccmd comparison. The C# twins live in
// bench/Gvx.Benchmarks/ShimRunsccmdBench.cs under the same names.

import (
	"fmt"
	"strings"
	"testing"

	runc "github.com/containerd/go-runc"
	"z.gfire.dev/gvx/pkg/shim/v1/runsccmd"
)

// shimRunsccmdPS is a 64-row ps table, as Runsc.Top parses it.
func shimRunsccmdPS() []byte {
	var sb strings.Builder
	sb.WriteString("UID       PID   PPID  C STIME TTY          TIME CMD\n")
	for i := 0; i < 64; i++ {
		fmt.Fprintf(&sb, "root      %d     1  0 10:%02d ?        00:00:%02d /bin/worker --id %d --mode fast\n", 100+i, i%60, i%60, i)
	}
	return []byte(sb.String())
}

// BenchmarkShimRunsccmd measures the ps table parse behind Runsc.Top and
// the shim log path format.
func BenchmarkShimRunsccmd(b *testing.B) {
	b.Run("Top", func(b *testing.B) {
		ps := shimRunsccmdPS()
		for b.Loop() {
			t, err := runc.ParsePSOutput(ps)
			if err != nil || len(t.Processes) != 64 {
				b.Fatal(err)
			}
		}
	})
	b.Run("FormatLog", func(b *testing.B) {
		for b.Loop() {
			if p := runsccmd.FormatShimLogPath("/var/log/gvx/%ID%/", "0123456789abcdef"); len(p) == 0 {
				b.Fatal(p)
			}
		}
	})
}
