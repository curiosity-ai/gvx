//go:build ignore

// This file is not part of the oracle build. oracle/golden_runscmisc.go runs
// it with .references/pkg/sentry/platform/platformdesc/platformdesc.go alone
// (see runOSShadow). Leaving out platformdesc_amd64.go gives the platform
// list of every other architecture, so arm64 hosts have a golden too.
//
// It prints the platformdesc lines of autoplatform.txt in the same format.

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

type apLine struct {
	Op   string   `json:"op"`
	Args []string `json:"args,omitempty"`
	Out  string   `json:"out"`
	Err  string   `json:"err,omitempty"`
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	line := func(l apLine) {
		b, err := json.Marshal(l)
		if err != nil {
			panic(err)
		}
		w.Write(b)
		w.WriteByte('\n')
	}
	line(apLine{Op: "platformdesc.List", Out: strings.Join(List(), " ")})
	for _, n := range []string{"kvm", "ptrace", "systrap", "slimvm", "bogus"} {
		d, err := Lookup(n)
		e := ""
		if err != nil {
			e = err.Error()
		}
		line(apLine{Op: "platformdesc.Lookup", Args: []string{n}, Out: fmt.Sprintf("%q %t %t", d.Device, d.Requirements.RequiresCapSysPtrace, d.Requirements.FrequentHostThreadWakeups), Err: e})
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
