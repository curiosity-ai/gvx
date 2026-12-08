//go:build ignore

// This file is not part of the oracle build. oracle/hostgolden's "netbedns"
// step copies it next to pkg/netbackend's sources for the host it runs on
// and records discoverHostDNSConfig: resolv.conf on Linux and macOS, the
// adapter DNS servers on Windows.

package main

import (
	"fmt"
	"os"
	"strings"
)

func netbeHostList(xs []string) string {
	q := make([]string, len(xs))
	for i, x := range xs {
		q[i] = fmt.Sprintf("%q", x)
	}
	return "[" + strings.Join(q, ",") + "]"
}

func main() {
	c := discoverHostDNSConfig()
	out := fmt.Sprintf("servers %s\nsearch %s\noptions %s\n", netbeHostList(c.servers), netbeHostList(c.search), netbeHostList(c.options))
	if err := os.WriteFile(os.Args[1], []byte(out), 0o644); err != nil {
		panic(err)
	}
}
