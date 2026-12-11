package main

// Go side of the pkg/sentry/socket/netfilter benchmark. The rules are the
// first IPv4 filter table of tests/golden/netfilter/netfilter.txt, set with
// netfilter.SetEntries on the iptables world of golden_iptables.go. C# twin:
// bench/Gvx.Benchmarks/NetfilterBench.cs.

import (
	"bufio"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/socket/netfilter"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
)

// nfBenchFilterBlob returns the first IPv4 filter table the golden sets.
func nfBenchFilterBlob(b *testing.B) []byte {
	f, err := os.Open("../tests/golden/netfilter/netfilter.txt")
	if err != nil {
		b.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	const prefix = "> setopt 0 0 64 66696c746572"
	for sc.Scan() {
		if line := sc.Text(); strings.HasPrefix(line, prefix) {
			blob, err := hex.DecodeString(strings.TrimPrefix(line, "> setopt 0 0 64 "))
			if err != nil {
				b.Fatal(err)
			}
			return blob
		}
	}
	b.Fatal("no filter table in the golden")
	return nil
}

// BenchmarkNetfilterChain runs a UDP packet through Prerouting and Input of
// a filter table from IPT_SO_SET_REPLACE: five rules of INPUT, a jump into
// a user chain with a multiport and an inverted udp rule, a return, and the
// policy.
func BenchmarkNetfilterChain(b *testing.B) {
	ib := newIptBench(iptFlow{proto: header.UDPProtocolNumber, src: tcpip.AddrFrom4([4]byte{10, 0, 0, 3}), dst: iptV4.locals[0], sport: 1234, dport: 7050, payload: make([]byte, 32)})
	if err := netfilter.SetEntries(auth.NewRootUserNamespace(), ib.w.s, nfBenchFilterBlob(b), false); err != nil {
		b.Fatal(err)
	}
	if !ib.runIn() {
		b.Fatal("dropped")
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if !ib.runIn() {
			b.Fatal("dropped")
		}
	}
}
