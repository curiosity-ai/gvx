package main

// Benchmark of ipset packet matching. A hash:net set holds up to 256
// networks of four prefix lengths with counters. One packet misses, so the
// test tries every prefix length, and one hits. The C# twin is
// bench/Gvx.Benchmarks/IpsetBench.cs.

import (
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/ipset"
)

func ipsetBenchState(b *testing.B) (*ipset.Registry, ipset.ID) {
	r := ipset.NewRegistry(ipset.DefaultMaxSets, func() time.Duration { return time.Second })
	p := &ipset.CreateParams{Name: "nets", TypeName: "hash:net", Family: ipset.FamilyIPv4, Revision: 7,
		Given: ipset.GivenInitVal | ipset.GivenCadtFlags, InitVal: 0x1234, CadtFlags: ipset.CadtWithCounters}
	if err := r.Create(p); err != nil {
		b.Fatal(err)
	}
	for i := 0; i < 256; i++ {
		cidr := []uint8{8, 16, 24, 32}[i%4]
		e := ipset.Element{Has: ipset.HasIP | ipset.HasCIDR, CIDR: cidr}
		e.IP[0], e.IP[1], e.IP[2], e.IP[3] = 10+byte(i%7), byte(i), byte(i*7), byte(i*13)
		if ret := r.Uadt("nets", ipset.AdtAdd, &e, ipset.FlagExist); ret != 0 {
			b.Fatal(ret)
		}
	}
	id, _, _ := r.Lookup("nets")
	return r, id
}

func BenchmarkIpsetHashNetTest(b *testing.B) {
	r, id := ipsetBenchState(b)
	miss := ipset.Packet{Family: ipset.FamilyIPv4, Proto: 6, PortsOK: true, SrcPort: 1234, DstPort: 80, Len: 60}
	miss.Src[0], miss.Src[1], miss.Src[2], miss.Src[3] = 99, 1, 2, 3
	hit := miss
	hit.Src[0], hit.Src[1], hit.Src[2], hit.Src[3] = 10, 0, 0, 0
	o := ipset.KOpt{Dim: 1, Flags: ipset.KDimOneSrc, Timeout: ipset.NoTimeout}
	if r.Test(id, &miss, &o) != 0 || r.Test(id, &hit, &o) != 1 {
		b.Fatal("unexpected result")
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.Test(id, &miss, &o)
		r.Test(id, &hit, &o)
	}
}
