package main

// Benchmark of nftables rule evaluation on a realistic input chain. The C#
// twin is bench/Gvx.Benchmarks/NftablesBench.cs and builds the same rules.

import (
	"io"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/log"
	gvxrand "z.gfire.dev/gvx/pkg/rand"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/nftables"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// nftBenchRules are the rules of the benchmark chain, as expression lists.
func nftBenchRules() [][]byte {
	return [][]byte{
		// meta l4proto tcp tcp dport 22 accept
		nftCat(eMeta(linux.NFT_META_L4PROTO, linux.NFT_REG32_00), eCmp(linux.NFT_CMP_EQ, linux.NFT_REG32_00, []byte{6}),
			ePayload(linux.NFT_PAYLOAD_TRANSPORT_HEADER, 2, 2, linux.NFT_REG32_01), eCmp(linux.NFT_CMP_EQ, linux.NFT_REG32_01, []byte{0, 22}),
			eVerdict(linux.NF_ACCEPT, "")),
		// ip saddr vmap @blocklist
		nftCat(ePayload(linux.NFT_PAYLOAD_NETWORK_HEADER, 12, 4, linux.NFT_REG32_00), eLookup("blocklist", linux.NFT_REG32_00, linux.NFT_REG_VERDICT, -1)),
		// tcp dport 80 accept; tcp dport 443 accept
		nftCat(ePayload(linux.NFT_PAYLOAD_TRANSPORT_HEADER, 2, 2, linux.NFT_REG32_00), eCmp(linux.NFT_CMP_EQ, linux.NFT_REG32_00, []byte{0, 80}), eVerdict(linux.NF_ACCEPT, "")),
		nftCat(ePayload(linux.NFT_PAYLOAD_TRANSPORT_HEADER, 2, 2, linux.NFT_REG32_00), eCmp(linux.NFT_CMP_EQ, linux.NFT_REG32_00, []byte{1, 187}), eVerdict(linux.NF_ACCEPT, "")),
		// ip daddr 10.0.0.0/24 counter
		nftCat(ePayload(linux.NFT_PAYLOAD_NETWORK_HEADER, 16, 4, linux.NFT_REG32_02), eBitwise(linux.NFT_REG32_02, linux.NFT_REG32_02, 4, []byte{255, 255, 255, 0}, []byte{0, 0, 0, 0}),
			eCmp(linux.NFT_CMP_EQ, linux.NFT_REG32_02, []byte{10, 0, 0, 0}), eCounter(0, 0)),
		// meta mark != 0 accept
		nftCat(eMeta(linux.NFT_META_MARK, linux.NFT_REG32_03), eCmp(linux.NFT_CMP_NEQ, linux.NFT_REG32_03, []byte{0, 0, 0, 0}), eVerdict(linux.NF_ACCEPT, "")),
		// tcp dport 8000-8999 range check via two compares, then counter
		nftCat(ePayload(linux.NFT_PAYLOAD_TRANSPORT_HEADER, 2, 2, linux.NFT_REG32_00), eCmp(linux.NFT_CMP_GTE, linux.NFT_REG32_00, []byte{0x1f, 0x40}),
			eCmp(linux.NFT_CMP_LTE, linux.NFT_REG32_00, []byte{0x23, 0x27}), eCounter(0, 0)),
	}
}

func nftBenchState(b *testing.B) (*nftables.NFTables, *stack.PacketBuffer) {
	nf := nftables.NewNFTables(nil, faketime.NewManualClock(), gvxrand.RNG{Reader: &nftRandReader{n: 1}})
	tab, err := nf.AddTable(stack.IP, "filter", false)
	if err != nil {
		b.Fatal(err)
	}
	ch, err := nf.AddChainToTable(tab, "input", nftables.NewBaseChainInfo(nftables.BaseChainTypeFilter, stack.NFInput, nftables.NewIntPriority(0), "", false),
		"", false, 0, nil, linux.NF_DROP)
	if err != nil {
		b.Fatal(err)
	}
	ms := nlmsg.NewMessageSet(0, 1)
	if err := nf.NewSet(nftAttrs(setAttrs("filter", "blocklist", 4, linux.NFT_SET_MAP, int64(linux.NFT_DATA_VERDICT), -1)), stack.IP, linux.NLM_F_CREATE, ms); err != nil {
		b.Fatal(err)
	}
	var elems [][]byte
	for i := 0; i < 100; i++ {
		elems = append(elems, elemKVerdict([]byte{172, 16, byte(i / 256), byte(i)}, linux.NF_DROP, ""))
	}
	if err := nf.NewSetElements(nlmsg.AttrsView(nftUnhex(elemList("filter", "blocklist", elems...))), stack.IP, 0, ms); err != nil {
		b.Fatal(err)
	}
	for _, rb := range nftBenchRules() {
		infos, err := nftables.ParseNestedExprs(nlmsg.AttrsView(rb), 128)
		if err != nil {
			b.Fatal(err)
		}
		r := &nftables.Rule{}
		for _, info := range infos {
			if err := r.AddOpFromExprInfo(nf, tab, info); err != nil {
				b.Fatal(err)
			}
		}
		if err := ch.RegisterRule(r, -1); err != nil {
			b.Fatal(err)
		}
	}
	// A TCP packet to port 8080 runs every rule and ends with the counter.
	pk := nftTCP4(40000, 8080, header.TCPFlagSyn, 2)
	return nf, pk.build()
}

func BenchmarkNftablesEvaluate(b *testing.B) {
	// Building the verdict map logs a warning per element; keep it out of
	// the benchmark output that bench-compare.sh parses.
	oldTarget := log.Log().Emitter
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	nf, pkt := nftBenchState(b)
	log.SetTarget(oldTarget)
	defer pkt.DecRef()
	v, err := nf.EvaluateHook(stack.IP, stack.NFInput, pkt, nil, 0)
	if err != nil || v.Code != uint32(linux.NF_DROP) {
		b.Fatalf("verdict %d %v", v.Code, err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = nf.EvaluateHook(stack.IP, stack.NFInput, pkt, nil, 0)
	}
}
