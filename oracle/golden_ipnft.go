package main

// nftables rules for the ipv4 and ipv6 golden scenarios. A scenario with
// nftables installs base chains on every IP hook of the stack, from rules
// in the text form of the rule interpreter, and then runs its packet
// operations as usual. Each chain prints as one "<p>nft" line that
// tests/Gvx.Tests/IpNftGolden.cs replays.

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"strings"

	gvxrand "z.gfire.dev/gvx/pkg/rand"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/nftables"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// ipNftWords writes b as the little-endian 32-bit words of the interpreter.
// Lengths of 1 and 2 bytes print as one short word.
func ipNftWords(b []byte) string {
	switch len(b) {
	case 1:
		return fmt.Sprintf("0x%02x", b[0])
	case 2:
		return fmt.Sprintf("0x%04x", binary.LittleEndian.Uint16(b))
	}
	var ws []string
	for i := 0; i+4 <= len(b); i += 4 {
		ws = append(ws, fmt.Sprintf("0x%08x", binary.LittleEndian.Uint32(b[i:])))
	}
	return strings.Join(ws, " ")
}

// ipNftRule returns one random rule for the family.
func ipNftRule(r *rand.Rand, v6 bool, addrs []tcpip.Address) string {
	srcOff, dstOff, protoOff, ttlOff := 12, 16, 9, 8
	alen := 4
	if v6 {
		srcOff, dstOff, protoOff, ttlOff = 8, 24, 6, 7
		alen = 16
	}
	verdict := []string{"drop", "accept", "drop", "continue", "return"}[r.IntN(5)]
	imm := fmt.Sprintf("[ immediate reg 0 %s ]", verdict)
	addr := addrs[r.IntN(len(addrs))].AsSlice()
	cmpOp := []string{"eq", "neq", "lt", "gte"}[r.IntN(4)]
	switch r.IntN(9) {
	case 0:
		return fmt.Sprintf("[ payload load %db @ network header + %d => reg 1 ]\n[ cmp %s reg 1 %s ]\n%s", alen, srcOff, cmpOp, ipNftWords(addr), imm)
	case 1:
		return fmt.Sprintf("[ payload load %db @ network header + %d => reg 1 ]\n[ cmp %s reg 1 %s ]\n%s", alen, dstOff, cmpOp, ipNftWords(addr), imm)
	case 2:
		p := []byte{[]byte{1, 58, 253, 250, 17}[r.IntN(5)]}
		return fmt.Sprintf("[ payload load 1b @ network header + %d => reg 1 ]\n[ cmp %s reg 1 %s ]\n[ counter pkts 0 bytes 0 ]\n%s", protoOff, cmpOp, ipNftWords(p), imm)
	case 3:
		t := []byte{byte([]int{1, 2, 9, 64}[r.IntN(4)])}
		return fmt.Sprintf("[ payload load 1b @ network header + %d => reg 1 ]\n[ cmp lt reg 1 %s ]\n%s", ttlOff, ipNftWords(t), imm)
	case 4:
		// Rewrite the TTL or hop limit.
		t := []byte{byte(r.IntN(256))}
		csum := "csum_type 0 csum_off 0 csum_flags 0x0"
		if !v6 {
			csum = "csum_type 1 csum_off 10 csum_flags 0x0"
		}
		return fmt.Sprintf("[ immediate reg 1 %s ]\n[ payload write reg 1 => 1b @ network header + %d %s ]", ipNftWords(t), ttlOff, csum)
	case 5:
		// Rewrite the source address.
		csum := "csum_type 0 csum_off 0 csum_flags 0x0"
		if !v6 {
			csum = "csum_type 1 csum_off 10 csum_flags 0x0"
		}
		return fmt.Sprintf("[ immediate reg 1 %s ]\n[ payload write reg 1 => %db @ network header + %d %s ]", ipNftWords(addr), alen, srcOff, csum)
	case 6:
		l := make([]byte, 4)
		binary.LittleEndian.PutUint32(l, uint32([]int{40, 100, 1000, 1400}[r.IntN(4)]))
		return fmt.Sprintf("[ meta load len => reg 1 ]\n[ cmp %s reg 1 %s ]\n%s", cmpOp, ipNftWords(l), imm)
	case 7:
		// The destination port of the test transport.
		p := make([]byte, 2)
		binary.BigEndian.PutUint16(p, uint16([]int{80, 81, 4000}[r.IntN(3)]))
		return fmt.Sprintf("[ payload load 2b @ transport header + 2 => reg 1 ]\n[ cmp %s reg 1 %s ]\n%s", cmpOp, ipNftWords(p), imm)
	default:
		return fmt.Sprintf("[ meta load l4proto => reg 1 ]\n[ cmp eq reg 1 %s ]\n[ counter pkts 0 bytes 0 ]\n%s", ipNftWords([]byte{[]byte{1, 58, 253, 250}[r.IntN(4)]}), imm)
	}
}

// ipNftSetup installs random base chains on the hooks of the family and
// prints one line per chain: "<p>nft af hook priority policy rules => result".
func ipNftSetup(w *bufio.Writer, r *rand.Rand, s *stack.Stack, clock tcpip.Clock, prefix string, v6 bool, addrs []tcpip.Address) {
	af := stack.IP
	if v6 {
		af = stack.IP6
	}
	if r.IntN(4) == 0 {
		af = stack.Inet
	}
	nftables.EnableNFTables()
	nf := nftables.NewNFTables(s, clock, gvxrand.RNG{Reader: &nftRandReader{n: 1}})
	tab, err := nf.AddTable(af, "t", false)
	if err != nil {
		panic(err)
	}
	fmt.Fprintf(w, "%snftinit %d => ok\n", prefix, af)
	hooks := []stack.NFHook{stack.NFPrerouting, stack.NFInput, stack.NFForward, stack.NFOutput, stack.NFPostrouting}
	for i, h := range hooks {
		if r.IntN(5) == 0 {
			continue
		}
		prio := []int{0, -100, 100}[r.IntN(3)]
		policy := []uint8{1, 1, 1, 0}[r.IntN(4)]
		var rules []string
		for n := r.IntN(4); n > 0; n-- {
			rules = append(rules, ipNftRule(r, v6, addrs))
		}
		res := "ok"
		info := nftables.NewBaseChainInfo(nftables.BaseChainTypeFilter, h, nftables.NewIntPriority(prio), "", false)
		c, err := nf.AddChainToTable(tab, fmt.Sprintf("c%d", i), info, "", true, 0, nil, policy)
		if err != nil {
			res = err.Error()
		} else {
			for _, text := range rules {
				rule, err := nftables.InterpretRule(text)
				if err == nil {
					err = c.RegisterRule(rule, -1)
				}
				if err != nil {
					res = err.Error()
					break
				}
			}
		}
		hs := make([]string, len(rules))
		for j, text := range rules {
			hs[j] = tcpHex([]byte(text))
		}
		fmt.Fprintf(w, "%snft %d %d %d %d %s => %s\n", prefix, af, h, prio, policy, orDash(strings.Join(hs, ",")), res)
	}
	s.SetNFTables(nf)
	s.SetNFTablesConfigured(true)
}
