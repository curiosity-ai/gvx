package main

// Golden data for the policy routing and NIC settings of pkg/tcpip/stack:
// AddRule, DeleteRule, InsertRoute, DeleteRoute, LookupRoute, FindRouteFlow
// with rules, ReversePathValid, NICInfo, SetNICMTU, SetNICName,
// SetNICAddress, and the coordinator checks. The real Go Stack runs with the
// test network protocol numbered as IPv4 and IPv6, so the stack picks the
// rule list of each family. tests/Gvx.Tests/StackFibTests.cs replays it.

import (
	"bufio"
	"bytes"
	"fmt"
	"math/rand/v2"
	"sort"
	"strconv"
	"strings"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

var fib4Addrs = []tcpip.Address{
	tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), tcpip.AddrFrom4([4]byte{10, 0, 1, 1}),
	tcpip.AddrFrom4([4]byte{192, 168, 1, 5}), tcpip.AddrFrom4([4]byte{10, 0, 0, 0}), tcpip.AddrFrom4([4]byte{8, 8, 8, 8}),
	{}, tcpip.AddrFrom4([4]byte{224, 0, 0, 1}), tcpip.AddrFrom4([4]byte{255, 255, 255, 255}), tcpip.AddrFrom4([4]byte{172, 16, 0, 1}),
	tcpip.AddrFrom4([4]byte{10, 1, 2, 3}), tcpip.AddrFrom4([4]byte{127, 0, 0, 1}),
}

var fib6Addrs = []tcpip.Address{
	tcpip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}), tcpip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 2}),
	tcpip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 1, 15: 1}), tcpip.AddrFrom16([16]byte{0xfe, 0x80, 15: 1}),
	tcpip.AddrFrom16([16]byte{}), tcpip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 9}),
	{}, tcpip.AddrFrom16([16]byte{0xff, 0x02, 15: 1}), tcpip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8}),
	tcpip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb9, 15: 1}), tcpip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 2, 15: 3}),
	tcpip.AddrFrom16([16]byte{15: 1}),
}

// fibNICAddrs lists the addresses each NIC may own, per family. NICs never
// share an address: Go walks NICs in map order in places.
var fibNICAddrs = [][]int{{0, 3}, {1, 9}, {2, 10}}

var fibNames = []string{"", "n1", "n2", "n3", "zz"}

func fibAddrs(v6 bool) []tcpip.Address {
	if v6 {
		return fib6Addrs
	}
	return fib4Addrs
}

func fibProto(v6 bool) tcpip.NetworkProtocolNumber {
	if v6 {
		return header.IPv6ProtocolNumber
	}
	return header.IPv4ProtocolNumber
}

func fa(a tcpip.Address) string {
	if a.Len() == 0 {
		return "-"
	}
	return a.String()
}

func fibRuleStr(r stack.PolicyRule) string {
	return fmt.Sprintf("p%d:a%d:t%d:g%d:i%t:s%s/%d:d%s/%d:in%s:out%s:m%d/%d:sp%d:pr%d:tos%d:f%d",
		r.Priority, r.Action, r.Table, r.Goto, r.Invert, fa(r.Src), r.SrcLen, fa(r.Dst), r.DstLen,
		r.InputName, r.OutputName, r.Mark, r.MarkMask, r.SuppressPrefixLen, r.Protocol, r.TOS, r.Flags)
}

func fibRules(s *stack.Stack, v6 bool) string {
	var out []string
	for _, r := range s.Rules(fibProto(v6)) {
		out = append(out, fibRuleStr(r))
	}
	return strings.Join(out, ",")
}

func fibRouteStr(rt tcpip.Route) string {
	return fmt.Sprintf("%s|g%s|n%d|t%d|m%d|ty%d|p%d|sc%d/%t|tos%d|f%d|src%s|mtu%d",
		rt.Destination, fa(rt.Gateway), rt.NIC, rt.Table, rt.Metric, rt.Type, rt.Protocol, rt.Scope, rt.ScopeSet,
		rt.TOS, rt.Flags, fa(rt.SourceHint), rt.MTU)
}

func fibTable(s *stack.Stack) string {
	var out []string
	for _, rt := range s.GetRouteTable() {
		out = append(out, fibRouteStr(rt))
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, ",")
}

// fibOpt draws an optional value: "x" stands for nil.
func fibOpt(r *rand.Rand, vals ...int) (string, *int) {
	if r.IntN(3) != 0 {
		return "x", nil
	}
	v := vals[r.IntN(len(vals))]
	return strconv.Itoa(v), &v
}

func fibInfo(id tcpip.NICID, in stack.NICInfo) string {
	var addrs []string
	for _, pa := range in.ProtocolAddresses {
		addrs = append(addrs, fmt.Sprintf("%d:%s", pa.Protocol, pa.AddressWithPrefix))
	}
	return fmt.Sprintf("%d:%s:%s:[%s]:%t/%t/%t/%t/%t:%d:%d:%d:%d:%d:%s:%d",
		id, in.Name, in.LinkAddress, strings.Join(addrs, ","), in.Flags.Up, in.Flags.Running, in.Flags.Promiscuous,
		in.Flags.Loopback, in.Flags.Multicast, in.MTU, in.ARPHardwareType, len(in.Forwarding), len(in.MulticastForwarding),
		in.Primary, in.Kind, len(in.NetworkStats))
}

func goldenStackFib(w *bufio.Writer, r *rand.Rand) {
	for sc := 0; sc < 150; sc++ {
		handleLocal := r.IntN(2) == 0
		seedBytes := rbytes(r, 64)
		s := stack.New(stack.Options{
			NetworkProtocols: []stack.NetworkProtocolFactory{
				func(*stack.Stack) stack.NetworkProtocol { return &tnProtocol{num: header.IPv4ProtocolNumber} },
				func(*stack.Stack) stack.NetworkProtocol { return &tnProtocol{num: header.IPv6ProtocolNumber} },
			},
			HandleLocal: handleLocal,
			Clock:       faketime.NewManualClock(),
			RandSource:  &splitMixSource{s: 7},
			SecureRNG:   bytes.NewReader(seedBytes),
		})
		fmt.Fprintf(w, "fstack %t %s => %d\n", handleLocal, tcpHex(seedBytes), s.Seed())
		for id := tcpip.NICID(1); id <= 3; id++ {
			loop := id == 3 && r.IntN(3) == 0
			disabled := r.IntN(6) == 0
			minMTU := []uint32{0, 0, 68, 1280}[r.IntN(4)]
			maxMTU := []uint32{0, 9000}[r.IntN(2)]
			multicast := r.IntN(2) == 0
			kind := []string{"", "veth"}[r.IntN(2)]
			l := &chanLink{addr: tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, byte(id)}), mtu: 1500}
			if loop {
				l.caps = stack.CapabilityLoopback
			}
			err := s.CreateNICWithOptions(id, l, stack.NICOptions{Name: fmt.Sprintf("n%d", id), Disabled: disabled, MinMTU: minMTU, MaxMTU: maxMTU, Multicast: multicast, Kind: kind})
			fmt.Fprintf(w, "fnic %d %t %t %d %d %t %s => %s\n", id, loop, disabled, minMTU, maxMTU, multicast, orDash(kind), coreErr(err))
		}
		for k := 0; k < 70; k++ {
			v6 := r.IntN(3) == 0
			addrs := fibAddrs(v6)
			proto := fibProto(v6)
			switch op := r.IntN(30); {
			case op < 4:
				id := tcpip.NICID(1 + r.IntN(3))
				ai := fibNICAddrs[id-1][r.IntN(2)]
				prefix := []int{8, 16, 24, 32, 64}[r.IntN(5)]
				if !v6 && prefix > 32 {
					prefix = 24
				}
				err := s.AddProtocolAddress(id, tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: tcpip.AddressWithPrefix{Address: addrs[ai], PrefixLen: prefix}}, stack.AddressProperties{})
				fmt.Fprintf(w, "faddr %t %d %d %d => %s\n", v6, id, ai, prefix, coreErr(err))
			case op < 8:
				pr := stack.PolicyRule{
					Priority:          []uint32{0, 10, 100, 200, 32765, 32766, 32767, 40000}[r.IntN(8)],
					Action:            stack.RuleAction([]int{1, 1, 1, 2, 3, 6, 7, 8, 0, 5}[r.IntN(10)]),
					Table:             []uint32{0, 100, 200, 253, 254, 255}[r.IntN(6)],
					Goto:              []uint32{0, 50, 150, 200, 32766}[r.IntN(5)],
					Invert:            r.IntN(5) == 0,
					SuppressPrefixLen: []int32{-1, -1, -1, 0, 8, 24}[r.IntN(6)],
					Protocol:          uint8(r.IntN(3)),
					Flags:             uint32(r.IntN(2)),
				}
				si, di := 6, 6
				if r.IntN(3) == 0 {
					si = r.IntN(len(addrs))
					pr.SrcLen = uint8([]int{8, 16, 24, 32, 33, 128, 129}[r.IntN(7)])
				}
				if r.IntN(3) == 0 {
					di = r.IntN(len(addrs))
					pr.DstLen = uint8([]int{8, 16, 24, 32, 33, 128, 129}[r.IntN(7)])
				}
				pr.Src, pr.Dst = addrs[si], addrs[di]
				in, out := 0, 0
				if r.IntN(4) == 0 {
					in = r.IntN(len(fibNames))
				}
				if r.IntN(4) == 0 {
					out = r.IntN(len(fibNames))
				}
				pr.InputName, pr.OutputName = fibNames[in], fibNames[out]
				if r.IntN(4) == 0 {
					pr.Mark = uint32(r.IntN(4))
					pr.MarkMask = []uint32{0, 1, 3, 0xff}[r.IntN(4)]
				}
				if r.IntN(10) == 0 {
					pr.TOS = 4
				}
				excl := r.IntN(2) == 0
				err := s.AddRule(proto, pr, stack.RuleInsert{Excl: excl})
				errStr := "nil"
				if err != nil {
					errStr = err.Error()
				}
				fmt.Fprintf(w, "frule %t %d %d %d %d %t %d %d %d %d %d %d %d %d %d %d %d %t %d => %s ; %s\n",
					v6, pr.Priority, pr.Action, pr.Table, pr.Goto, pr.Invert, si, pr.SrcLen, di, pr.DstLen, in, out,
					pr.Mark, pr.MarkMask, pr.SuppressPrefixLen, pr.Protocol, pr.TOS, excl, pr.Flags, errStr, fibRules(s, v6))
			case op < 10:
				var m stack.RuleMatch
				m.Action = stack.RuleAction([]int{0, 0, 1, 2, 3, 6}[r.IntN(6)])
				m.HasTable = r.IntN(3) == 0
				m.Table = []uint32{100, 200, 254, 255}[r.IntN(4)]
				m.HasPrio = r.IntN(2) == 0
				m.Priority = []uint32{0, 10, 100, 200, 32766, 32767}[r.IntN(6)]
				inS, inP := fibOpt(r, 0, 1, 2, 4)
				if inP != nil {
					m.InputName = &fibNames[*inP]
				}
				outS, outP := fibOpt(r, 0, 2, 3)
				if outP != nil {
					m.OutName = &fibNames[*outP]
				}
				markS, markP := fibOpt(r, 0, 1, 2)
				if markP != nil {
					v := uint32(*markP)
					m.Mark = &v
				}
				maskS, maskP := fibOpt(r, 0, 1, 3)
				if maskP != nil {
					v := uint32(*maskP)
					m.MarkMask = &v
				}
				gotoS, gotoP := fibOpt(r, 0, 150, 200)
				if gotoP != nil {
					v := uint32(*gotoP)
					m.Goto = &v
				}
				protS, protP := fibOpt(r, 0, 1, 2)
				if protP != nil {
					v := uint8(*protP)
					m.Protocol = &v
				}
				supS, supP := fibOpt(r, -1, 0, 8)
				if supP != nil {
					v := int32(*supP)
					m.Suppress = &v
				}
				srcS, srcP := fibOpt(r, 0, 1, 4, 6)
				if srcP != nil {
					m.Src = &addrs[*srcP]
				}
				dstS, dstP := fibOpt(r, 0, 2, 5)
				if dstP != nil {
					m.Dst = &addrs[*dstP]
				}
				m.SrcLen = uint8([]int{0, 0, 8, 24, 32}[r.IntN(5)])
				m.DstLen = uint8([]int{0, 0, 16, 32}[r.IntN(4)])
				m.TOS = uint8([]int{0, 0, 0, 4}[r.IntN(4)])
				removed, err := s.DeleteRule(proto, m)
				res := "nil " + fibRuleStr(removed)
				if err != nil {
					res = err.Error()
				}
				fmt.Fprintf(w, "fdelrule %t %d %t %d %t %d %s %s %s %s %s %s %s %s %s %d %d %d => %s ; %s\n",
					v6, m.Action, m.HasTable, m.Table, m.HasPrio, m.Priority, inS, outS, markS, maskS, gotoS, protS, supS,
					srcS, dstS, m.SrcLen, m.DstLen, m.TOS, res, fibRules(s, v6))
			case op < 15:
				di := r.IntN(len(addrs))
				prefix := []int{0, 8, 16, 24, 32, 64, 128}[r.IntN(7)]
				if !v6 && prefix > 32 {
					prefix = 32
				}
				if di == 6 {
					// The empty address has no subnet.
					di = 0
				}
				rt := tcpip.Route{Destination: tcpip.AddressWithPrefix{Address: addrs[di], PrefixLen: prefix}.Subnet()}
				gi := 6
				if r.IntN(2) == 0 {
					gi = r.IntN(4)
				}
				rt.Gateway = addrs[gi]
				rt.NIC = tcpip.NICID(1 + r.IntN(3))
				rt.Table = []uint32{0, 0, 254, 255, 100, 200}[r.IntN(6)]
				rt.Metric = uint32(r.IntN(3))
				rt.Type = tcpip.RouteType([]int{0, 0, 0, 1, 6, 7, 8, 9}[r.IntN(8)])
				rt.Protocol = uint8(r.IntN(3))
				rt.ScopeSet = r.IntN(4) == 0
				rt.Scope = []uint8{0, 200, 253, 254}[r.IntN(4)]
				if r.IntN(8) == 0 {
					rt.TOS = 4
				}
				rt.Flags = uint32(r.IntN(2))
				srci := 6
				if r.IntN(4) == 0 {
					srci = fibNICAddrs[rt.NIC-1][r.IntN(2)]
				}
				rt.SourceHint = addrs[srci]
				rt.MTU = []uint32{0, 0, 1400}[r.IntN(3)]
				var mode stack.RouteInsert
				mode.Create = r.IntN(4) != 0
				mode.Excl = r.IntN(4) == 0
				mode.Replace = r.IntN(4) == 0
				mode.Append = r.IntN(4) == 0
				res, err := s.InsertRoute(rt, mode)
				errStr := "nil"
				if err != nil {
					errStr = err.Error()
				}
				fmt.Fprintf(w, "froute %t %d %d %d %d %d %d %d %d %t %d %d %d %d %d %t %t %t %t => %t/%t/%t %s ; %s\n",
					v6, di, prefix, gi, rt.NIC, rt.Table, rt.Metric, rt.Type, rt.Protocol, rt.ScopeSet, rt.Scope, rt.TOS, rt.Flags,
					srci, rt.MTU, mode.Create, mode.Excl, mode.Replace, mode.Append, res.Added, res.Replaced, res.SameDestination, errStr, fibTable(s))
			case op < 17:
				di := r.IntN(len(addrs))
				prefix := []int{0, 8, 16, 24, 32, 64, 128}[r.IntN(7)]
				if !v6 && prefix > 32 {
					prefix = 32
				}
				if di == 6 {
					di = 0
				}
				var m stack.RouteMatch
				m.Destination = tcpip.AddressWithPrefix{Address: addrs[di], PrefixLen: prefix}.Subnet()
				m.Table = []uint32{254, 255, 100, 200}[r.IntN(4)]
				m.TOS = uint8([]int{0, 0, 0, 4}[r.IntN(4)])
				m.Metric = uint32([]int{0, 0, 1, 2}[r.IntN(4)])
				m.Type = tcpip.RouteType([]int{0, 0, 1, 6, 9}[r.IntN(5)])
				m.HasScope = r.IntN(4) == 0
				m.Scope = []uint8{0, 200, 253}[r.IntN(3)]
				m.Protocol = uint8([]int{0, 0, 1, 2}[r.IntN(4)])
				gi := 6
				if r.IntN(3) == 0 {
					gi = r.IntN(4)
				}
				m.Gateway = addrs[gi]
				m.NIC = tcpip.NICID(r.IntN(4))
				pi := 6
				if r.IntN(4) == 0 {
					pi = r.IntN(4)
				}
				m.PrefSrc = addrs[pi]
				removed, ok := s.DeleteRoute(m)
				res := "false"
				if ok {
					res = "true " + fibRouteStr(removed)
				}
				fmt.Fprintf(w, "fdelroute %t %d %d %d %d %d %d %t %d %d %d %d %d => %s ; %s\n",
					v6, di, prefix, m.Table, m.TOS, m.Metric, m.Type, m.HasScope, m.Scope, m.Protocol, gi, m.NIC, pi, res, fibTable(s))
			case op < 21:
				mark := uint32(r.IntN(4))
				inNIC := tcpip.NICID(r.IntN(4))
				fsi := 6
				if r.IntN(4) == 0 {
					fsi = r.IntN(len(addrs))
				}
				outNIC := tcpip.NICID(r.IntN(4))
				si := 6
				if r.IntN(3) == 0 {
					si = r.IntN(len(addrs))
				}
				di := r.IntN(len(addrs))
				flow := stack.RouteFlow{Mark: mark, InputNIC: inNIC, Source: addrs[fsi]}
				rt, err := s.LookupRoute(flow, outNIC, addrs[si], addrs[di], proto)
				res := coreErr(err)
				if err == nil {
					res = fibRouteStr(rt)
				}
				fmt.Fprintf(w, "flookup %t %d %d %d %d %d %d => %s\n", v6, mark, inNIC, fsi, outNIC, si, di, res)
			case op < 24:
				mark := uint32(r.IntN(4))
				inNIC := tcpip.NICID(r.IntN(4))
				fsi := 6
				if r.IntN(5) == 0 {
					fsi = r.IntN(len(addrs))
				}
				id := tcpip.NICID(r.IntN(4))
				li := 6
				if r.IntN(3) == 0 {
					li = r.IntN(len(addrs))
				}
				ri := r.IntN(len(addrs))
				flow := stack.RouteFlow{Mark: mark, InputNIC: inNIC, Source: addrs[fsi]}
				rt, err := s.FindRouteFlow(flow, id, addrs[li], addrs[ri], proto, false)
				res := coreErr(err)
				if err == nil {
					res = coreRoute(rt)
					rt.Release()
				}
				fmt.Fprintf(w, "ffind %t %d %d %d %d %d %d => %s\n", v6, mark, inNIC, fsi, id, li, ri, res)
			case op < 26:
				inNIC := tcpip.NICID(r.IntN(4))
				si := r.IntN(len(addrs))
				di := r.IntN(len(addrs))
				mark := uint32(r.IntN(4))
				mode := stack.ReversePathMode(r.IntN(2))
				acceptLocal := r.IntN(2) == 0
				ok := s.ReversePathValid(inNIC, addrs[si], addrs[di], mark, proto, mode, acceptLocal)
				fmt.Fprintf(w, "frpf %t %d %d %d %d %d %t => %t %d\n", v6, inNIC, si, di, mark, mode, acceptLocal, ok, s.DefaultRulePriority(proto))
			case op < 27:
				id := tcpip.NICID(1 + r.IntN(4))
				var err tcpip.Error
				up := r.IntN(2) == 0
				if up {
					err = s.EnableNIC(id)
				} else {
					err = s.DisableNIC(id)
				}
				fmt.Fprintf(w, "fup %d %t => %s %t\n", id, up, coreErr(err), s.CheckNIC(id))
			case op < 28:
				id := tcpip.NICID(1 + r.IntN(4))
				switch r.IntN(3) {
				case 0:
					ni := r.IntN(len(fibNames))
					fmt.Fprintf(w, "fname %d %d => %s\n", id, ni, coreErr(s.SetNICName(id, fibNames[ni])))
				case 1:
					mtu := []uint32{0, 68, 576, 1279, 1280, 1500, 9000, 9001}[r.IntN(8)]
					verr := s.ValidateNICMTU(id, mtu)
					err := s.SetNICMTU(id, mtu)
					fmt.Fprintf(w, "fmtu %d %d => %s %s\n", id, mtu, coreErr(verr), coreErr(err))
				default:
					b := byte(r.IntN(256))
					fmt.Fprintf(w, "flink %d %d => %s\n", id, b, coreErr(s.SetNICAddress(id, tcpip.LinkAddress([]byte{2, 0, 0, 0, 1, b}))))
				}
			case op < 29:
				info := s.NICInfo()
				ids := make([]int, 0, len(info))
				for id := range info {
					ids = append(ids, int(id))
				}
				sort.Ints(ids)
				var out []string
				for _, id := range ids {
					out = append(out, fibInfo(tcpip.NICID(id), info[tcpip.NICID(id)]))
				}
				one := tcpip.NICID(1 + r.IntN(4))
				single, ok := s.SingleNICInfo(one)
				ss := "none"
				if ok {
					ss = fibInfo(one, *single)
				}
				fmt.Fprintf(w, "finfo %d => %s ; %s\n", one, strings.Join(out, " "), ss)
			default:
				id := tcpip.NICID(r.IntN(5))
				mid := tcpip.NICID(r.IntN(5))
				_, verr := s.ValidateNICCoordinator(id, mid)
				_, terr := s.ValidateCoordinatorTarget(mid)
				err := s.SetNICCoordinator(id, mid)
				_, cerr := s.ClearNICCoordinator(id)
				cid, ok := s.GetNICCoordinatorID(id)
				fmt.Fprintf(w, "fcoord %d %d => %s %s %s %s %d %t %t\n", id, mid, coreErr(verr), coreErr(terr), coreErr(err), coreErr(cerr), cid, ok, s.IsCoordinatorNIC(mid))
			}
		}
		s.Destroy()
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
