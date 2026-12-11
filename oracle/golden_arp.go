package main

// Golden data for pkg/tcpip/network/arp and the duplicate address detection
// of pkg/tcpip/network/internal/ip, driven through the real Go stack. The
// stack runs ARP with the test network protocol numbered as IPv4 (without its
// own resolver), on resolution-required links. The script injects ARP
// packets, writes IPv4 packets that need resolution, starts DAD, and drives
// the timers with a manual clock. tests/Gvx.Tests/ArpTests.cs replays it.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/network/arp"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

func init() { registerGolden("arp", goldenArp) }

func goldenArp(dir string) error {
	r := rand.New(rand.NewPCG(500, 17))
	return createText(filepath.Join(dir, "arp.txt"), func(w *bufio.Writer) { goldenArpScenarios(w, r) })
}

var arpAddrs = []tcpip.Address{
	tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), tcpip.AddrFrom4([4]byte{10, 0, 0, 3}),
	tcpip.AddrFrom4([4]byte{10, 0, 0, 254}), tcpip.AddrFrom4([4]byte{192, 168, 1, 1}), tcpip.AddrFrom4([4]byte{192, 168, 1, 7}),
	tcpip.AddrFrom4([4]byte{}), tcpip.AddrFrom4([4]byte{255, 255, 255, 255}), tcpip.AddrFrom4([4]byte{224, 0, 0, 5}),
	tcpip.AddrFrom4([4]byte{8, 8, 8, 8}), tcpip.AddrFrom4([4]byte{10, 0, 0, 9}),
}

var arpLinks = [][]byte{
	{2, 0, 0, 0, 0, 0xa}, {2, 0, 0, 0, 0, 0xb}, {2, 0, 0, 0, 0, 1}, {0, 0, 0, 0, 0, 0}, {0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
}

func arpCounters(a *tcpip.ARPStats) string {
	return fmt.Sprintf("%d/%d/%d/%d/%d/%d/%d/%d/%d/%d/%d/%d", a.PacketsReceived.Value(), a.DisabledPacketsReceived.Value(),
		a.MalformedPacketsReceived.Value(), a.RequestsReceived.Value(), a.RequestsReceivedUnknownTargetAddress.Value(),
		a.OutgoingRequestInterfaceHasNoLocalAddressErrors.Value(), a.OutgoingRequestBadLocalAddressErrors.Value(),
		a.OutgoingRequestsDropped.Value(), a.OutgoingRequestsSent.Value(), a.RepliesReceived.Value(),
		a.OutgoingRepliesDropped.Value(), a.OutgoingRepliesSent.Value())
}

func dadResultString(res stack.DADResult) string {
	switch r := res.(type) {
	case *stack.DADSucceeded:
		return "ok"
	case *stack.DADError:
		return "err:" + coreErr(r.Err)
	case *stack.DADAborted:
		return "aborted"
	case *stack.DADDupAddrDetected:
		return "dup:" + r.HolderLinkAddress.String()
	}
	return "?"
}

func goldenArpScenarios(w *bufio.Writer, r *rand.Rand) {
	for sc := 0; sc < 100; sc++ {
		var log []string
		clock := faketime.NewManualClock()
		disp := &nudLog{log: &log}
		mu := &disp.mu
		dadTx := uint8(r.IntN(4))
		dadTimer := []time.Duration{0, time.Second, 2 * time.Second}[r.IntN(3)]
		s := stack.New(stack.Options{
			NetworkProtocols: []stack.NetworkProtocolFactory{
				arp.NewProtocolWithOptions(arp.Options{DADConfigs: stack.DADConfigurations{DupAddrDetectTransmits: dadTx, RetransmitTimer: dadTimer}}),
				func(*stack.Stack) stack.NetworkProtocol {
					return &tnProtocol{num: header.IPv4ProtocolNumber, noRes: true}
				},
			},
			TransportProtocols: []stack.TransportProtocolFactory{func(*stack.Stack) stack.TransportProtocol { return &ttProtocol{} }},
			Clock:              clock,
			RandSource:         &splitMixSource{s: uint64(sc)},
			SecureRNG:          bytes.NewReader(make([]byte, 64)),
			NUDDisp:            disp,
		})
		links := []*chanLink{
			{addr: tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, 1}), mtu: 1500, caps: stack.CapabilityResolutionRequired},
			{addr: tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, 2}), mtu: 1500, caps: stack.CapabilityResolutionRequired},
		}
		for i, l := range links {
			if err := s.CreateNIC(tcpip.NICID(i+1), l); err != nil {
				panic(err)
			}
		}
		a1 := r.IntN(3) != 0
		a2 := r.IntN(2) == 0
		if a1 {
			if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: header.IPv4ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: arpAddrs[0], PrefixLen: 24}}, stack.AddressProperties{}); err != nil {
				panic(err)
			}
		}
		if a2 {
			if err := s.AddProtocolAddress(2, tcpip.ProtocolAddress{Protocol: header.IPv4ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: arpAddrs[4], PrefixLen: 24}}, stack.AddressProperties{}); err != nil {
				panic(err)
			}
		}
		s.SetRouteTable([]tcpip.Route{
			{Destination: tcpip.AddressWithPrefix{Address: arpAddrs[0], PrefixLen: 24}.Subnet(), NIC: 1},
			{Destination: tcpip.AddressWithPrefix{Address: arpAddrs[4], PrefixLen: 24}.Subnet(), NIC: 2},
			{Destination: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{}), PrefixLen: 0}.Subnet(), Gateway: arpAddrs[3], NIC: 1},
		})
		fmt.Fprintf(w, "astack %d %d %d %t %t => ok\n", sc, dadTx, dadTimer, a1, a2)
		for k := 0; k < 40; k++ {
			var line string
			switch op := r.IntN(24); {
			case op < 8:
				nic := 1 + r.IntN(2)
				b := make([]byte, header.ARPSize)
				h := header.ARP(b)
				h.SetIPv4OverEthernet()
				h.SetOp(header.ARPOp(1 + r.IntN(2)))
				if r.IntN(12) == 0 {
					h.SetOp(header.ARPOp(3))
				}
				copy(h.HardwareAddressSender(), arpLinks[r.IntN(3)])
				copy(h.ProtocolAddressSender(), arpAddrs[[]int{1, 2, 3, 0, 4, 5, 6, 10}[r.IntN(8)]].AsSlice())
				copy(h.HardwareAddressTarget(), arpLinks[2+r.IntN(3)])
				copy(h.ProtocolAddressTarget(), arpAddrs[[]int{0, 0, 4, 10, 1, 9}[r.IntN(6)]].AsSlice())
				switch r.IntN(10) {
				case 0:
					b = b[:r.IntN(header.ARPSize)]
				case 1:
					binary.BigEndian.PutUint16(b, 7)
				}
				pt := tcpip.PacketType([]int{0, 0, 0, 3, 3, 1, 4}[r.IntN(7)])
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
				pkt.PktType = pt
				links[nic-1].disp.DeliverNetworkPacket(arp.ProtocolNumber, pkt)
				pkt.DecRef()
				line = fmt.Sprintf("arpin %d %d %s => ok", nic, pt, tcpHex(b))
			case op < 11:
				ai := r.IntN(len(arpAddrs))
				rt, err := s.FindRoute(0, tcpip.Address{}, arpAddrs[ai], header.IPv4ProtocolNumber, false)
				out := coreErr(err)
				if err == nil {
					pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: tnHdrLen + ttHdrLen, Payload: buffer.MakeWithData([]byte{byte(k)})})
					th := pkt.TransportHeader().Push(ttHdrLen)
					binary.BigEndian.PutUint16(th, 4000)
					binary.BigEndian.PutUint16(th[2:], 80)
					werr := rt.WritePacket(stack.NetworkHeaderParams{Protocol: ttProto, TTL: 64}, pkt)
					pkt.DecRef()
					out = fmt.Sprintf("%s %s", coreErr(werr), rt.RemoteLinkAddress())
					rt.Release()
				}
				line = fmt.Sprintf("awrite %d %d => %s", ai, k, out)
			case op < 13:
				nic := tcpip.NICID(1 + r.IntN(2))
				ai := r.IntN(len(arpAddrs))
				li := []int{6, 6, 0, 1, 4}[r.IntN(5)]
				err := s.GetLinkAddress(nic, arpAddrs[ai], arpAddrs[li], header.IPv4ProtocolNumber, func(res stack.LinkResolutionResult) {
					mu.Lock()
					log = append(log, fmt.Sprintf("res:%s:%s:%s", arpAddrs[ai], res.LinkAddress, coreErr(res.Err)))
					mu.Unlock()
				})
				line = fmt.Sprintf("aget %d %d %d => %s", nic, ai, li, coreErr(err))
			case op < 17:
				nic := tcpip.NICID(1 + r.IntN(3))
				ai := []int{0, 1, 2, 4, 5}[r.IntN(5)]
				proto := header.IPv4ProtocolNumber
				if r.IntN(8) == 0 {
					proto = arp.ProtocolNumber
				}
				id := k
				res, err := s.CheckDuplicateAddress(nic, proto, arpAddrs[ai], func(res stack.DADResult) {
					// The handler runs with the ARP lock held, from timers or packets.
					mu.Lock()
					log = append(log, fmt.Sprintf("dad:%d:%s:%s", id, arpAddrs[ai], dadResultString(res)))
					mu.Unlock()
				})
				line = fmt.Sprintf("adad %d %d %d %d => %d %s", nic, proto, ai, id, res, coreErr(err))
			case op < 18:
				nic := tcpip.NICID(1 + r.IntN(2))
				c := stack.DADConfigurations{DupAddrDetectTransmits: uint8(r.IntN(3)), RetransmitTimer: []time.Duration{0, time.Second, 3 * time.Second}[r.IntN(3)]}
				ep, err := s.GetNetworkEndpoint(nic, arp.ProtocolNumber)
				if err == nil {
					ep.(stack.DuplicateAddressDetector).SetDADConfigurations(c)
				}
				line = fmt.Sprintf("adadcfg %d %d %d => %s", nic, c.DupAddrDetectTransmits, c.RetransmitTimer, coreErr(err))
			case op < 21:
				d := []time.Duration{0, 500 * time.Millisecond, time.Second, 2 * time.Second, 5 * time.Second}[r.IntN(5)]
				clock.Advance(d)
				line = fmt.Sprintf("aadvance %d => ok", d)
			case op < 22:
				nic := tcpip.NICID(1 + r.IntN(2))
				en := r.IntN(2) == 0
				line = fmt.Sprintf("aproto %d %t => %s", nic, en, coreErr(s.SetNICNetworkProtocolEnabled(nic, arp.ProtocolNumber, en)))
			case op < 23:
				nic := tcpip.NICID(1 + r.IntN(2))
				up := r.IntN(3) != 0
				var err tcpip.Error
				if up {
					err = s.EnableNIC(nic)
				} else {
					err = s.DisableNIC(nic)
				}
				line = fmt.Sprintf("aup %d %t => %s", nic, up, coreErr(err))
			default:
				nic := tcpip.NICID(1 + r.IntN(2))
				ai := []int{0, 4, 2}[r.IntN(3)]
				var err tcpip.Error
				add := r.IntN(2) == 0
				if add {
					err = s.AddProtocolAddress(nic, tcpip.ProtocolAddress{Protocol: header.IPv4ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: arpAddrs[ai], PrefixLen: 24}}, stack.AddressProperties{})
				} else {
					err = s.RemoveAddress(nic, arpAddrs[ai])
				}
				line = fmt.Sprintf("aaddr %d %d %t => %s", nic, ai, add, coreErr(err))
			}
			clock.RunImmediatelyScheduledJobs()
			fmt.Fprintln(w, line)
			mu.Lock()
			for i, l := range links {
				for _, o := range l.written {
					log = append(log, fmt.Sprintf("out%d:%s", i+1, o))
				}
				l.written = nil
			}
			sort.Strings(log)
			if len(log) > 0 {
				fmt.Fprintf(w, "alog => %s\n", strings.Join(log, ","))
			}
			log = log[:0]
			mu.Unlock()
			var es []string
			for nic := tcpip.NICID(1); nic <= 2; nic++ {
				entries, err := s.Neighbors(nic, header.IPv4ProtocolNumber)
				if err != nil {
					es = append(es, fmt.Sprintf("%d:%s", nic, coreErr(err)))
				}
				for _, e := range entries {
					es = append(es, fmt.Sprintf("%d:%s", nic, neighString(e)))
				}
			}
			sort.Strings(es)
			fmt.Fprintf(w, "aentries => %s\n", strings.Join(es, ","))
		}
		var st []string
		for nic := tcpip.NICID(1); nic <= 2; nic++ {
			ep, err := s.GetNetworkEndpoint(nic, arp.ProtocolNumber)
			if err != nil {
				panic(err)
			}
			st = append(st, arpCounters(&ep.Stats().(*arp.Stats).ARP))
		}
		gs := s.Stats().ARP
		st = append(st, arpCounters(&gs))
		fmt.Fprintf(w, "astats => %s\n", strings.Join(st, " "))
		s.Destroy()
	}
}
