package main

// Golden data for pkg/tcpip/link/tun: tun.Device over a real netstack with
// IPv4 and ARP. Random operation sequences open, write, read, and release
// devices; the stack answers ICMP echo requests, so reads return real
// replies (and ARP requests on TAP devices).
// tests/Gvx.Tests/TunTests.cs replays the scenarios.
//
//	tun <eth0>
//	<op> <dev> <args> => <result>

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"sort"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/checksum"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/link/tun"
	"z.gfire.dev/gvx/pkg/tcpip/network/arp"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

func init() {
	fdlSteps = append(fdlSteps, struct {
		file string
		fn   func(w *bufio.Writer, r *rand.Rand)
	}{"tun.txt", fdlTun})
}

func fdlErrno(err error) string {
	if err == nil {
		return "0"
	}
	return err.Error()
}

// fdlEcho builds an ICMPv4 echo request from 10.0.0.2 to 10.0.0.1.
func fdlEcho(r *rand.Rand) []byte {
	icmp := make([]byte, header.ICMPv4MinimumSize+r.IntN(20))
	h := header.ICMPv4(icmp)
	h.SetType(header.ICMPv4Echo)
	h.SetIdent(uint16(r.IntN(65536)))
	h.SetSequence(uint16(r.IntN(100)))
	for i := header.ICMPv4MinimumSize; i < len(icmp); i++ {
		icmp[i] = byte(r.IntN(256))
	}
	h.SetChecksum(^checksum.Checksum(icmp, 0))
	return lnkIPv4(tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), 1, uint16(r.IntN(65536)), 0, 0, icmp)
}

// fdlArpReply answers who-has 10.0.0.2 for the device MAC dst.
func fdlArpReply(dst []byte) []byte {
	b := make([]byte, header.EthernetMinimumSize+header.ARPSize)
	header.Ethernet(b).Encode(&header.EthernetFields{SrcAddr: lnkMACs[1], DstAddr: tcpip.LinkAddress(dst), Type: header.ARPProtocolNumber})
	a := header.ARP(b[header.EthernetMinimumSize:])
	a.SetIPv4OverEthernet()
	a.SetOp(header.ARPReply)
	copy(a.HardwareAddressSender(), lnkMACs[1])
	copy(a.ProtocolAddressSender(), []byte{10, 0, 0, 2})
	copy(a.HardwareAddressTarget(), dst)
	copy(a.ProtocolAddressTarget(), []byte{10, 0, 0, 1})
	return b
}

func fdlTun(w *bufio.Writer, r *rand.Rand) {
	for sc := 0; sc < 40; sc++ {
		clock := faketime.NewManualClock()
		s := stack.New(stack.Options{
			NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, arp.NewProtocol},
			Clock:            clock,
			RandSource:       &splitMixSource{s: uint64(sc)},
			SecureRNG:        &ip4Reader{s: splitMixSource{s: uint64(sc) + 1000}},
		})
		eth0 := r.IntN(3) == 0
		if eth0 {
			if err := s.CreateNICWithOptions(s.NextNICID(), channel.New(4, 1500, ""), stack.NICOptions{Name: "eth0"}); err != nil {
				panic(err)
			}
		}
		fmt.Fprintf(w, "tun %t\n", eth0)
		devs := []*tun.Device{{}, {}}
		names := []string{"", "", "tun9", "tap5", "eth0"}
		for op := 0; op < 30; op++ {
			di := r.IntN(2)
			d := devs[di]
			var line string
			k := r.IntN(16)
			if d.Name() == "" && r.IntN(3) != 0 {
				k = 0
			} else if k == 4 && r.IntN(2) == 0 {
				k = 3
			}
			switch {
			case k < 3:
				name := names[r.IntN(len(names))]
				fl := tun.Flags{TUN: r.IntN(4) != 0, NoPacketInfo: r.IntN(2) == 0, Exclusive: r.IntN(4) == 0}
				fl.TAP = !fl.TUN
				if r.IntN(10) == 0 {
					fl.TAP = fl.TUN
				}
				err := d.SetIff(nil, s, name, fl)
				f := d.Flags()
				line = fmt.Sprintf("setiff %d %q %t.%t.%t.%t => %s %q %t.%t.%t.%t", di, name, fl.TUN, fl.TAP, fl.NoPacketInfo, fl.Exclusive, fdlErrno(err), d.Name(), f.TUN, f.TAP, f.NoPacketInfo, f.Exclusive)
			case k < 4:
				// Give the device's NIC the address 10.0.0.1/24 and the route to 10.0.0.0/24.
				name := d.Name()
				var ids []int
				for id, info := range s.NICInfo() {
					if info.Name == name && name != "" {
						ids = append(ids, int(id))
					}
				}
				sort.Ints(ids)
				res := "none"
				if len(ids) == 1 {
					err := s.AddProtocolAddress(tcpip.NICID(ids[0]), tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), PrefixLen: 24}}, stack.AddressProperties{})
					res = lnkErr(err)
					s.SetRouteTable([]tcpip.Route{{Destination: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{10, 0, 0, 0}), PrefixLen: 24}.Subnet(), NIC: tcpip.NICID(ids[0])}})
				}
				line = fmt.Sprintf("addr %d => %s", di, res)
			case k < 9:
				fl := d.Flags()
				var pkt []byte
				switch r.IntN(6) {
				case 0:
					pkt = rbytes(r, r.IntN(24))
				case 1:
					// A TAP device learns 10.0.0.2 from an ARP reply.
					pkt = fdlArpReply([]byte(lnkMACs[0]))
					if mac := d.Name(); mac != "" {
						for _, info := range s.NICInfo() {
							if info.Name == mac {
								pkt = fdlArpReply([]byte(info.LinkAddress))
							}
						}
					}
				default:
					pkt = fdlEcho(r)
					if fl.TAP {
						e := make([]byte, header.EthernetMinimumSize)
						dst := header.EthernetBroadcastAddress
						for _, info := range s.NICInfo() {
							if info.Name == d.Name() && d.Name() != "" {
								dst = info.LinkAddress
							}
						}
						header.Ethernet(e).Encode(&header.EthernetFields{SrcAddr: lnkMACs[1], DstAddr: dst, Type: header.IPv4ProtocolNumber})
						pkt = append(e, pkt...)
					}
				}
				if !fl.NoPacketInfo && r.IntN(8) != 0 {
					pi := make([]byte, 4)
					proto := uint16(header.IPv4ProtocolNumber)
					if len(pkt) >= header.EthernetMinimumSize && fl.TAP {
						proto = binary.BigEndian.Uint16(pkt[12:])
					}
					binary.BigEndian.PutUint16(pi[2:], proto)
					pkt = append(pi, pkt...)
				}
				v := buffer.NewViewWithData(pkt)
				n, err := d.Write(v)
				v.Release()
				line = fmt.Sprintf("write %d %s => %d %s", di, tcpHex(pkt), n, fdlErrno(err))
			case k < 12:
				v, err := d.Read()
				if err != nil {
					line = fmt.Sprintf("read %d => %s", di, fdlErrno(err))
				} else {
					line = fmt.Sprintf("read %d => %s", di, tcpHex(v.AsSlice()))
					v.Release()
				}
			case k < 13:
				mtu, err := d.MTU()
				line = fmt.Sprintf("mtu %d => %d %s %d", di, mtu, fdlErrno(err), d.Readiness(0xffffffff))
			case k < 14:
				v := r.IntN(2) == 0
				line = fmt.Sprintf("persist %d %t => %s", di, v, fdlErrno(d.SetPersistent(v)))
			default:
				d.Release(nil)
				// A released device is reopened as a fresh one.
				devs[di] = &tun.Device{}
				var nics []string
				for id, info := range s.NICInfo() {
					nics = append(nics, fmt.Sprintf("%d:%s", id, info.Name))
				}
				sort.Strings(nics)
				line = fmt.Sprintf("release %d => %v", di, nics)
			}
			// Timers due now (neighbor probes) run on goroutines; let them finish.
			clock.RunImmediatelyScheduledJobs()
			fmt.Fprintln(w, line)
		}
		s.Close()
	}
}
