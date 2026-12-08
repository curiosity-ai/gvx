package main

// Golden data for the neighbor cache, NUD timers, link resolution in Route,
// and packets pending resolution. One NIC uses a resolution-required link;
// the test network endpoint (golden_stack_core.go) logs link address requests,
// and the script answers with probes and confirmations while a manual clock
// drives the timers. Immediate timers run on goroutines, so after every op the
// script waits for them and prints each log sorted.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"sort"
	"strings"
	"sync"
	"time"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

type nudLog struct {
	mu  sync.Mutex
	log *[]string
}

func (d *nudLog) line(s string) {
	d.mu.Lock()
	*d.log = append(*d.log, s)
	d.mu.Unlock()
}

func (d *nudLog) add(kind string, nic tcpip.NICID, e stack.NeighborEntry) {
	d.line(fmt.Sprintf("%s:%d:%s:%s:%s:%d", kind, nic, e.Addr, e.LinkAddr, e.State, e.UpdatedAt.Sub(tcpip.MonotonicTime{})))
}

func (d *nudLog) OnNeighborAdded(n tcpip.NICID, e stack.NeighborEntry)   { d.add("add", n, e) }
func (d *nudLog) OnNeighborChanged(n tcpip.NICID, e stack.NeighborEntry) { d.add("chg", n, e) }
func (d *nudLog) OnNeighborRemoved(n tcpip.NICID, e stack.NeighborEntry) { d.add("rm", n, e) }

var neighAddrs = []tcpip.Address{
	tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), tcpip.AddrFrom4([4]byte{10, 0, 0, 3}), tcpip.AddrFrom4([4]byte{10, 0, 0, 4}),
	tcpip.AddrFrom4([4]byte{10, 0, 0, 254}), tcpip.AddrFrom4([4]byte{8, 8, 8, 8}), tcpip.AddrFrom4([4]byte{255, 255, 255, 255}),
	tcpip.AddrFrom4([4]byte{10, 0, 0, 255}), tcpip.AddrFrom4([4]byte{224, 0, 0, 5}),
}

var neighLinks = []tcpip.LinkAddress{"", tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, 0xa}), tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, 0xb})}

func neighString(e stack.NeighborEntry) string {
	return fmt.Sprintf("%s/%s/%s/%d", e.Addr, e.LinkAddr, e.State, e.UpdatedAt.Sub(tcpip.MonotonicTime{}))
}

func goldenStackNeigh(w *bufio.Writer, r *rand.Rand) {
	for sc := 0; sc < 80; sc++ {
		var log []string
		num := tcpip.NetworkProtocolNumber(0x0800)
		if r.IntN(3) == 0 {
			num = tnProto
		}
		clock := faketime.NewManualClock()
		disp := &nudLog{log: &log}
		np := &tnProtocol{num: num, lg: disp}
		mu := &disp.mu
		s := stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{func(*stack.Stack) stack.NetworkProtocol { return np }},
			TransportProtocols: []stack.TransportProtocolFactory{func(*stack.Stack) stack.TransportProtocol { return &ttProtocol{} }},
			Clock:              clock,
			RandSource:         &splitMixSource{s: uint64(sc)},
			SecureRNG:          bytes.NewReader(make([]byte, 64)),
			NUDDisp:            disp,
		})
		l := &chanLink{addr: tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, 1}), mtu: 1500, caps: stack.CapabilityResolutionRequired}
		if err := s.CreateNIC(1, l); err != nil {
			panic(err)
		}
		if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: num, AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), PrefixLen: 24}}, stack.AddressProperties{}); err != nil {
			panic(err)
		}
		s.SetRouteTable([]tcpip.Route{
			{Destination: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{10, 0, 0, 0}), PrefixLen: 24}.Subnet(), NIC: 1},
			{Destination: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{}), PrefixLen: 0}.Subnet(), Gateway: neighAddrs[3], NIC: 1},
		})
		fmt.Fprintf(w, "nstack %d %d => ok\n", num, sc)
		ep := np.eps[0]
		for k := 0; k < 50; k++ {
			var line string
			switch op := r.IntN(22); {
			case op < 5:
				ai := r.IntN(len(neighAddrs))
				payload := rbytes(r, 1+r.IntN(3))
				rt, err := s.FindRoute(0, tcpip.Address{}, neighAddrs[ai], num, false)
				out := coreErr(err)
				if err == nil {
					pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: tnHdrLen + ttHdrLen, Payload: buffer.MakeWithData(payload)})
					th := pkt.TransportHeader().Push(ttHdrLen)
					binary.BigEndian.PutUint16(th, 4000)
					binary.BigEndian.PutUint16(th[2:], 80)
					werr := rt.WritePacket(stack.NetworkHeaderParams{Protocol: ttProto, TTL: 64}, pkt)
					pkt.DecRef()
					out = fmt.Sprintf("%s %t %s", coreErr(werr), rt.IsResolutionRequired(), rt.RemoteLinkAddress())
					rt.Release()
				}
				line = fmt.Sprintf("nwrite %d %s => %s", ai, tcpHex(payload), out)
			case op < 7:
				ai := r.IntN(len(neighAddrs))
				err := s.GetLinkAddress(1, neighAddrs[ai], tcpip.Address{}, num, func(res stack.LinkResolutionResult) {
					mu.Lock()
					log = append(log, fmt.Sprintf("res:%s:%s:%s", neighAddrs[ai], res.LinkAddress, coreErr(res.Err)))
					mu.Unlock()
				})
				line = fmt.Sprintf("nget %d => %s", ai, coreErr(err))
			case op < 10:
				ai, li := r.IntN(len(neighAddrs)), 1+r.IntN(2)
				err := ep.nic.HandleNeighborProbe(num, neighAddrs[ai], neighLinks[li])
				line = fmt.Sprintf("nprobe %d %d => %s", ai, li, coreErr(err))
			case op < 14:
				ai, li := r.IntN(len(neighAddrs)), r.IntN(3)
				f := stack.ReachabilityConfirmationFlags{Solicited: r.IntN(3) != 0, Override: r.IntN(2) == 0, IsRouter: r.IntN(4) == 0}
				err := ep.nic.HandleNeighborConfirmation(num, neighAddrs[ai], neighLinks[li], f)
				line = fmt.Sprintf("nconfirm %d %d %t %t %t => %s", ai, li, f.Solicited, f.Override, f.IsRouter, coreErr(err))
			case op < 15:
				ai, li := r.IntN(len(neighAddrs)), 1+r.IntN(2)
				line = fmt.Sprintf("nstatic %d %d => %s", ai, li, coreErr(s.AddStaticNeighbor(1, num, neighAddrs[ai], neighLinks[li])))
			case op < 16:
				ai := r.IntN(len(neighAddrs))
				line = fmt.Sprintf("nremove %d => %s", ai, coreErr(s.RemoveNeighbor(1, num, neighAddrs[ai])))
			case op < 17:
				if r.IntN(3) != 0 {
					continue
				}
				line = fmt.Sprintf("nclear => %s", coreErr(s.ClearNeighbors(1, num)))
			case op < 20:
				d := []time.Duration{0, 500 * time.Millisecond, time.Second, 3 * time.Second, 5 * time.Second, 40 * time.Second}[r.IntN(6)]
				clock.Advance(d)
				line = fmt.Sprintf("nadvance %d => ok", d)
			case op < 21:
				ai := r.IntN(len(neighAddrs))
				rt, err := s.FindRoute(0, tcpip.Address{}, neighAddrs[ai], num, false)
				if err == nil {
					rt.ConfirmReachable()
					rt.Release()
				}
				line = fmt.Sprintf("nreach %d => %s", ai, coreErr(err))
			default:
				c, err := s.NUDConfigurations(1, num)
				if err == nil {
					c.MaxMulticastProbes = uint32(r.IntN(4))
					c.MaxUnicastProbes = uint32(r.IntN(4))
					c.RetransmitTimer = time.Duration(r.IntN(3)) * time.Second
					err = s.SetNUDConfigurations(1, num, c)
				}
				th := stack.NeighborGCThresholds{Thresh1: 1, Thresh2: int32(1 + r.IntN(4)), Thresh3: int32(3 + r.IntN(4))}
				gerr := s.SetNeighborGCThresholds(num, th)
				line = fmt.Sprintf("ncfg %d %d %d %d %d => %s %s", c.MaxMulticastProbes, c.MaxUnicastProbes, c.RetransmitTimer, th.Thresh2, th.Thresh3, coreErr(err), coreErr(gerr))
			}
			clock.RunImmediatelyScheduledJobs()
			fmt.Fprintln(w, line)
			mu.Lock()
			for _, o := range l.written {
				log = append(log, "out:"+o)
			}
			l.written = nil
			sort.Strings(log)
			if len(log) > 0 {
				fmt.Fprintf(w, "nlog => %s\n", strings.Join(log, ","))
			}
			log = log[:0]
			mu.Unlock()
			entries, err := s.Neighbors(1, num)
			var es []string
			for _, e := range entries {
				es = append(es, neighString(e))
			}
			sort.Strings(es)
			fmt.Fprintf(w, "nentries => %s %s\n", coreErr(err), strings.Join(es, ","))
		}
		st := s.Stats()
		fmt.Fprintf(w, "nstats => %d %d %d %d\n", st.IP.OutgoingPacketErrors.Value(), st.NICs.Neighbor.UnreachableEntryLookups.Value(),
			st.NICs.Neighbor.DroppedConfirmationForNoninitiatedNeighbor.Value(), st.NICs.Neighbor.DroppedInvalidLinkAddressConfirmations.Value())
		s.Destroy()
	}
}
