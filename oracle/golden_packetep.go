package main

// Golden data for pkg/tcpip/transport/packet. Each scenario builds a stack
// with two ethernet-over-channel NICs and the test network protocol of
// golden_stack_core.go, then drives packet endpoints with random binds,
// inbound frames, writes, reads, and socket options. The C# replay is
// tests/Gvx.Tests/PacketEndpointTests.cs.

import (
	"bufio"
	"bytes"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/link/ethernet"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/packet"
	"z.gfire.dev/gvx/pkg/waiter"
)

func init() { registerGolden("packetep", goldenPacketEp) }

func goldenPacketEp(dir string) error {
	r := rand.New(rand.NewPCG(1300, 41))
	return createText(filepath.Join(dir, "packet.txt"), func(w *bufio.Writer) { goldenPacketEpScenarios(w, r) })
}

// pktepMMap is a fake PACKET_MMAP ring: it takes packets of even size.
type pktepMMap struct {
	log     *[]string
	handled uint32
}

func (m *pktepMMap) HandlePacket(nicID tcpip.NICID, netProto tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) bool {
	if pkt.Size()%2 != 0 {
		return false
	}
	m.handled++
	*m.log = append(*m.log, fmt.Sprintf("mmap:%d:%d:%d", nicID, netProto, pkt.Size()))
	return true
}

func (m *pktepMMap) Close() { *m.log = append(*m.log, "mmapclose") }

func (m *pktepMMap) Readiness(mask waiter.EventMask) waiter.EventMask {
	if m.handled > 0 {
		return mask & waiter.EventIn
	}
	return 0
}

func (m *pktepMMap) Stats() tcpip.TpacketStats {
	return tcpip.TpacketStats{Packets: m.handled, Dropped: 7}
}

var pktepLinkAddrs = []tcpip.LinkAddress{
	"", tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, 1}), tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, 2}),
	tcpip.LinkAddress([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}), tcpip.LinkAddress([]byte{1, 0, 0x5e, 0, 0, 1}),
	tcpip.LinkAddress([]byte{2, 0, 0, 0, 0, 9}),
}

var pktepProtos = []tcpip.NetworkProtocolNumber{0, tnProto, header.EthernetProtocolAll, 0x0800}

// pktepNanos is 0 for the zero time, whose UnixNano is undefined.
func pktepNanos(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

func pktepErr(e tcpip.Error) string {
	if e == nil {
		return "nil"
	}
	return errTypeName(e)
}

func goldenPacketEpScenarios(w *bufio.Writer, r *rand.Rand) {
	for sc := 0; sc < 60; sc++ {
		clock := faketime.NewManualClock()
		allowWrite := r.IntN(5) != 0
		s := stack.New(stack.Options{
			NetworkProtocols:         []stack.NetworkProtocolFactory{func(*stack.Stack) stack.NetworkProtocol { return &tnProtocol{noRes: true} }},
			Clock:                    clock,
			AllowPacketEndpointWrite: allowWrite,
		})
		fmt.Fprintf(w, "stack %t\n", allowWrite)
		if r.IntN(3) == 0 {
			def := 4096 * (1 + r.IntN(3))
			err := s.SetOption(tcpip.ReceiveBufferSizeOption{Min: 4096, Default: def, Max: 1 << 20})
			fmt.Fprintf(w, "rcvopt %d => %s\n", def, pktepErr(err))
		}
		var chans []*channel.Endpoint
		for id := tcpip.NICID(1); id <= 2; id++ {
			ch := channel.New(64, 1500, pktepLinkAddrs[id])
			deliver := id == 1 || r.IntN(3) != 0
			err := s.CreateNICWithOptions(id, ethernet.New(ch), stack.NICOptions{DeliverLinkPackets: deliver})
			fmt.Fprintf(w, "nic %d %t => %s\n", id, deliver, pktepErr(err))
			chans = append(chans, ch)
		}
		var events []string
		var eps []tcpip.Endpoint
		var log []string
		drain := func() string {
			var out []string
			for i, ch := range chans {
				for {
					p := ch.Read()
					if p == nil {
						break
					}
					v := p.ToView()
					out = append(out, fmt.Sprintf("out%d:%d:%d:%s", i+1, p.NetworkProtocolNumber, p.Mark, tcpHex(v.AsSlice())))
					v.Release()
					p.DecRef()
				}
			}
			out = append(out, log...)
			out = append(out, events...)
			log, events = nil, nil
			if len(out) == 0 {
				return "-"
			}
			return strings.Join(out, ",")
		}
		newEP := func() {
			cooked := r.IntN(2) == 0
			proto := pktepProtos[r.IntN(len(pktepProtos))]
			wq := &waiter.Queue{}
			idx := len(eps)
			e := waiter.NewFunctionEntry(waiter.EventIn|waiter.EventOut|waiter.EventHUp|waiter.EventErr, func(m waiter.EventMask) {
				events = append(events, fmt.Sprintf("ev%d:%d", idx, m))
			})
			wq.EventRegister(&e)
			eps = append(eps, packet.NewEndpoint(s, cooked, proto, wq))
			fmt.Fprintf(w, "new %d %t %d => %s\n", idx, cooked, proto, drain())
		}
		newEP()
		for k := 0; k < 50; k++ {
			op := r.IntN(22)
			if op < 2 {
				newEP()
				continue
			}
			i := r.IntN(len(eps))
			ep := eps[i]
			switch {
			case op < 4:
				nic := tcpip.NICID(r.IntN(4))
				proto := []tcpip.NetworkProtocolNumber{0, tnProto, header.EthernetProtocolAll}[r.IntN(3)]
				err := ep.Bind(tcpip.FullAddress{NIC: nic, Port: uint16(proto)})
				fmt.Fprintf(w, "bind %d %d %d => %s %s\n", i, nic, proto, pktepErr(err), drain())
			case op < 9:
				nic := 1 + r.IntN(2)
				dst := pktepLinkAddrs[1+r.IntN(5)]
				src := pktepLinkAddrs[1+r.IntN(5)]
				typ := []tcpip.NetworkProtocolNumber{tnProto, tnProto, 0x0800}[r.IntN(3)]
				frame := make([]byte, header.EthernetMinimumSize)
				header.Ethernet(frame).Encode(&header.EthernetFields{SrcAddr: src, DstAddr: dst, Type: typ})
				plen := r.IntN(31)
				if r.IntN(6) == 0 {
					plen = 1200 + r.IntN(200)
				}
				frame = append(frame, rbytes(r, plen)...)
				us := 1 + r.IntN(1000)
				clock.Advance(time.Duration(us) * time.Microsecond)
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
				chans[nic-1].InjectInbound(0, pkt)
				pkt.DecRef()
				fmt.Fprintf(w, "in %d %d %s => %s\n", nic, us, tcpHex(frame), drain())
			case op < 12:
				var opts tcpip.WriteOptions
				spec := "-"
				if r.IntN(2) == 0 {
					to := tcpip.FullAddress{NIC: tcpip.NICID(r.IntN(4)), LinkAddr: pktepLinkAddrs[r.IntN(len(pktepLinkAddrs))], Port: uint16(pktepProtos[r.IntN(len(pktepProtos))])}
					opts.To = &to
					spec = fmt.Sprintf("%d/%s/%d", to.NIC, to.LinkAddr, to.Port)
				}
				size := []int{0, 5, 14, 20, 40, 65536}[r.IntN(6)]
				data := rbytes(r, size)
				dspec := tcpHex(data)
				if size > 1000 {
					dspec = fmt.Sprintf("big%d", size)
				}
				mark := 0
				if r.IntN(4) == 0 {
					mark = 1 + r.IntN(100)
					ep.SocketOptions().SetMark(uint32(mark))
				}
				n, err := ep.Write(bytes.NewReader(data), opts)
				fmt.Fprintf(w, "write %d %s %d %s => %d %s %s\n", i, spec, mark, dspec, n, pktepErr(err), drain())
			case op < 15:
				opts := tcpip.ReadOptions{Peek: r.IntN(3) == 0, NeedRemoteAddr: r.IntN(2) == 0, NeedLinkPacketInfo: r.IntN(2) == 0}
				var buf bytes.Buffer
				res, err := ep.Read(&buf, opts)
				fmt.Fprintf(w, "read %d %t %t %t => %d/%d/%t/%d/%d/%s/%d/%d/%d/%s %s %s\n", i, opts.Peek, opts.NeedRemoteAddr, opts.NeedLinkPacketInfo,
					res.Count, res.Total, res.ControlMessages.HasTimestamp, pktepNanos(res.ControlMessages.Timestamp),
					res.RemoteAddr.NIC, res.RemoteAddr.LinkAddr, res.RemoteAddr.Port, res.LinkPacketInfo.Protocol, res.LinkPacketInfo.PktType,
					tcpHex(buf.Bytes()), pktepErr(err), drain())
			case op < 16:
				fmt.Fprintf(w, "ready %d => %d %s\n", i, ep.Readiness(waiter.EventIn|waiter.EventOut|waiter.EventHUp), drain())
			case op < 18:
				var parts []string
				v, err := ep.GetSockOptInt(tcpip.ReceiveQueueSizeOption)
				parts = append(parts, fmt.Sprintf("q%d/%s", v, pktepErr(err)))
				v, err = ep.GetSockOptInt(tcpip.SendQueueSizeOption)
				parts = append(parts, fmt.Sprintf("sq%d/%s", v, pktepErr(err)))
				ver := []int{0, 1, 2, -1}[r.IntN(4)]
				parts = append(parts, fmt.Sprintf("ver%d/%s", ver, pktepErr(ep.SetSockOptInt(tcpip.PacketMMapVersionOption, ver))))
				res := []int{0, 100, -1, 1 << 31, 1 << 32}[r.IntN(5)]
				parts = append(parts, fmt.Sprintf("res%d/%s", res, pktepErr(ep.SetSockOptInt(tcpip.PacketMMapReserveOption, res))))
				parts = append(parts, fmt.Sprintf("other/%s", pktepErr(ep.SetSockOptInt(tcpip.ReceiveQueueSizeOption, 1))))
				parts = append(parts, fmt.Sprintf("req/%s", pktepErr(ep.SetSockOpt(&tcpip.TpacketReq{}))))
				parts = append(parts, fmt.Sprintf("detach/%s", pktepErr(ep.SetSockOpt(new(tcpip.SocketDetachFilterOption)))))
				parts = append(parts, fmt.Sprintf("keep/%s", pktepErr(ep.SetSockOpt(new(tcpip.KeepaliveIdleOption)))))
				st := tcpip.TpacketStats{Packets: 99, Dropped: 99}
				err = ep.GetSockOpt(&st)
				parts = append(parts, fmt.Sprintf("st%d.%d/%s", st.Packets, st.Dropped, pktepErr(err)))
				var ki tcpip.KeepaliveIdleOption
				parts = append(parts, fmt.Sprintf("gkeep/%s", pktepErr(ep.GetSockOpt(&ki))))
				fmt.Fprintf(w, "opt %d => %s %s\n", i, strings.Join(parts, " "), drain())
			case op < 19:
				ep.Close()
				fmt.Fprintf(w, "close %d => %s\n", i, drain())
			case op < 20:
				v := []int64{0, 100, 2000, 300000}[r.IntN(4)]
				ep.SocketOptions().SetReceiveBufferSize(v, false)
				fmt.Fprintf(w, "rcvbuf %d %d => %d %s\n", i, v, ep.SocketOptions().GetReceiveBufferSize(), drain())
			case op < 21:
				la, lerr := ep.GetLocalAddress()
				_, rerr := ep.GetRemoteAddress()
				info := ep.Info().(*stack.TransportEndpointInfo)
				st := ep.Stats().(*tcpip.TransportEndpointStats)
				_, _, aerr := ep.Accept(nil)
				fmt.Fprintf(w, "info %d => %d/%d/%s %s %d %s %d %d/%d/%d/%d %d %s %s %s %s %s %s\n", i, la.NIC, la.Port, pktepErr(lerr), pktepErr(rerr), info.NetProto,
					pktepErr(ep.LastError()), ep.State(), st.PacketsReceived.Value(), st.ReceiveErrors.ClosedReceiver.Value(),
					st.ReceiveErrors.ReceiveBufferOverflow.Value(), st.ReadErrors.ReadClosed.Value(), s.Stats().DroppedPackets.Value(),
					pktepErr(ep.Connect(tcpip.FullAddress{})), pktepErr(ep.Disconnect()), pktepErr(ep.Shutdown(tcpip.ShutdownRead)),
					pktepErr(ep.Listen(1)), pktepErr(aerr), drain())
			default:
				mep := ep.(stack.MappablePacketEndpoint)
				m := &pktepMMap{log: &log}
				o := mep.GetPacketMMapOpts(&tcpip.TpacketReq{}, r.IntN(2) == 0)
				had := mep.GetPacketMMapEndpoint() != nil
				mep.SetPacketMMapEndpoint(m)
				fmt.Fprintf(w, "mmap %d => %t %t %t %d %d %s\n", i, had, o.IsRx, o.Cooked, o.Version, o.Reserve, drain())
			}
		}
	}
}
