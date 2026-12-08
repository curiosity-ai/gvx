//go:build ignore

// Emitter for the golden data of pkg/tcpip/transport/internal/network.
// oracle/golden_link.go copies it next to the package sources into a
// temporary main package (runPackageShadow), because the oracle cannot import
// an internal package. tests/Gvx.Tests/LinkTests.cs replays it.
//
// The stack runs a test network protocol (dg) under the IPv4 and IPv6
// numbers. Its header records every NetworkHeaderParams field, so the golden
// data shows the TTL, TOS, DF and experiment option the endpoint chose.

package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"os"
	"strings"

	"z.gfire.dev/gvx/pkg/buffer"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/waiter"
)

// dgHdrLen is the size of the dg header: dst (16), src (16), protocol, TTL,
// TOS, DF, experiment value (2, big endian), network protocol (2).
const dgHdrLen = 40

var dgLog []string

type dgProtocol struct{ num tcpip.NetworkProtocolNumber }

func (p *dgProtocol) Number() tcpip.NetworkProtocolNumber { return p.num }
func (*dgProtocol) MinimumPacketSize() int                { return dgHdrLen }
func (*dgProtocol) ParseAddresses([]byte) (src, dst tcpip.Address) {
	return tcpip.Address{}, tcpip.Address{}
}
func (p *dgProtocol) NewEndpoint(nic stack.NetworkInterface, _ stack.TransportDispatcher) stack.NetworkEndpoint {
	e := &dgEndpoint{nic: nic, num: p.num, groups: map[tcpip.Address]int{}}
	e.AddressableEndpointState.Init(e, stack.AddressableEndpointStateOptions{HiddenWhileDisabled: false})
	return e
}
func (*dgProtocol) SetOption(tcpip.SettableNetworkProtocolOption) tcpip.Error {
	return &tcpip.ErrUnknownProtocolOption{}
}
func (*dgProtocol) Option(tcpip.GettableNetworkProtocolOption) tcpip.Error {
	return &tcpip.ErrUnknownProtocolOption{}
}
func (*dgProtocol) Close() {}
func (*dgProtocol) Wait()  {}
func (*dgProtocol) Parse(*stack.PacketBuffer) (tcpip.TransportProtocolNumber, bool, bool) {
	return 0, false, false
}

type dgEndpoint struct {
	stack.AddressableEndpointState
	nic     stack.NetworkInterface
	num     tcpip.NetworkProtocolNumber
	enabled bool
	groups  map[tcpip.Address]int
}

func (e *dgEndpoint) Enable() tcpip.Error { e.enabled = true; return nil }
func (e *dgEndpoint) Enabled() bool       { return e.enabled }
func (e *dgEndpoint) Disable()            { e.enabled = false }
func (e *dgEndpoint) DefaultTTL() uint8 {
	if e.num == header.IPv6ProtocolNumber {
		return 70
	}
	return 64
}
func (e *dgEndpoint) MTU() uint32 {
	return e.nic.MTU() - dgHdrLen
}
func (*dgEndpoint) MaxHeaderLength() uint16    { return dgHdrLen }
func (*dgEndpoint) EndpointHeaderSize() uint32 { return dgHdrLen }
func (e *dgEndpoint) WritePacket(r *stack.Route, params stack.NetworkHeaderParams, pkt *stack.PacketBuffer) tcpip.Error {
	h := pkt.NetworkHeader().Push(dgHdrLen)
	ra, la := r.RemoteAddress(), r.LocalAddress()
	copy(h[0:16], ra.AsSlice())
	copy(h[16:32], la.AsSlice())
	h[32] = byte(params.Protocol)
	h[33] = params.TTL
	h[34] = params.TOS
	if params.DF {
		h[35] = 1
	}
	binary.BigEndian.PutUint16(h[36:], params.ExperimentOptionValue)
	binary.BigEndian.PutUint16(h[38:], uint16(e.num))
	pkt.NetworkProtocolNumber = e.num
	if r.Loop()&stack.PacketLoop != 0 {
		dgLog = append(dgLog, fmt.Sprintf("loop%d:%d", r.NICID(), pkt.Size()))
	}
	if r.Loop()&stack.PacketOut == 0 {
		return nil
	}
	return e.nic.WritePacket(r, pkt)
}
func (*dgEndpoint) WriteHeaderIncludedPacket(*stack.Route, *stack.PacketBuffer) tcpip.Error {
	return &tcpip.ErrNotSupported{}
}
func (*dgEndpoint) HandlePacket(*stack.PacketBuffer) {}
func (e *dgEndpoint) Close()                         { e.AddressableEndpointState.Cleanup() }
func (e *dgEndpoint) NetworkProtocolNumber() tcpip.NetworkProtocolNumber {
	return e.num
}
func (*dgEndpoint) Stats() stack.NetworkEndpointStats { return nil }
func (e *dgEndpoint) JoinGroup(a tcpip.Address) tcpip.Error {
	e.groups[a]++
	return nil
}
func (e *dgEndpoint) LeaveGroup(a tcpip.Address) tcpip.Error {
	n, ok := e.groups[a]
	if !ok {
		return &tcpip.ErrBadLocalAddress{}
	}
	if n == 1 {
		delete(e.groups, a)
	} else {
		e.groups[a] = n - 1
	}
	return nil
}
func (e *dgEndpoint) IsInGroup(a tcpip.Address) bool { return e.groups[a] > 0 }

// ---- formatting ----

func dgHex(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return fmt.Sprintf("%x", b)
}

func dgAddr(a tcpip.Address) string { return dgHex(a.AsSlice()) }

var dgDetach tcpip.SocketDetachFilterOption

func dgErr(e tcpip.Error) string {
	if e == nil {
		return "nil"
	}
	return strings.TrimPrefix(fmt.Sprintf("%T", e), "*tcpip.")
}

func dgB(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func dgFull(a tcpip.FullAddress) string {
	return fmt.Sprintf("%d/%s/%d", a.NIC, dgAddr(a.Addr), a.Port)
}

var dgNotes int

func dgState(e *Endpoint, ops *tcpip.SocketOptions) string {
	i := e.Info()
	ra, ok := e.GetRemoteAddress()
	return fmt.Sprintf("st=%d np=%d info=%d/%d/%s/%d/%s/%d/%d/%s/%d wb=%s la=%s ra=%s/%s ss=%s sb=%d ev=%d",
		e.State(), e.NetProto(), i.NetProto, i.TransProto,
		dgAddr(i.ID.LocalAddress), i.ID.LocalPort, dgAddr(i.ID.RemoteAddress), i.ID.RemotePort,
		i.BindNICID, dgAddr(i.BindAddr), i.RegisterNICID,
		dgB(e.WasBound()), dgFull(e.GetLocalAddress()), dgFull(ra), dgB(ok),
		dgB(e.HasSendSpace()), ops.GetSendBufferSize(), dgNotes)
}

// ---- address pools ----

func dg4(a, b, c, d byte) tcpip.Address { return tcpip.AddrFrom4([4]byte{a, b, c, d}) }

func dg6(prefix uint16, last byte) tcpip.Address {
	var b [16]byte
	b[0], b[1] = byte(prefix>>8), byte(prefix)
	b[15] = last
	return tcpip.AddrFrom16(b)
}

func dgMapped(a, b, c, d byte) tcpip.Address {
	return tcpip.AddrFrom16([16]byte{10: 0xff, 11: 0xff, 12: a, 13: b, 14: c, 15: d})
}

var dgPool = []tcpip.Address{
	{},
	dg4(10, 0, 0, 1), dg4(10, 0, 1, 1), dg4(10, 0, 0, 255), dg4(255, 255, 255, 255),
	dg4(224, 0, 0, 5), dg4(10, 0, 0, 2), dg4(8, 8, 8, 8), dg4(10, 0, 0, 9), dg4(0, 0, 0, 0),
	dg6(0xfd00, 1), dg6(0xfd00, 2), dg6(0x2001, 9), dg6(0xff02, 1), dg6(0, 0),
	dgMapped(10, 0, 0, 1), dgMapped(8, 8, 8, 8), dgMapped(224, 0, 0, 5),
}

var dgMcast = []tcpip.Address{dg4(224, 0, 0, 5), dg4(239, 1, 2, 3), dg6(0xff02, 1), dg6(0xff05, 7), dg4(10, 0, 0, 1)}

var dgIntOpts = []struct {
	name string
	opt  tcpip.SockOptInt
}{
	{"mtud", tcpip.MTUDiscoverOption},
	{"mttl", tcpip.MulticastTTLOption},
	{"ttl4", tcpip.IPv4TTLOption},
	{"hop6", tcpip.IPv6HopLimitOption},
	{"tos4", tcpip.IPv4TOSOption},
	{"tc6", tcpip.IPv6TrafficClassOption},
	{"mif6", tcpip.IPv6MulticastInterfaceOption},
	{"rqs", tcpip.ReceiveQueueSizeOption},
}

func dgPick(r *rand.Rand) tcpip.Address { return dgPool[r.IntN(len(dgPool))] }

// ---- the world ----

type dgWorld struct {
	s    *stack.Stack
	chs  []*channel.Endpoint
	held []*stack.PacketBuffer
}

func dgNewWorld() *dgWorld {
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			func(*stack.Stack) stack.NetworkProtocol { return &dgProtocol{num: header.IPv4ProtocolNumber} },
			func(*stack.Stack) stack.NetworkProtocol { return &dgProtocol{num: header.IPv6ProtocolNumber} },
		},
	})
	c1 := channel.New(64, 1500, tcpip.LinkAddress("\x02\x00\x00\x00\x00\x01"))
	c2 := channel.New(64, 1280, tcpip.LinkAddress("\x02\x00\x00\x00\x00\x02"))
	c2.LinkEPCapabilities = stack.CapabilityTXChecksumOffload
	if err := s.CreateNICWithOptions(1, c1, stack.NICOptions{EnableExperimentIPOption: true}); err != nil {
		panic(err)
	}
	if err := s.CreateNIC(2, c2); err != nil {
		panic(err)
	}
	add := func(nic tcpip.NICID, proto tcpip.NetworkProtocolNumber, a tcpip.Address, prefix int) {
		pa := tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: tcpip.AddressWithPrefix{Address: a, PrefixLen: prefix}}
		if err := s.AddProtocolAddress(nic, pa, stack.AddressProperties{}); err != nil {
			panic(err)
		}
	}
	add(1, header.IPv4ProtocolNumber, dg4(10, 0, 0, 1), 24)
	add(1, header.IPv6ProtocolNumber, dg6(0xfd00, 1), 64)
	add(2, header.IPv4ProtocolNumber, dg4(10, 0, 1, 1), 24)
	s.SetRouteTable([]tcpip.Route{
		{Destination: tcpip.AddressWithPrefix{Address: dg4(10, 0, 0, 0), PrefixLen: 24}.Subnet(), NIC: 1},
		{Destination: header.IPv6EmptySubnet, NIC: 1},
		{Destination: header.IPv4EmptySubnet, Gateway: dg4(10, 0, 1, 254), NIC: 2},
	})
	return &dgWorld{s: s, chs: []*channel.Endpoint{c1, c2}}
}

// drain lists the packets the links queued and the dg log.
func (wd *dgWorld) drain() string {
	var out []string
	out = append(out, dgLog...)
	dgLog = nil
	for i, c := range wd.chs {
		for {
			p := c.Read()
			if p == nil {
				break
			}
			v := p.ToView()
			out = append(out, fmt.Sprintf("c%d:%d:%d:%s", i+1, p.NetworkProtocolNumber, p.Mark, dgHex(v.AsSlice())))
			v.Release()
			p.DecRef()
		}
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, ",")
}

func (wd *dgWorld) release() {
	for _, p := range wd.held {
		p.DecRef()
	}
	wd.held = nil
}

func dgNICAddr(r *rand.Rand) (tcpip.NICID, tcpip.Address) {
	return tcpip.NICID(r.IntN(4)), dgPick(r)
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	defer w.Flush()
	r := rand.New(rand.NewPCG(950, 31))

	for sc := 0; sc < 100; sc++ {
		wd := dgNewWorld()
		var e Endpoint
		var ops tcpip.SocketOptions
		var wq waiter.Queue
		dgNotes = 0
		ent := waiter.NewFunctionEntry(waiter.WritableEvents, func(waiter.EventMask) { dgNotes++ })
		wq.EventRegister(&ent)
		ops.InitHandler(&tcpip.DefaultSocketOptionsHandler{}, wd.s, tcpip.GetStackSendBufferLimits, tcpip.GetStackReceiveBufferLimits)
		// UDP sets its default send buffer at creation; a small one lets
		// held packets fill it.
		ops.SetSendBufferSize(8192, false)
		v6 := r.IntN(2) == 1
		np := header.IPv4ProtocolNumber
		if v6 {
			np = header.IPv6ProtocolNumber
		}
		e.Init(wd.s, np, 17, &ops, &wq)
		fmt.Fprintf(w, "init %s => %s\n", dgB(v6), dgState(&e, &ops))

		steps := 4 + r.IntN(20)
		for st := 0; st < steps; st++ {
			var line, res string
			switch k := r.IntN(100); {
			case k < 10:
				nic, a := dgNICAddr(r)
				port := uint16(r.IntN(3))
				line = fmt.Sprintf("bind %d %s %d", nic, dgAddr(a), port)
				res = dgErr(e.Bind(tcpip.FullAddress{NIC: nic, Addr: a, Port: port}))
			case k < 22:
				nic, a := dgNICAddr(r)
				port := uint16(r.IntN(3))
				line = fmt.Sprintf("connect %d %s %d", nic, dgAddr(a), port)
				res = dgErr(e.Connect(tcpip.FullAddress{NIC: nic, Addr: a, Port: port}))
			case k < 25:
				line = "disconnect"
				e.Disconnect()
				res = "nil"
			case k < 28:
				line = "shutdown"
				res = dgErr(e.Shutdown())
			case k < 36:
				o := dgIntOpts[r.IntN(len(dgIntOpts))]
				v := []int{0, 1, 2, 3, 4, 9, 64, 255, -1, 300}[r.IntN(10)]
				line = fmt.Sprintf("setint %s %d", o.name, v)
				res = dgErr(e.SetSockOptInt(o.opt, v))
			case k < 40:
				o := dgIntOpts[r.IntN(len(dgIntOpts))]
				line = fmt.Sprintf("getint %s", o.name)
				v, err := e.GetSockOptInt(o.opt)
				res = fmt.Sprintf("%d %s", v, dgErr(err))
			case k < 45:
				nic, a := dgNICAddr(r)
				if r.IntN(4) == 0 {
					nic, a = 0, tcpip.Address{}
				}
				line = fmt.Sprintf("mcastif %d %s", nic, dgAddr(a))
				err := e.SetSockOpt(&tcpip.MulticastInterfaceOption{NIC: nic, InterfaceAddr: a})
				var got tcpip.MulticastInterfaceOption
				gerr := e.GetSockOpt(&got)
				res = fmt.Sprintf("%s %d/%s %s", dgErr(err), got.NIC, dgAddr(got.InterfaceAddr), dgErr(gerr))
			case k < 53:
				add := r.IntN(3) != 0
				nic := tcpip.NICID(r.IntN(4))
				ifa := tcpip.Address{}
				if r.IntN(3) == 0 {
					ifa = dgPick(r)
				}
				m := dgMcast[r.IntN(len(dgMcast))]
				name := "rmmem"
				var err tcpip.Error
				if add {
					name = "addmem"
					err = e.SetSockOpt(&tcpip.AddMembershipOption{NIC: nic, InterfaceAddr: ifa, MulticastAddr: m})
				} else {
					err = e.SetSockOpt(&tcpip.RemoveMembershipOption{NIC: nic, InterfaceAddr: ifa, MulticastAddr: m})
				}
				line = fmt.Sprintf("%s %d %s %s", name, nic, dgAddr(ifa), dgAddr(m))
				res = dgErr(err)
			case k < 62:
				names := []string{"bcast", "v6only", "recverr4", "recverr6", "mloop", "mark", "bindtodev", "exp", "detach"}
				n := names[r.IntN(len(names))]
				v := r.IntN(4)
				line = fmt.Sprintf("opt %s %d", n, v)
				res = "nil"
				switch n {
				case "bcast":
					ops.SetBroadcast(v&1 == 1)
				case "v6only":
					ops.SetV6Only(v&1 == 1)
				case "recverr4":
					ops.SetIPv4RecvError(v&1 == 1)
				case "recverr6":
					ops.SetIPv6RecvError(v&1 == 1)
				case "mloop":
					ops.SetMulticastLoop(v&1 == 1)
				case "mark":
					ops.SetMark(uint32(v * 7))
				case "bindtodev":
					res = dgErr(ops.SetBindToDevice(int32(v)))
				case "exp":
					ops.SetExperimentOptionValue(uint16(v * 0x101))
				case "detach":
					res = dgErr(e.SetSockOpt(&dgDetach))
				}
			case k < 64:
				sizes := []int64{0, 100, 4096, 5000, 1 << 20}
				v := sizes[r.IntN(len(sizes))]
				line = fmt.Sprintf("sendbuf %d", v)
				ops.SetSendBufferSize(v, true)
				res = "nil"
			case k < 66:
				line = "drop"
				wd.release()
				e.MaybeSignalWritable()
				res = "nil"
			case k < 68:
				// Go panics on a membership change after Close (nil map), so
				// close ends the scenario.
				line = "close"
				e.Close()
				res = "nil"
				steps = st + 1
			default:
				var opts tcpip.WriteOptions
				to := "-"
				if r.IntN(3) != 0 {
					nic, a := tcpip.NICID(r.IntN(3)), dgPick(r)
					if r.IntN(2) == 0 {
						nic = 0
					}
					opts.To = &tcpip.FullAddress{NIC: nic, Addr: a, Port: 9}
					to = fmt.Sprintf("%d/%s", nic, dgAddr(a))
				}
				more := r.IntN(30) == 0
				opts.More = more
				ttl, hop, pi := "-", "-", "-"
				if r.IntN(4) == 0 {
					opts.ControlMessages.HasTTL = true
					opts.ControlMessages.TTL = uint8(r.IntN(256))
					ttl = fmt.Sprint(opts.ControlMessages.TTL)
				}
				if r.IntN(4) == 0 {
					opts.ControlMessages.HasHopLimit = true
					opts.ControlMessages.HopLimit = uint8(r.IntN(256))
					hop = fmt.Sprint(opts.ControlMessages.HopLimit)
				}
				if r.IntN(4) == 0 {
					opts.ControlMessages.HasIPv6PacketInfo = true
					opts.ControlMessages.IPv6PacketInfo = tcpip.IPv6PacketInfo{NIC: tcpip.NICID(r.IntN(3))}
					if r.IntN(2) == 0 {
						opts.ControlMessages.IPv6PacketInfo.Addr = dgPick(r)
					}
					pi = fmt.Sprintf("%d/%s", opts.ControlMessages.IPv6PacketInfo.NIC, dgAddr(opts.ControlMessages.IPv6PacketInfo.Addr))
				}
				keep := r.IntN(3) == 0
				n := r.IntN(40)
				if keep {
					n = 300 + r.IntN(700)
				}
				payload := make([]byte, n)
				for i := range payload {
					payload[i] = byte(r.IntN(256))
				}
				line = fmt.Sprintf("write %s %s %s %s %s %s %s", to, dgB(more), ttl, hop, pi, dgB(keep), dgHex(payload))
				ctx, err := e.AcquireContextForWrite(opts)
				if err != nil {
					res = dgErr(err)
					break
				}
				info := ctx.PacketInfo()
				res = fmt.Sprintf("pi=%d/%s/%s/%d/%s mtu=%d", info.NetProto, dgAddr(info.LocalAddress), dgAddr(info.RemoteAddress),
					info.MaxHeaderLength, dgB(info.RequiresTXTransportChecksum), ctx.MTU())
				pkt := ctx.TryNewPacketBuffer(int(info.MaxHeaderLength), buffer.MakeWithData(payload))
				if pkt == nil {
					ctx.Release()
					res += " nobuf"
					break
				}
				werr := ctx.WritePacket(pkt, false)
				ctx.Release()
				if keep {
					wd.held = append(wd.held, pkt)
				} else {
					pkt.DecRef()
				}
				res += fmt.Sprintf(" w=%s out=%s", dgErr(werr), wd.drain())
			}
			fmt.Fprintf(w, "%s => %s | %s\n", line, res, dgState(&e, &ops))
		}
		e.Close()
		wd.release()
		wd.s.Close()
		wd.s.Wait()
		fmt.Fprintf(w, "end => %s | %s\n", wd.drain(), dgState(&e, &ops))
	}
}
