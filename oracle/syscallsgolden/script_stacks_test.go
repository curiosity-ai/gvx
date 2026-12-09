package syscallsgolden

import (
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/socket/netstack"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/faketime"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/icmp"
	"z.gfire.dev/gvx/pkg/tcpip/transport/raw"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
	"z.gfire.dev/gvx/pkg/tcpip/transport/udp"
)

// sysScriptStacks gives the scripts that need one a network stack for the
// root network namespace. tests/Gvx.Tests/SyscallsGoldenTests.cs
// (ScriptStack) builds the same stacks.
var sysScriptStacks = map[string]func() inet.Stack{
	"ipset": func() inet.Stack {
		return netstack.NewStack(stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
		}), 1)
	},
	"packetmmap": packetMMapStack,
}

// countRNG is a SecureRNG that reads a counting byte sequence, so the
// stack seed and IP ids are the same on both sides. ipv4 retries zero ids,
// so it cannot read zeros.
type countRNG struct{ n byte }

func (r *countRNG) Read(b []byte) (int, error) {
	for i := range b {
		r.n++
		b[i] = r.n
	}
	return len(b), nil
}

// packetMMapStack is a loopback stack with raw sockets enabled, a manual
// clock at the Unix epoch, and a counting RNG.
func packetMMapStack() inet.Stack {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol, icmp.NewProtocol4},
		HandleLocal:        true,
		RawFactory:         raw.EndpointFactory{},
		Clock:              faketime.NewManualClock(),
		SecureRNG:          &countRNG{},
	})
	if err := s.CreateNICWithOptions(1, loopback.New(), stack.NICOptions{Name: "lo", DeliverLinkPackets: true}); err != nil {
		panic(err)
	}
	addr := tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{127, 0, 0, 1}), PrefixLen: 8}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: addr}, stack.AddressProperties{}); err != nil {
		panic(err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: addr.Subnet(), NIC: 1}})
	return netstack.NewStack(s, 1)
}
