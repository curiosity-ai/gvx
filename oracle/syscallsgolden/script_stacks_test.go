package syscallsgolden

import (
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/socket/netstack"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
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
}
