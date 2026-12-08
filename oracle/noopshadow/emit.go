//go:build ignore

// Emitter for the golden data of pkg/tcpip/transport/internal/noop.
// oracle/golden_link.go copies it next to the package sources into a
// temporary main package (runPackageShadow), because the oracle cannot import
// an internal package. tests/Gvx.Tests/LinkTests.cs replays it.

package main

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"strings"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/waiter"
)

func noopErr(e tcpip.Error) string {
	if e == nil {
		return "nil"
	}
	return strings.TrimPrefix(fmt.Sprintf("%T", e), "*tcpip.")
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	defer w.Flush()

	s := stack.New(stack.Options{})
	defer s.Close()
	ep := New(s)
	var buf bytes.Buffer
	_, rerr := ep.Read(&buf, tcpip.ReadOptions{})
	n, werr := ep.Write(&bytes.Reader{}, tcpip.WriteOptions{})
	_, _, aerr := ep.Accept(nil)
	_, lerr := ep.GetLocalAddress()
	_, raerr := ep.GetRemoteAddress()
	v, gierr := ep.GetSockOptInt(tcpip.ReceiveQueueSizeOption)
	ep.Abort()
	ep.ModerateRecvBuf(10)
	ep.SetOwner(nil)
	ep.Close()
	fmt.Fprintf(w, "read => %s\n", noopErr(rerr))
	fmt.Fprintf(w, "write => %d %s\n", n, noopErr(werr))
	fmt.Fprintf(w, "disconnect => %s\n", noopErr(ep.Disconnect()))
	fmt.Fprintf(w, "connect => %s\n", noopErr(ep.Connect(tcpip.FullAddress{})))
	fmt.Fprintf(w, "shutdown => %s\n", noopErr(ep.Shutdown(tcpip.ShutdownWrite)))
	fmt.Fprintf(w, "listen => %s\n", noopErr(ep.Listen(1)))
	fmt.Fprintf(w, "accept => %s\n", noopErr(aerr))
	fmt.Fprintf(w, "bind => %s\n", noopErr(ep.Bind(tcpip.FullAddress{})))
	fmt.Fprintf(w, "local => %s\n", noopErr(lerr))
	fmt.Fprintf(w, "remote => %s\n", noopErr(raerr))
	fmt.Fprintf(w, "readiness => %d\n", ep.Readiness(waiter.EventIn|waiter.EventOut))
	fmt.Fprintf(w, "setsockopt => %s\n", noopErr(ep.SetSockOpt(new(tcpip.SocketDetachFilterOption))))
	fmt.Fprintf(w, "setsockoptint => %s\n", noopErr(ep.SetSockOptInt(tcpip.ReceiveQueueSizeOption, 1)))
	fmt.Fprintf(w, "getsockopt => %s\n", noopErr(ep.GetSockOpt(&tcpip.MulticastInterfaceOption{})))
	fmt.Fprintf(w, "getsockoptint => %d %s\n", v, noopErr(gierr))
	fmt.Fprintf(w, "lasterror => %s\n", noopErr(ep.LastError()))
	fmt.Fprintf(w, "info => %t\n", *ep.Info().(*stack.TransportEndpointInfo) == stack.TransportEndpointInfo{})
	fmt.Fprintf(w, "state => %d\n", ep.(interface{ State() uint32 }).State())
	fmt.Fprintf(w, "sndbuf => %d\n", ep.SocketOptions().GetSendBufferSize())
	func() {
		defer func() { fmt.Fprintf(w, "handlepacket => %v\n", recover() != nil) }()
		ep.(interface{ HandlePacket(*stack.PacketBuffer) }).HandlePacket(nil)
	}()
}
