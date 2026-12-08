package main

// Go side of the socket comparison. The C# twin lives in
// bench/Gvx.Benchmarks/SockBench.cs under the same names. The fixture is
// the kernel of kernelBenchSetup with a root network namespace over a
// loopback netstack. Each iteration sends 4 KiB and receives it back.

import (
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	ktime "z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/socket"
	"z.gfire.dev/gvx/pkg/sentry/socket/netstack"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
	"z.gfire.dev/gvx/pkg/usermem"

	_ "z.gfire.dev/gvx/pkg/sentry/socket/unix"
)

// sockBenchNetNS is a root network namespace with lo and 127.0.0.1/8.
func sockBenchNetNS(b *testing.B) func(*auth.UserNamespace) *inet.Namespace {
	return func(userNS *auth.UserNamespace) *inet.Namespace {
		s := stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
			HandleLocal:        true,
		})
		if err := s.CreateNICWithOptions(1, loopback.New(), stack.NICOptions{Name: "lo"}); err != nil {
			b.Fatal(err)
		}
		addr := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{127, 0, 0, 1}), PrefixLen: 8}}
		if err := s.AddProtocolAddress(1, addr, stack.AddressProperties{}); err != nil {
			b.Fatal(err)
		}
		lo, _ := tcpip.NewSubnet(tcpip.AddrFrom4([4]byte{127, 0, 0, 0}), tcpip.MaskFromBytes([]byte{255, 0, 0, 0}))
		s.SetRouteTable([]tcpip.Route{{Destination: lo, NIC: 1}})
		return inet.NewRootNamespace(netstack.NewStack(s, 1), nil, userNS)
	}
}

func sockBenchFatal(b *testing.B, what string, err *syserr.Error) {
	if err != nil {
		b.Fatalf("%s: %v", what, err)
	}
}

// sockBenchRoundTrip sends buf on a and receives it whole on c, polling
// while the data is in flight.
func sockBenchRoundTrip(b *testing.B, t *kernel.Task, a, c socket.Socket, buf, rbuf []byte) {
	n, err := a.SendMsg(t, usermem.BytesIOSequence(buf), nil, linux.MSG_DONTWAIT, false, ktime.Time{}, socket.ControlMessages{})
	if err != nil || n != len(buf) {
		b.Fatalf("SendMsg: %d %v", n, err)
	}
	for got := 0; got < len(buf); {
		m, _, _, _, cms, err := c.RecvMsg(t, usermem.BytesIOSequence(rbuf[got:]), linux.MSG_DONTWAIT, false, ktime.Time{}, false, 0)
		cms.Release(t)
		if err == syserr.ErrWouldBlock || err == syserr.ErrTryAgain {
			continue
		}
		if err != nil {
			b.Fatalf("RecvMsg: %v", err)
		}
		got += m
	}
}

func BenchmarkSock(b *testing.B) {
	kernelBenchNetNS = sockBenchNetNS(b)
	_, t := kernelBenchSetup(b)
	kernelBenchNetNS = nil
	buf := make([]byte, 4096)
	rbuf := make([]byte, 4096)
	for i := range buf {
		buf[i] = byte(i)
	}

	fa, fc, err := socket.Pair(t, linux.AF_UNIX, linux.SOCK_STREAM, 0)
	sockBenchFatal(b, "Pair", err)
	defer fa.DecRef(t)
	defer fc.DecRef(t)
	ua, uc := fa.Impl().(socket.Socket), fc.Impl().(socket.Socket)
	ta, tc := sockBenchTCPPair(b, t)
	b.Run("UnixStream4K", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			sockBenchRoundTrip(b, t, ua, uc, buf, rbuf)
		}
	})
	b.Run("TCPLoopback4K", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			sockBenchRoundTrip(b, t, ta, tc, buf, rbuf)
		}
	})
}

// sockBenchTCPPair returns both ends of a TCP connection over lo.
func sockBenchTCPPair(b *testing.B, t *kernel.Task) (socket.Socket, socket.Socket) {
	addr := []byte{2, 0, 0x1f, 0x90, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0} // 127.0.0.1:8080
	fl, err := socket.New(t, linux.AF_INET, linux.SOCK_STREAM, 0)
	sockBenchFatal(b, "socket", err)
	b.Cleanup(func() { fl.DecRef(t) })
	l := fl.Impl().(socket.Socket)
	sockBenchFatal(b, "Bind", l.Bind(t, addr))
	sockBenchFatal(b, "Listen", l.Listen(t, 1))
	fa, err := socket.New(t, linux.AF_INET, linux.SOCK_STREAM, 0)
	sockBenchFatal(b, "socket", err)
	b.Cleanup(func() { fa.DecRef(t) })
	a := fa.Impl().(socket.Socket)
	if err := a.Connect(t, addr, false); err != nil && err != syserr.ErrConnectStarted {
		b.Fatalf("Connect: %v", err)
	}
	var fd int32
	for {
		var err *syserr.Error
		fd, _, _, err = l.Accept(t, false, 0, false)
		if err == nil {
			break
		}
		if err != syserr.ErrWouldBlock && err != syserr.ErrTryAgain {
			b.Fatalf("Accept: %v", err)
		}
	}
	var fc *vfs.FileDescription = t.FDTable().Remove(t, fd)
	b.Cleanup(func() { fc.DecRef(t) })
	return a, fc.Impl().(socket.Socket)
}
