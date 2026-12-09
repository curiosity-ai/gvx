package syscallsgolden

import (
	"encoding/binary"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/socket/hostinet"
	sclinux "z.gfire.dev/gvx/pkg/sentry/syscalls/linux"
	"z.gfire.dev/gvx/pkg/usermem"
)

// hostinetBenchPair creates two UDP sockets on 127.0.0.1 of the host
// network, each connected to the other, and returns their descriptors.
func hostinetBenchPair(b *testing.B, t *kernel.Task) (uintptr, uintptr) {
	addr := uintptr(scratchAddr + 12*hostarch.PageSize)
	lenAddr := addr + 64
	var fds [2]uintptr
	var names [2][]byte
	for i := range fds {
		fd, _, err := sclinux.Socket(t, 41, sysArgs(linux.AF_INET, uintptr(linux.SOCK_DGRAM), 0))
		if err != nil {
			b.Fatalf("socket: %v", err)
		}
		fds[i] = fd
		sa := []byte{2, 0, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0}
		if _, err := t.CopyOutBytes(hostarch.Addr(addr), sa); err != nil {
			b.Fatal(err)
		}
		if _, _, err := sclinux.Bind(t, 49, sysArgs(fd, addr, 16)); err != nil {
			b.Fatalf("bind: %v", err)
		}
		var l [4]byte
		binary.LittleEndian.PutUint32(l[:], 16)
		if _, err := t.CopyOutBytes(hostarch.Addr(lenAddr), l[:]); err != nil {
			b.Fatal(err)
		}
		if _, _, err := sclinux.GetSockName(t, 51, sysArgs(fd, addr, lenAddr)); err != nil {
			b.Fatalf("getsockname: %v", err)
		}
		names[i] = make([]byte, 16)
		if _, err := t.MemoryManager().CopyIn(t, hostarch.Addr(addr), names[i], usermem.IOOpts{}); err != nil {
			b.Fatal(err)
		}
	}
	for i := range fds {
		if _, err := t.CopyOutBytes(hostarch.Addr(addr), names[1-i]); err != nil {
			b.Fatal(err)
		}
		if _, _, err := sclinux.Connect(t, 42, sysArgs(fds[i], addr, 16)); err != nil {
			b.Fatalf("connect: %v", err)
		}
	}
	return fds[0], fds[1]
}

// BenchmarkHostinet runs hostinet sockets over the host's loopback.
// UDPSendRecv64 sends a 64-byte datagram with sendto(2) on one socket and
// receives it with recvfrom(2, MSG_DONTWAIT) on the other, 1024 times.
func BenchmarkHostinet(b *testing.B) {
	stack := hostinet.NewStack()
	if err := stack.Configure(false); err != nil {
		b.Fatal(err)
	}
	sysNetStack = stack
	t := syscallsBenchSetup(b)
	sysNetStack = nil
	a, c := hostinetBenchPair(b, t)
	buf := uintptr(scratchAddr + 4*hostarch.PageSize)
	b.Run("UDPSendRecv64", func(b *testing.B) {
		send := sysArgs(a, buf, 64, 0, 0, 0)
		recv := sysArgs(c, buf+4096, 64, linux.MSG_DONTWAIT, 0, 0)
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for j := 0; j < 1024; j++ {
				if n, _, err := sclinux.SendTo(t, 44, send); n != 64 || err != nil {
					b.Fatalf("sendto: %d %v", n, err)
				}
				if n, _, err := sclinux.RecvFrom(t, 45, recv); n != 64 || err != nil {
					b.Fatalf("recvfrom: %d %v", n, err)
				}
			}
		}
	})
}
