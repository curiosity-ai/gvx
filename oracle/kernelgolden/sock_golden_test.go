package kernelgolden

// sock_golden_test.go writes the golden data of pkg/sentry/socket,
// socket/control, socket/unix, and socket/netstack. It drives sockets that
// the real providers create in a real kernel whose root network namespace
// wraps a real netstack (a loopback NIC and a channel NIC). Every operation
// runs on the init task goroutine and never blocks: TCP and UDP progress
// that happens on netstack goroutines is awaited with wait operations that
// poll readiness. tests/Gvx.Tests/SockGoldenTests.cs replays the script.

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/devices/tundev"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	ktime "z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/socket"
	"z.gfire.dev/gvx/pkg/sentry/socket/control"
	"z.gfire.dev/gvx/pkg/sentry/socket/netstack"
	"z.gfire.dev/gvx/pkg/sentry/socket/unix/transport"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/syserr"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/link/channel"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/network/arp"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/icmp"
	"z.gfire.dev/gvx/pkg/tcpip/transport/raw"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
	"z.gfire.dev/gvx/pkg/tcpip/transport/udp"
	"z.gfire.dev/gvx/pkg/usermem"
	"z.gfire.dev/gvx/pkg/waiter"

	_ "z.gfire.dev/gvx/pkg/sentry/socket/netlink/route"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/netlink/uevent"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/unix"
)

// sockNetNS builds the root network namespace: lo (NIC 1) with 127.0.0.1/8
// and ::1/128, and eth0 (NIC 2), a channel endpoint with 10.0.0.2/24.
func sockNetNS(t *testing.T, userNS *auth.UserNamespace) (*inet.Namespace, *channel.Endpoint) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol, arp.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
		HandleLocal:        true,
		RawFactory:         raw.EndpointFactory{},
	})
	sack := tcpip.TCPSACKEnabled(true)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		t.Fatalf("SACK: %v", err)
	}
	ttl := tcpip.DefaultTTLOption(netstack.DefaultTTL)
	if err := s.SetNetworkProtocolOption(ipv4.ProtocolNumber, &ttl); err != nil {
		t.Fatalf("TTL: %v", err)
	}
	if err := s.SetNetworkProtocolOption(ipv6.ProtocolNumber, &ttl); err != nil {
		t.Fatalf("TTL: %v", err)
	}
	if err := s.CreateNICWithOptions(1, loopback.New(), stack.NICOptions{Name: "lo"}); err != nil {
		t.Fatalf("lo: %v", err)
	}
	ch := channel.New(256, 1500, "\x02\x00\x00\x00\x00\x01")
	if err := s.CreateNICWithOptions(2, ch, stack.NICOptions{Name: "eth0"}); err != nil {
		t.Fatalf("eth0: %v", err)
	}
	for _, a := range []struct {
		nic  tcpip.NICID
		addr tcpip.ProtocolAddress
	}{
		{1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{127, 0, 0, 1}), PrefixLen: 8}}},
		{1, tcpip.ProtocolAddress{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom16([16]byte{15: 1}), PrefixLen: 128}}},
		{2, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), PrefixLen: 24}}},
	} {
		if err := s.AddProtocolAddress(a.nic, a.addr, stack.AddressProperties{}); err != nil {
			t.Fatalf("AddProtocolAddress: %v", err)
		}
	}
	lo4, _ := tcpip.NewSubnet(tcpip.AddrFrom4([4]byte{127, 0, 0, 0}), tcpip.MaskFromBytes([]byte{255, 0, 0, 0}))
	eth4, _ := tcpip.NewSubnet(tcpip.AddrFrom4([4]byte{10, 0, 0, 0}), tcpip.MaskFromBytes([]byte{255, 255, 255, 0}))
	s.SetRouteTable([]tcpip.Route{
		{Destination: lo4, NIC: 1},
		{Destination: tcpip.AddrFrom16([16]byte{15: 1}).WithPrefix().Subnet(), NIC: 1},
		{Destination: eth4, NIC: 2},
	})
	return inet.NewRootNamespace(netstack.NewStack(s, 1), nil, userNS), ch
}

// sockFixture adds socket state to the kernel fixture.
type sockFixture struct {
	*kernelFixture
	ch      *channel.Endpoint
	scratch hostarch.Addr
	ports   map[uint16]int
	// tunRegistered is set once /dev/net/tun is registered.
	tunRegistered bool
	// wgFamily is the ID of the wireguard family, for the type WG.
	wgFamily uint16
}

// port formats a port; ports the script never names print as e<n>, where
// n numbers distinct ephemeral ports by first appearance.
func (f *sockFixture) port(p uint16) string {
	if p < 10000 {
		return strconv.Itoa(int(p))
	}
	n, ok := f.ports[p]
	if !ok {
		n = len(f.ports)
		f.ports[p] = n
	}
	return fmt.Sprintf("e%d", n)
}

// addr formats the first n bytes of a marshalled socket address.
func (f *sockFixture) addr(b []byte) string {
	if len(b) < 2 {
		return "len" + strconv.Itoa(len(b)) + ":" + hex.EncodeToString(b)
	}
	switch binary.LittleEndian.Uint16(b) {
	case linux.AF_INET:
		if len(b) >= 8 {
			return fmt.Sprintf("in:%d.%d.%d.%d:%s", b[4], b[5], b[6], b[7], f.port(binary.BigEndian.Uint16(b[2:])))
		}
	case linux.AF_INET6:
		if len(b) >= 28 {
			return fmt.Sprintf("in6:%s:%s:%d:%d", hex.EncodeToString(b[8:24]), f.port(binary.BigEndian.Uint16(b[2:])), binary.LittleEndian.Uint32(b[4:]), binary.LittleEndian.Uint32(b[24:]))
		}
	case linux.AF_UNIX:
		return fmt.Sprintf("un:%q", b[2:])
	case linux.AF_NETLINK:
		if len(b) >= 12 {
			return fmt.Sprintf("nl:%d:%d", int32(binary.LittleEndian.Uint32(b[4:])), binary.LittleEndian.Uint32(b[8:]))
		}
	}
	return "raw:" + hex.EncodeToString(b)
}

func (f *sockFixture) sockAddr(a linux.SockAddr, n uint32) string {
	if a == nil {
		return "nil/" + strconv.Itoa(int(n))
	}
	b := make([]byte, a.SizeBytes())
	a.MarshalBytes(b)
	if int(n) < len(b) {
		b = b[:n]
	}
	return f.addr(b)
}

// parseAddr builds a socket address from in:a.b.c.d:port,
// in6:<32 hex>:port:scope, un:<path> (@ for a leading NUL), unspec, or
// hex:<bytes>.
func sockParseAddr(s string) []byte {
	kind, rest, _ := strings.Cut(s, ":")
	switch kind {
	case "in":
		ip, port, _ := strings.Cut(rest, ":")
		b := make([]byte, 16)
		binary.LittleEndian.PutUint16(b, linux.AF_INET)
		p, _ := strconv.Atoi(port)
		binary.BigEndian.PutUint16(b[2:], uint16(p))
		for i, part := range strings.Split(ip, ".") {
			v, _ := strconv.Atoi(part)
			b[4+i] = byte(v)
		}
		return b
	case "in6":
		parts := strings.Split(rest, ":")
		b := make([]byte, 28)
		binary.LittleEndian.PutUint16(b, linux.AF_INET6)
		p, _ := strconv.Atoi(parts[1])
		binary.BigEndian.PutUint16(b[2:], uint16(p))
		a, _ := hex.DecodeString(parts[0])
		copy(b[8:], a)
		sc, _ := strconv.Atoi(parts[2])
		binary.LittleEndian.PutUint32(b[24:], uint32(sc))
		return b
	case "un":
		b := make([]byte, 2, 2+len(rest))
		binary.LittleEndian.PutUint16(b, linux.AF_UNIX)
		p := []byte(rest)
		if len(p) > 0 && p[0] == '@' {
			p[0] = 0
		}
		return append(b, p...)
	case "nl":
		pid, groups, _ := strings.Cut(rest, ":")
		b := make([]byte, 12)
		binary.LittleEndian.PutUint16(b, linux.AF_NETLINK)
		p, _ := strconv.ParseInt(pid, 10, 32)
		g, _ := strconv.ParseUint(groups, 10, 32)
		binary.LittleEndian.PutUint32(b[4:], uint32(p))
		binary.LittleEndian.PutUint32(b[8:], uint32(g))
		return b
	case "unspec":
		return make([]byte, 16)
	case "hex":
		b, _ := hex.DecodeString(rest)
		return b
	}
	panic("bad address " + s)
}

// sockPattern returns n deterministic bytes.
func sockPattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i>>8)
	}
	return b
}

// sockData formats received bytes: printable short data quoted, else the
// length and an FNV-1a hash.
func sockData(b []byte) string {
	if len(b) <= 48 {
		return hex.EncodeToString(b)
	}
	h := uint32(2166136261)
	for _, c := range b {
		h = (h ^ uint32(c)) * 16777619
	}
	return fmt.Sprintf("#%d/%08x", len(b), h)
}

func sockErr(err *syserr.Error) string {
	if err == nil {
		return "0"
	}
	return "-" + strconv.Itoa(int(err.ToLinux()))
}

func (f *sockFixture) sock(t *kernel.Task, fd int) (*vfs.FileDescription, socket.Socket) {
	file := t.GetFile(int32(fd))
	if file == nil {
		return nil, nil
	}
	s, _ := file.Impl().(socket.Socket)
	return file, s
}

func (f *sockFixture) ioctl(t *kernel.Task, file *vfs.FileDescription, cmd uint64) (int64, error) {
	var args arch.SyscallArguments
	args[1].Value = uintptr(cmd)
	args[2].Value = uintptr(f.scratch)
	r, err := file.Ioctl(t, t.MemoryManager(), 16, args)
	return int64(r), err
}

// sockOp runs one operation line on task 1 and prints its result.
func (f *sockFixture) sockOp(line string) {
	fmt.Fprintf(f.w, "> %s\n", line)
	fs := strings.Fields(line)
	n := func(i int) int64 {
		v, err := strconv.ParseInt(fs[i], 0, 64)
		if err != nil {
			f.t.Fatalf("bad number %q in %q", fs[i], line)
		}
		return v
	}
	var out string
	switch fs[0] {
	case "wait", "waitn":
		// Poll until the readiness mask or the byte count is reached.
		deadline := time.Now().Add(20 * time.Second)
		for {
			done := false
			f.run(1, func(t *kernel.Task) {
				file, _ := f.sock(t, int(n(1)))
				defer file.DecRef(t)
				if fs[0] == "wait" {
					r := file.Readiness(waiter.AllEvents)
					if uint64(r)&uint64(n(2)) == uint64(n(2)) {
						done = true
						out = fmt.Sprintf("%#x", uint64(r))
					}
					return
				}
				v, err := f.ioctl(t, file, linux.FIONREAD)
				if err != nil {
					f.t.Fatalf("FIONREAD: %v", err)
				}
				var b [4]byte
				t.CopyInBytes(f.scratch, b[:])
				if int64(int32(binary.LittleEndian.Uint32(b[:]))) >= n(2) {
					done = true
					out = strconv.FormatInt(v, 10)
				}
			})
			if done {
				break
			}
			if time.Now().After(deadline) {
				f.t.Fatalf("%q timed out", line)
			}
			time.Sleep(time.Millisecond)
		}
		fmt.Fprintf(f.w, "= %s\n", out)
		return
	}
	f.run(1, func(t *kernel.Task) {
		switch fs[0] {
		case "socket", "pair":
			fam, typ, proto := int(n(1)), linux.SockType(n(2)), int(n(3))
			if fs[0] == "socket" {
				file, err := socket.New(t, fam, typ, proto)
				if err != nil {
					out = sockErr(err)
					return
				}
				defer file.DecRef(t)
				sockNonblock(t, file)
				fd, nerr := t.NewFDFrom(0, file, kernel.FDFlags{})
				if nerr != nil {
					f.t.Fatalf("NewFDFrom: %v", nerr)
				}
				out = strconv.Itoa(int(fd))
				return
			}
			a, b, err := socket.Pair(t, fam, typ, proto)
			if err != nil {
				out = sockErr(err)
				return
			}
			defer a.DecRef(t)
			defer b.DecRef(t)
			sockNonblock(t, a)
			sockNonblock(t, b)
			fds, nerr := t.NewFDs(0, []*vfs.FileDescription{a, b}, kernel.FDFlags{})
			if nerr != nil {
				f.t.Fatalf("NewFDs: %v", nerr)
			}
			out = fmt.Sprintf("%d %d", fds[0], fds[1])
			return
		case "close":
			file := t.FDTable().Remove(t, int32(n(1)))
			if file == nil {
				out = "-9"
				return
			}
			file.DecRef(t)
			out = "0"
			return
		}
		if fs[0] == "tun" {
			out = f.tunOpen(t)
			return
		}
		file, s := f.sock(t, int(n(1)))
		if file == nil {
			out = "-9"
			return
		}
		defer file.DecRef(t)
		if s == nil {
			if r, ok := f.fileOp(t, file, fs, n); ok {
				out = r
				return
			}
			out = "-88"
			return
		}
		switch fs[0] {
		case "bind":
			out = sockErr(s.Bind(t, sockParseAddr(fs[2])))
		case "connect":
			out = sockErr(s.Connect(t, sockParseAddr(fs[2]), false))
		case "listen":
			out = sockErr(s.Listen(t, int(n(2))))
		case "accept":
			fd, a, l, err := s.Accept(t, true, int(n(2))|linux.SOCK_NONBLOCK, false)
			if err != nil {
				out = sockErr(err)
				return
			}
			out = fmt.Sprintf("%d %s", fd, f.sockAddr(a, l))
		case "shutdown":
			out = sockErr(s.Shutdown(t, int(n(2))))
		case "send", "sendn", "rights", "creds", "nl":
			var data []byte
			var to []byte
			var cms socket.ControlMessages
			switch fs[0] {
			case "send":
				data, _ = hex.DecodeString(fs[3])
				if len(fs) > 4 {
					to = sockParseAddr(fs[4])
				}
			case "sendn":
				data = sockPattern(int(n(3)))
				if len(fs) > 4 {
					to = sockParseAddr(fs[4])
				}
			case "nl":
				// nl <fd> <type> <flags> <seq> [<body hex>]: one netlink
				// message with a computed length and port ID 0.
				var body []byte
				if len(fs) > 5 {
					body, _ = hex.DecodeString(fs[5])
				}
				data = make([]byte, 16, 16+len(body))
				binary.LittleEndian.PutUint32(data, uint32(16+len(body)))
				// The type WG names the wireguard family, whose ID
				// depends on the registration order of the process.
				if fs[2] == "WG" {
					binary.LittleEndian.PutUint16(data[4:], f.wgFamily)
				} else {
					binary.LittleEndian.PutUint16(data[4:], uint16(n(2)))
				}
				binary.LittleEndian.PutUint16(data[6:], uint16(n(3)))
				binary.LittleEndian.PutUint32(data[8:], uint32(n(4)))
				data = append(data, body...)
			case "rights", "creds":
				// rights <fd> <flags> <fd>...; creds <fd> <flags> <pid> <uid> <gid>
				data = []byte("x")
				var cmsg []byte
				if fs[0] == "rights" {
					body := make([]byte, 0)
					for _, a := range fs[3:] {
						v, _ := strconv.Atoi(a)
						body = binary.LittleEndian.AppendUint32(body, uint32(v))
					}
					cmsg = sockCmsg(linux.SOL_SOCKET, linux.SCM_RIGHTS, body)
				} else {
					body := make([]byte, 12)
					binary.LittleEndian.PutUint32(body, uint32(n(3)))
					binary.LittleEndian.PutUint32(body[4:], uint32(n(4)))
					binary.LittleEndian.PutUint32(body[8:], uint32(n(5)))
					cmsg = sockCmsg(linux.SOL_SOCKET, linux.SCM_CREDENTIALS, body)
				}
				var err error
				cms, err = control.Parse(t, s, cmsg, 8)
				if err != nil {
					out = "parse " + strconv.Itoa(int(-kernelErrno(err)))
					return
				}
			}
			// Every file is non-blocking; the syscall layer adds MSG_DONTWAIT.
			flags := linux.MSG_DONTWAIT
			if fs[0] != "nl" {
				flags |= int(n(2))
			}
			m, err := s.SendMsg(t, usermem.BytesIOSequence(data), to, flags, false, ktime.Time{}, cms)
			cms.Release(t)
			if err != nil {
				out = fmt.Sprintf("%d %s", m, sockErr(err))
				return
			}
			out = strconv.Itoa(m)
		case "recv", "recvraw", "recvx":
			// recv <fd> <flags> <len> [<controllen>]
			buf := make([]byte, n(3))
			var clen uint64
			if len(fs) > 4 {
				clen = uint64(n(4))
			}
			flags := int(n(2)) | linux.MSG_DONTWAIT
			m, mflags, sender, senderLen, cms, err := s.RecvMsg(t, usermem.BytesIOSequence(buf), flags, false, ktime.Time{}, true, clen)
			defer cms.Release(t)
			if err != nil {
				out = sockErr(err)
				return
			}
			var cd []byte
			if clen > 0 {
				cd = make([]byte, 0, clen)
				cd = control.PackControlMessages(t, cms, cd)
				if cr, ok := s.(transport.Credentialer); ok && cr.Passcred() {
					creds, _ := cms.Unix.Credentials.(control.SCMCredentials)
					cd, mflags = control.PackCredentials(t, creds, cd, mflags)
				}
				if cms.Unix.Rights != nil {
					cd, mflags = control.PackRights(t, cms.Unix.Rights.(control.SCMRights), flags&linux.MSG_CMSG_CLOEXEC != 0, cd, mflags)
				}
			} else if !cms.Unix.Empty() {
				mflags |= linux.MSG_CTRUNC
			}
			got := buf
			if m < len(got) {
				got = got[:m]
			}
			if fs[0] == "recvraw" && len(got) >= 20 {
				got = got[20:]
			}
			d := sockData(got)
			if fs[0] == "recvx" {
				d = hex.EncodeToString(got)
			}
			out = fmt.Sprintf("%d f=%#x from=%s d=%s c=%s", m, mflags, f.sockAddr(sender, senderLen), d, hex.EncodeToString(cd))
		case "getopt":
			v, err := s.GetSockOpt(t, int(n(2)), int(n(3)), f.scratch, int(n(4)))
			if err != nil {
				out = sockErr(err)
				return
			}
			if v == nil {
				out = "nil"
				return
			}
			b := make([]byte, v.SizeBytes())
			v.MarshalBytes(b)
			out = hex.EncodeToString(b)
		case "setopt":
			b, _ := hex.DecodeString(fs[4])
			out = sockErr(s.SetSockOpt(t, int(n(2)), int(n(3)), b))
		case "name", "peer":
			var a linux.SockAddr
			var l uint32
			var err *syserr.Error
			if fs[0] == "name" {
				a, l, err = s.GetSockName(t)
			} else {
				a, l, err = s.GetPeerName(t)
			}
			if err != nil {
				out = sockErr(err)
				return
			}
			out = f.sockAddr(a, l)
		case "peercred":
			v, err := s.GetPeerCreds(t)
			if err != nil {
				out = sockErr(err)
				return
			}
			b := make([]byte, v.SizeBytes())
			v.MarshalBytes(b)
			out = hex.EncodeToString(b)
		case "ready":
			out = fmt.Sprintf("%#x", uint64(file.Readiness(waiter.AllEvents)))
		case "type":
			fam, typ, proto := s.Type()
			out = fmt.Sprintf("%d %d %d st=%d", fam, typ, proto, s.State())
		case "ioctl":
			// ioctl <fd> <cmd> [<ifreq name>] [<hex input>]
			var in [40]byte
			if len(fs) > 3 {
				copy(in[:], fs[3])
			}
			if len(fs) > 4 {
				h, _ := hex.DecodeString(fs[4])
				copy(in[16:], h)
			}
			t.CopyOutBytes(f.scratch, in[:])
			r, err := f.ioctl(t, file, uint64(n(2)))
			if err != nil {
				out = strconv.FormatInt(kernelErrno(err), 10)
				return
			}
			t.CopyInBytes(f.scratch, in[:])
			out = fmt.Sprintf("%d %s", r, hex.EncodeToString(in[:]))
		default:
			f.t.Fatalf("unknown op %q", line)
		}
	})
	fmt.Fprintf(f.w, "= %s\n", out)
}

// tunOpen registers /dev/net/tun (pkg/sentry/devices/tundev) once and
// opens it, non-blocking, as the next descriptor.
func (f *sockFixture) tunOpen(t *kernel.Task) string {
	vfsObj := t.Kernel().VFS()
	if !f.tunRegistered {
		if !tundev.IsNetTunSupported(t.NetworkContext()) {
			return "unsupported"
		}
		if err := tundev.Register(vfsObj); err != nil {
			f.t.Fatalf("tundev.Register: %v", err)
		}
		f.tunRegistered = true
	}
	root := t.FSContext().RootDirectory()
	defer root.DecRef(t)
	file, err := vfsObj.OpenDeviceSpecialFile(t, root.Mount(), root.Dentry(), vfs.CharDevice, 10, 200, &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_NONBLOCK})
	if err != nil {
		return strconv.FormatInt(kernelErrno(err), 10)
	}
	defer file.DecRef(t)
	fd, nerr := t.NewFDFrom(0, file, kernel.FDFlags{})
	if nerr != nil {
		f.t.Fatalf("NewFDFrom: %v", nerr)
	}
	return strconv.Itoa(int(fd))
}

// fileOp runs the operations that work on any file: ioctl, ready, fwrite
// <fd> <hex>, and fread <fd> <n>.
func (f *sockFixture) fileOp(t *kernel.Task, file *vfs.FileDescription, fs []string, n func(int) int64) (string, bool) {
	switch fs[0] {
	case "ready":
		return fmt.Sprintf("%#x", uint64(file.Readiness(waiter.AllEvents))), true
	case "ioctl":
		var in [40]byte
		if len(fs) > 3 {
			copy(in[:], fs[3])
		}
		if len(fs) > 4 {
			h, _ := hex.DecodeString(fs[4])
			copy(in[16:], h)
		}
		t.CopyOutBytes(f.scratch, in[:])
		r, err := f.ioctl(t, file, uint64(n(2)))
		if err != nil {
			return strconv.FormatInt(kernelErrno(err), 10), true
		}
		t.CopyInBytes(f.scratch, in[:])
		return fmt.Sprintf("%d %s", r, hex.EncodeToString(in[:])), true
	case "fwrite":
		var b []byte
		if fs[2] != "-" {
			b, _ = hex.DecodeString(fs[2])
		}
		t.CopyOutBytes(f.scratch, b)
		src, err := t.SingleIOSequence(f.scratch, len(b), usermem.IOOpts{})
		if err != nil {
			f.t.Fatalf("SingleIOSequence: %v", err)
		}
		w, err := file.Write(t, src, vfs.WriteOptions{})
		if err != nil {
			return fmt.Sprintf("%d %d", w, kernelErrno(err)), true
		}
		return strconv.FormatInt(w, 10), true
	case "fread":
		dst, err := t.SingleIOSequence(f.scratch, int(n(2)), usermem.IOOpts{})
		if err != nil {
			f.t.Fatalf("SingleIOSequence: %v", err)
		}
		r, err := file.Read(t, dst, vfs.ReadOptions{})
		if err != nil {
			return fmt.Sprintf("%d %d", r, kernelErrno(err)), true
		}
		b := make([]byte, r)
		t.CopyInBytes(f.scratch, b)
		return fmt.Sprintf("%d %s", r, sockData(b)), true
	}
	return "", false
}

// sockNonblock makes file non-blocking, so no operation sleeps.
func sockNonblock(t *kernel.Task, file *vfs.FileDescription) {
	if err := file.SetStatusFlags(t, t.Credentials(), linux.O_NONBLOCK); err != nil {
		panic(err)
	}
}

func sockCmsg(level, typ uint32, body []byte) []byte {
	b := make([]byte, 16, 16+len(body)+8)
	binary.LittleEndian.PutUint64(b, uint64(16+len(body)))
	binary.LittleEndian.PutUint32(b[8:], level)
	binary.LittleEndian.PutUint32(b[12:], typ)
	b = append(b, body...)
	for len(b)%8 != 0 {
		b = append(b, 0)
	}
	return b
}

func TestGoldenSock(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_SOCK")
	if dir == "" {
		t.Skip("GVX_GOLDEN_SOCK is not set")
	}
	file, err := os.Create(filepath.Join(dir, "sockets.txt"))
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(file)
	defer w.Flush()
	var ch *channel.Endpoint
	kf := newKernelFixtureOpts(t, w, kernelFixtureOpts{netns: func(userNS *auth.UserNamespace) *inet.Namespace {
		ns, c := sockNetNS(t, userNS)
		ch = c
		return ns
	}})
	f := &sockFixture{kernelFixture: kf, ch: ch, ports: make(map[uint16]int)}
	f.scratch = f.mmap(1)
	for _, line := range sockScript {
		f.sockOp(line)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

// sockScript lists the operations. Families: 1 unix, 2 inet, 10 inet6,
// 16 netlink, 17 packet. Types: 1 stream, 2 dgram, 3 raw, 5 seqpacket.
var sockScript = []string{
	// Unknown families, types, and protocols.
	"socket 99 1 0",
	"socket 2 1 17",
	"socket 2 2 6",
	"socket 2 7 0",
	"socket 1 3 0",
	"close 0",
	"pair 2 1 0",

	// Netlink route sockets, before any traffic changes the link counters.
	"socket 16 3 99",
	"socket 16 1 0",
	"socket 16 3 0",
	"type 0",
	"name 0",
	"peer 0",
	"getopt 0 1 7 4",
	"getopt 0 1 8 4",
	"getopt 0 270 11 4", // NETLINK_EXT_ACK
	"getopt 0 270 9 8",  // NETLINK_LIST_MEMBERSHIPS
	"getopt 0 270 3 4",  // NETLINK_PKTINFO
	"setopt 0 1 7 00010000",
	"getopt 0 1 7 4",
	"setopt 0 1 26 00000000", // SO_ATTACH_FILTER
	"bind 0 nl:0:0",
	"name 0",
	"bind 0 nl:5:0",
	"connect 0 nl:7:0",
	"connect 0 nl:0:0",
	"ioctl 0 0x541b",
	"nl 0 18 0x301 1 00",
	"ready 0",
	"recvx 0 0 8192",
	"recvx 0 0 8192",
	"recv 0 0 64",
	"nl 0 22 0x301 2 02",
	"recvx 0 0 8192",
	"recvx 0 0 8192",
	"nl 0 22 0x301 3 0a",
	"recvx 0 0 8192",
	"recvx 0 0 8192",
	"nl 0 26 0x301 4 02000000000000000000000000",
	"recvx 0 0 8192",
	"recvx 0 0 8192",
	"nl 0 26 0x301 5 0a000000000000000000000000",
	"recvx 0 0 8192",
	"recvx 0 0 8192",
	"nl 0 18 0x5 6 00000000020000000000000000000000",
	"recvx 0 0 8192",
	"nl 0 18 0x5 7 00000000090000000000000000000000",
	"recvx 0 0 8192",
	"nl 0 18 0x1 8 0000000000000000000000000000000009000300657468300000000000",
	"recvx 0 0 8192",
	"nl 0 1 0x5 9",
	"recvx 0 0 8192",
	"nl 0 99 0x5 10 00",
	"recvx 0 0 8192",
	"nl 0 18 0x301 11 00",
	"recvx 0 2 4",
	"recvx 0 0x20 4",
	"recvx 0 0 8192",
	"recvx 0 0 8192",
	// Multicast address and route notifications.
	"socket 16 3 0",
	"bind 1 nl:100:16",
	"name 1",
	"getopt 1 270 9 8",
	"setopt 1 270 1 05000000", // NETLINK_ADD_MEMBERSHIP RTNLGRP_IPV4_IFADDR
	"setopt 1 270 1 09000000",
	"setopt 1 270 1 41000000",
	"getopt 1 270 9 8",
	"nl 0 20 0x605 12 0218000002000000080002000a00000908000100" + "0a000009",
	"recvx 0 0 8192",
	"recvx 1 0 8192",
	"nl 0 20 0x605 13 0218000002000000080002000a00000908000100" + "0a000009",
	"recvx 0 0 8192",
	"nl 0 22 0x301 14 02",
	"recvx 0 0 8192",
	"recvx 0 0 8192",
	"nl 0 21 0x5 15 0218000002000000080002000a00000908000100" + "0a000009",
	"recvx 0 0 8192",
	"recvx 1 0 8192",
	"nl 0 21 0x5 16 0218000002000000080002000a00000908000100" + "0a000009",
	"recvx 0 0 8192",
	"nl 0 24 0x605 17 02180000fe04000100000000080001" + "00c0a805000800040002000000",
	"recvx 0 0 8192",
	"recvx 1 0 8192",
	"nl 0 26 0x301 18 02000000000000000000000000",
	"recvx 0 0 8192",
	"recvx 0 0 8192",
	"nl 0 26 0x1 19 020000000000000000000000080001000a000063",
	"recvx 0 0 8192",
	"nl 0 26 0x1 20 0200000000000000000000000800010008080808",
	"recvx 0 0 8192",
	"nl 0 25 0x5 21 02180000fe04000100000000080001" + "00c0a805000800040002000000",
	"recvx 0 0 8192",
	"recvx 1 0 8192",
	"setopt 1 270 2 05000000", // NETLINK_DROP_MEMBERSHIP
	"getopt 1 270 9 8",
	// Neighbors and routing rules.
	"nl 0 30 0x301 22 020000000000000000000000",
	"recvx 0 0 8192",
	"recvx 0 0 8192",
	"nl 0 28 0x605 23 0200000002000000800000000800010" + "00a0000070a0002000200000000070000",
	"recvx 0 0 8192",
	"nl 0 34 0x301 24 02",
	"recvx 0 0 8192",
	"recvx 0 0 8192",
	"nl 0 32 0x605 25 02000000000000010000000008000600e803000008000f0064000000",
	"recvx 0 0 8192",
	"nl 0 34 0x301 26 02",
	"recvx 0 0 8192",
	"recvx 0 0 8192",
	"nl 0 33 0x5 27 02000000000000010000000008000600e8030000",
	"recvx 0 0 8192",
	"nl 0 33 0x5 28 02000000000000010000000008000600e8030000",
	"recvx 0 0 8192",
	// Link changes, NETLINK_CAP_ACK, and the uevent protocol.
	"setopt 1 270 1 01000000", // RTNLGRP_LINK
	"nl 0 16 0x5 29 0000000002000000000000000000000008000400" + "78050000",
	"recvx 0 0 8192",
	"recvx 1 0 8192",
	"nl 0 18 0x1 30 00000000020000000000000000000000",
	"recvx 0 0 8192",
	"setopt 0 270 10 01000000", // NETLINK_CAP_ACK
	"getopt 0 270 10 4",
	"nl 0 18 0x5 31 00000000090000000000000000000000",
	"recvx 0 0 8192",
	"send 0 0 0100",
	"recv 0 0 64",
	"close 1",
	"close 0",
	"socket 16 2 15",
	"type 0",
	"bind 0 nl:0:1",
	"nl 0 20 0x5 1 00",
	"recv 0 0 64",
	"setopt 0 1 26 00000000",
	"setopt 0 1 27 00000000",
	"setopt 0 1 27 00000000",
	"close 0",

	// Unix stream pair: data, peek, partial reads, readiness, FIONREAD.
	"pair 1 1 0",
	"type 0",
	"ready 0",
	"send 0 0 68656c6c6f",
	"ready 1",
	"ioctl 1 0x541b",
	"recv 1 2 3",
	"recv 1 0 3",
	"recv 1 0 16",
	"recv 1 0x40 16",
	"sendn 1 0 5000",
	"recv 0 0x100 6000",
	"name 0",
	"peer 0",
	"peercred 0",
	"getopt 0 1 3 4",  // SO_TYPE
	"getopt 0 1 39 4", // SO_DOMAIN
	"getopt 0 1 7 4",  // SO_SNDBUF
	"getopt 0 1 8 4",  // SO_RCVBUF
	"setopt 0 1 7 00100000",
	"getopt 0 1 7 4",
	"getopt 0 1 30 4", // SO_ACCEPTCONN
	"shutdown 0 1",
	"ready 1",
	"recv 1 0 16",
	"send 0 0 41",
	"send 1 0 42",
	"recv 0 0 16",
	"shutdown 1 2",
	"ready 0",
	"close 0",
	"ready 1",
	"close 1",

	// SCM_RIGHTS and SCM_CREDENTIALS.
	"pair 1 1 0",
	"pair 1 2 0",
	"rights 0 0 2 3",
	"recv 1 0 4 64",
	"close 4",
	"close 5",
	"rights 0 0 9",
	"rights 0 0 1",
	"recv 1 0 4 8",
	"close 4",
	"setopt 1 1 16 01000000", // SO_PASSCRED
	"getopt 1 1 16 4",
	"send 0 0 7a",
	"recv 1 0 4 64",
	"creds 0 0 1 0 0",
	"recv 1 0 4 64",
	"creds 0 0 7 0 0",
	"creds 0 0 1 5 0",
	"close 0",
	"close 1",
	"close 2",
	"close 3",

	// Unix datagram and seqpacket pairs.
	"pair 1 2 0",
	"sendn 0 0 300",
	"send 0 0 6162",
	"recv 1 0 100",
	"recv 1 0 100",
	"recv 1 0x40 100",
	"close 0",
	"close 1",
	"pair 1 5 0",
	"send 0 0 616263",
	"send 0 0 6465",
	"recv 1 0 2",
	"recv 1 0 10",
	"ready 1",
	"close 0",
	"ready 1",
	"recv 1 0 10",
	"close 1",

	// Unix sockets bound to paths and abstract names.
	"socket 1 1 0",
	"bind 0 un:/s1",
	"bind 0 un:/s2",
	"name 0",
	"listen 0 4",
	"getopt 0 1 30 4",
	"socket 1 1 0",
	"bind 1 un:/s1",
	"connect 1 un:/nope",
	"connect 1 un:/s1",
	"ready 0",
	"accept 0 0",
	"name 2",
	"peer 2",
	"peer 1",
	"accept 0 0",
	"send 1 0 7071",
	"recv 2 0 8",
	"close 1",
	"recv 2 0 8",
	"send 2 0x4000 71",
	"close 2",
	"close 0",
	"socket 1 2 0",
	"bind 0 un:@abs",
	"name 0",
	"socket 1 2 0",
	"send 1 0 6464 un:@abs",
	"recv 0 0 8",
	"connect 1 un:@abs",
	"peer 1",
	"send 1 0 6565",
	"recv 0 0 8",
	"send 1 0 66 un:@missing",
	"close 0",
	"send 1 0 67",
	"close 1",
	"socket 1 5 0",
	"bind 0 un:@seq",
	"listen 0 1",
	"socket 1 5 0",
	"connect 1 un:@seq",
	"socket 1 5 0",
	"connect 2 un:@seq",
	"accept 0 0x800",
	"send 1 0 3132",
	"recv 3 0 1",
	"close 3",
	"close 2",
	"close 1",
	"close 0",

	// UDP over loopback.
	"socket 2 2 0",
	"type 0",
	"bind 0 in:127.0.0.1:4000",
	"name 0",
	"socket 2 2 0",
	"send 1 0 75647031 in:127.0.0.1:4000",
	"name 1",
	"wait 0 1",
	"ioctl 0 0x541b",
	"recv 0 0 64",
	"connect 1 in:127.0.0.1:4000",
	"peer 1",
	"send 1 0 75647032",
	"wait 0 1",
	"recv 0 2 1",
	"recv 0 0 64",
	"recv 0 0x40 64",
	"setopt 0 0 2 05000000", // IP_TTL
	"getopt 0 0 2 4",
	"getopt 0 0 1 4", // IP_TOS
	"getopt 0 1 2 4", // SO_REUSEADDR
	"setopt 0 1 2 01000000",
	"getopt 0 1 2 4",
	"setopt 0 0 8 01000000", // IP_RECVTTL
	"send 1 0 75",
	"wait 0 1",
	"recv 0 0 8 64",
	"send 1 0 75647033 in:127.0.0.1:4001",
	"connect 1 unspec",
	"peer 1",
	"getopt 1 1 4 4", // SO_ERROR
	"shutdown 1 0",
	"close 1",
	"close 0",

	// UDP over IPv6 loopback.
	"socket 10 2 0",
	"bind 0 in6:00000000000000000000000000000001:4100:0",
	"name 0",
	"getopt 0 41 26 4", // IPV6_V6ONLY
	"socket 10 2 0",
	"send 1 0 7636 in6:00000000000000000000000000000001:4100:0",
	"wait 0 1",
	"recv 0 0 16",
	"close 1",
	"close 0",

	// TCP over loopback: handshake, data, shutdown, and errors.
	"socket 2 1 0",
	"type 0",
	"setopt 0 1 2 01000000",
	"bind 0 in:127.0.0.1:5000",
	"listen 0 8",
	"type 0",
	"getopt 0 1 30 4",
	"socket 2 1 0",
	"getopt 1 6 1 4", // TCP_NODELAY
	"setopt 1 6 1 01000000",
	"getopt 1 6 1 4",
	"getopt 1 6 13 16", // TCP_CONGESTION
	"connect 1 in:127.0.0.1:5000",
	"wait 1 4",
	"wait 0 1",
	"accept 0 0",
	"type 2",
	"name 1",
	"peer 1",
	"name 2",
	"peer 2",
	"getopt 1 1 4 4",
	"sendn 1 0 4096",
	"waitn 2 4096",
	"recv 2 2 10",
	"recv 2 0 4096",
	"send 2 0 7265706c79",
	"waitn 1 5",
	"recv 1 0 64",
	"recv 1 0x40 64",
	"shutdown 1 1",
	"wait 2 0x2001",
	"recv 2 0 64",
	"send 2 0 6c617374",
	"waitn 1 4",
	"recv 1 0 64",
	"shutdown 2 1",
	"wait 1 0x2001",
	"recv 1 0 64",
	"close 2",
	"close 1",
	"accept 0 0",
	"socket 2 1 0",
	"connect 1 in:127.0.0.1:5999",
	"wait 1 0x8",
	"getopt 1 1 4 4",
	"getopt 1 1 4 4",
	"close 1",
	"socket 2 1 0",
	"bind 1 in:127.0.0.1:5000",
	"close 1",
	"getopt 0 1 13 8", // SO_LINGER
	"setopt 0 1 13 0100000005000000",
	"getopt 0 1 13 8",
	"getopt 0 1 9 4", // SO_KEEPALIVE
	"getopt 0 6 4 4", // TCP_KEEPIDLE
	"getopt 0 6 5 4", // TCP_KEEPINTVL
	"close 0",

	// TCP over IPv6 loopback with a v4-mapped client.
	"socket 10 1 0",
	"bind 0 in6:00000000000000000000000000000000:5100:0",
	"listen 0 2",
	"socket 2 1 0",
	"connect 1 in:127.0.0.1:5100",
	"wait 0 1",
	"accept 0 0",
	"name 2",
	"close 2",
	"close 1",
	"close 0",

	// ICMP echo sockets and raw sockets.
	"socket 2 2 1",
	"bind 0 in:127.0.0.1:77",
	"socket 2 3 1",
	"send 0 0 0800000000000000706f6e67 in:127.0.0.1:0",
	"wait 0 1",
	"recv 0 0 64",
	"wait 1 1",
	"recvraw 1 0 128",
	"recvraw 1 0 128",
	"close 1",
	"close 0",

	// Interface ioctls on an inet socket.
	"socket 2 2 0",
	"ioctl 0 0x8933 lo",   // SIOCGIFINDEX
	"ioctl 0 0x8933 eth0", //
	"ioctl 0 0x8933 nope",
	"ioctl 0 0x8913 lo",         // SIOCGIFFLAGS
	"ioctl 0 0x8927 eth0",       // SIOCGIFHWADDR
	"ioctl 0 0x8915 eth0",       // SIOCGIFADDR
	"ioctl 0 0x891b eth0",       // SIOCGIFNETMASK
	"ioctl 0 0x8921 lo",         // SIOCGIFMTU
	"ioctl 0 0x8910 x 01000000", // SIOCGIFNAME
	"close 0",

	// /dev/net/tun (pkg/sentry/devices/tundev). 0x400454ca is TUNSETIFF,
	// 0x800454d2 TUNGETIFF, 0x400454cb TUNSETPERSIST; flags 0x1001 are
	// IFF_TUN|IFF_NO_PI, 0x0002 IFF_TAP, 0x8000 an unsupported bit.
	"tun",
	"ready 0",
	"fread 0 64",
	"fwrite 0 4500",
	"ioctl 0 0x800454d2",
	"ioctl 0 0x5401",
	"ioctl 0 0x400454ca tun0 0110",
	"ioctl 0 0x800454d2",
	"ready 0",
	"fread 0 64",
	"fwrite 0 -",
	"fwrite 0 450000140000000040010000c0a80001c0a80002",
	"ioctl 0 0x400454ca tun1 0110",
	"tun",
	"ioctl 1 0x400454ca tun0 0110",
	"ioctl 1 0x400454ca tap0 0200",
	"ioctl 1 0x800454d2",
	"ioctl 1 0x400454cb",
	"tun",
	"ioctl 2 0x400454ca tap1 0280",
	"ioctl 2 0x800454d2",
	"close 2",
	"close 1",
	"close 0",
	"socket 2 2 0",
	"ioctl 0 0x8933 tun0", // SIOCGIFINDEX
	"ioctl 0 0x8933 tap0",
	"close 0",
}
