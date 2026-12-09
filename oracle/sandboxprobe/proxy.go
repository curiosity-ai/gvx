//go:build linux

package main

// The netgofer cases of the harness.
//
//	sandboxprobe proxy-netns    on the host, inside `unshare --net=FILE`: give
//	                            the namespace a loopback, an "eth0" with
//	                            10.0.2.15/24 and a default route, and serve
//	                            TCP and UDP echo on 127.0.0.2 until stdin
//	                            closes. It prints "ready" once it serves.
//	sandboxprobe proxy-client   in the sandbox: reach those servers through
//	                            the netgofer, and destinations it refuses.

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

const (
	proxyTCPAddr   = "127.0.0.2:7070"
	proxyUDPAddr   = "127.0.0.2:7071"
	proxyNoListen  = "127.0.0.2:7072"
	proxyLinkLocal = "169.254.169.254:80"
)

func nlAttr(typ uint16, data []byte) []byte {
	l := 4 + len(data)
	b := make([]byte, (l+3)&^3)
	binary.LittleEndian.PutUint16(b[0:], uint16(l))
	binary.LittleEndian.PutUint16(b[2:], typ)
	copy(b[4:], data)
	return b
}

func ifinfomsg(index int32) []byte {
	b := make([]byte, unix.SizeofIfInfomsg)
	b[0] = unix.AF_UNSPEC
	binary.LittleEndian.PutUint32(b[4:], uint32(index))
	return b
}

// nlCall sends one netlink request and waits for its acknowledgement.
func nlCall(typ uint16, body []byte) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	msg := make([]byte, unix.SizeofNlMsghdr+len(body))
	binary.LittleEndian.PutUint32(msg[0:], uint32(len(msg)))
	binary.LittleEndian.PutUint16(msg[4:], typ)
	binary.LittleEndian.PutUint16(msg[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL)
	binary.LittleEndian.PutUint32(msg[8:], 1)
	copy(msg[unix.SizeofNlMsghdr:], body)
	if err := unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 4096)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if n < unix.SizeofNlMsghdr+4 || binary.LittleEndian.Uint16(buf[4:]) != unix.NLMSG_ERROR {
			return fmt.Errorf("unexpected netlink reply")
		}
		if e := int32(binary.LittleEndian.Uint32(buf[unix.SizeofNlMsghdr:])); e != 0 {
			return unix.Errno(-e)
		}
		return nil
	}
}

func setUp(name string) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return err
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	return unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr)
}

// proxyNetnsSetup adds eth0 (one end of a veth pair whose peer stays down),
// its address, and a default route through it.
func proxyNetnsSetup() error {
	if err := loUp(); err != nil {
		return fmt.Errorf("lo up: %w", err)
	}
	peer := append(ifinfomsg(0), nlAttr(unix.IFLA_IFNAME, []byte("veth1\x00"))...)
	info := append(nlAttr(unix.IFLA_INFO_KIND, []byte("veth")), nlAttr(unix.IFLA_INFO_DATA, nlAttr(1 /* VETH_INFO_PEER */, peer))...)
	link := append(ifinfomsg(0), nlAttr(unix.IFLA_IFNAME, []byte("eth0\x00"))...)
	link = append(link, nlAttr(unix.IFLA_LINKINFO, info)...)
	if err := nlCall(unix.RTM_NEWLINK, link); err != nil {
		return fmt.Errorf("adding eth0: %w", err)
	}
	if err := setUp("eth0"); err != nil {
		return fmt.Errorf("eth0 up: %w", err)
	}
	iface, err := net.InterfaceByName("eth0")
	if err != nil {
		return err
	}
	addr := []byte{unix.AF_INET, 24, 0, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(addr[4:], uint32(iface.Index))
	addr = append(addr, nlAttr(unix.IFA_LOCAL, []byte{10, 0, 2, 15})...)
	addr = append(addr, nlAttr(unix.IFA_ADDRESS, []byte{10, 0, 2, 15})...)
	if err := nlCall(unix.RTM_NEWADDR, addr); err != nil {
		return fmt.Errorf("adding 10.0.2.15/24: %w", err)
	}
	oif := make([]byte, 4)
	binary.LittleEndian.PutUint32(oif, uint32(iface.Index))
	route := []byte{unix.AF_INET, 0, 0, 0, unix.RT_TABLE_MAIN, unix.RTPROT_BOOT, unix.RT_SCOPE_UNIVERSE, unix.RTN_UNICAST, 0, 0, 0, 0}
	route = append(route, nlAttr(unix.RTA_GATEWAY, []byte{10, 0, 2, 2})...)
	route = append(route, nlAttr(unix.RTA_OIF, oif)...)
	if err := nlCall(unix.RTM_NEWROUTE, route); err != nil {
		return fmt.Errorf("adding the default route: %w", err)
	}
	return nil
}

func proxyNetns() error {
	if err := proxyNetnsSetup(); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", proxyTCPAddr)
	if err != nil {
		return err
	}
	pc, err := net.ListenPacket("udp", proxyUDPAddr)
	if err != nil {
		return err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				line, _ := r.ReadString('\n')
				fmt.Fprintf(c, "host got %q\n", line)
				// Then echo until the client half-closes.
				io.Copy(c, r)
			}()
		}
	}()
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(append([]byte("host udp "), buf[:n]...), from)
		}
	}()
	fmt.Println("ready")
	io.Copy(io.Discard, os.Stdin)
	ln.Close()
	pc.Close()
	return nil
}

// proxyClient prints what the sandbox sees of each destination.
func proxyClient() {
	d := net.Dialer{Timeout: 20 * time.Second}
	c, err := d.Dial("tcp", proxyTCPAddr)
	if err != nil {
		fmt.Printf("tcp dial: %v\n", pdesc(err))
	} else {
		fmt.Fprintf(c, "ping from the sandbox\n")
		r := bufio.NewReader(c)
		line, err := r.ReadString('\n')
		fmt.Printf("tcp reply: %q %v\n", line, pdesc(err))
		big := make([]byte, 200000)
		for i := range big {
			big[i] = byte(i * 13)
		}
		go func() {
			c.Write(big)
			c.(*net.TCPConn).CloseWrite()
		}()
		got, err := io.ReadAll(r)
		same := len(got) == len(big)
		for i := 0; same && i < len(got); i++ {
			same = got[i] == big[i]
		}
		fmt.Printf("tcp echo: %d bytes, same=%v, err=%v\n", len(got), same, pdesc(err))
		c.Close()
	}
	u, err := net.Dial("udp", proxyUDPAddr)
	if err != nil {
		fmt.Printf("udp dial: %v\n", pdesc(err))
	} else {
		buf := make([]byte, 100)
		for i := 0; i < 3; i++ {
			fmt.Fprintf(u, "datagram %d", i)
			u.SetReadDeadline(time.Now().Add(10 * time.Second))
			n, err := u.Read(buf)
			fmt.Printf("udp reply: %q %v\n", buf[:n], pdesc(err))
		}
		u.Close()
	}
	for _, a := range []string{proxyNoListen, proxyLinkLocal} {
		c, err := d.Dial("tcp", a)
		if err == nil {
			c.Close()
		}
		fmt.Printf("tcp %s: %v\n", a, pdesc(err))
	}
	fmt.Println("DONE")
}

func pdesc(err error) string {
	if err == nil {
		return "nil"
	}
	return describe(err)
}

// statPaths prints the owner and mode of each path (`sandboxprobe stat
// PATH...`), for the ID-mapped mount cases.
func statPaths(paths []string) {
	for _, p := range paths {
		var st unix.Stat_t
		if err := unix.Lstat(p, &st); err != nil {
			fmt.Printf("stat %s: %s\n", p, describe(err))
			continue
		}
		fmt.Printf("stat %s: uid %d gid %d mode %o\n", p, st.Uid, st.Gid, st.Mode)
	}
}
