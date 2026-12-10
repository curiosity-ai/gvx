package main

// wglink PORT PUBHEX: a guest wireguard link against a host-side peer. It
// does what "ip link add wg0 type wireguard", "wg set", "ip addr add", "ip
// link set up", and "wg show" do, with raw netlink: it creates wg0, sets the
// private key wgKey(0x21) and one peer (the public key PUBHEX at
// 10.0.2.2:PORT, the NAT gateway that reaches host 127.0.0.1, with the
// allowed IP 10.0.3.2/32), adds 10.0.3.1/24, brings the link up, exchanges
// UDP and TCP echo and HTTP through the tunnel with the peer at 10.0.3.2,
// prints the device as WG_CMD_GET_DEVICE reports it, and deletes the link.
// The output names the random ports and counters by their properties only.

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// wgProbeKey is the guest's private key: byte i is seed+7i, clamped, as
// wgKey of oracle/gvxbootdriver/wg.go.
func wgProbeKey(seed byte) []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = seed + byte(i)*7
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	return k
}

func wglink(args []string) {
	if len(args) != 2 {
		fmt.Println("FAIL wglink: want PORT PUBHEX")
		os.Exit(2)
	}
	if err := wglinkRun(args[0], args[1]); err != nil {
		fmt.Printf("FAIL wglink: %v\n", describe(err))
		os.Exit(1)
	}
	fmt.Println("DONE")
}

func wglinkRun(portText, pubHex string) error {
	port, err := strconv.Atoi(portText)
	if err != nil {
		return err
	}
	pub, err := hex.DecodeString(pubHex)
	if err != nil || len(pub) != 32 {
		return fmt.Errorf("bad public key %q", pubHex)
	}
	link := append(ifinfomsg(0), nlAttr(unix.IFLA_IFNAME, []byte("wg0\x00"))...)
	link = append(link, nlAttr(unix.IFLA_LINKINFO|unix.NLA_F_NESTED, nlAttr(unix.IFLA_INFO_KIND, []byte("wireguard")))...)
	if err := nlCall(unix.RTM_NEWLINK, link); err != nil {
		return fmt.Errorf("link add: %w", err)
	}
	fmt.Println("link add wg0: ok")
	if err := nlCall(unix.RTM_NEWLINK, link); err != nil {
		fmt.Printf("link add wg0 again: %v\n", describe(err))
	}
	fam, err := genlFamily("wireguard")
	if err != nil {
		return fmt.Errorf("family: %w", err)
	}
	fmt.Println("family wireguard: found")

	ep := make([]byte, 16)
	binary.LittleEndian.PutUint16(ep, unix.AF_INET)
	binary.BigEndian.PutUint16(ep[2:], uint16(port))
	copy(ep[4:], []byte{10, 0, 2, 2})
	allowed := nlAttr(unix.NLA_F_NESTED, cat(
		nlAttr(1, binary.LittleEndian.AppendUint16(nil, unix.AF_INET)),
		nlAttr(2, []byte{10, 0, 3, 2}),
		nlAttr(3, []byte{32})))
	peer := nlAttr(unix.NLA_F_NESTED, cat(nlAttr(1, pub), nlAttr(4, ep), nlAttr(9|unix.NLA_F_NESTED, allowed)))
	set := cat([]byte{1, 1, 0, 0}, nlAttr(2, []byte("wg0\x00")), nlAttr(3, wgProbeKey(0x21)),
		nlAttr(5, binary.LittleEndian.AppendUint32(nil, 1)), nlAttr(8|unix.NLA_F_NESTED, peer))
	if _, err := genlCall(fam, unix.NLM_F_ACK, set); err != nil {
		return fmt.Errorf("wg set: %w", err)
	}
	fmt.Println("wg set wg0: ok")

	ifc, err := net.InterfaceByName("wg0")
	if err != nil {
		return err
	}
	addr := make([]byte, unix.SizeofIfAddrmsg)
	addr[0] = unix.AF_INET
	addr[1] = 24
	binary.LittleEndian.PutUint32(addr[4:], uint32(ifc.Index))
	addr = append(addr, nlAttr(unix.IFA_LOCAL, []byte{10, 0, 3, 1})...)
	addr = append(addr, nlAttr(unix.IFA_ADDRESS, []byte{10, 0, 3, 1})...)
	if err := nlCall(unix.RTM_NEWADDR, addr); err != nil {
		return fmt.Errorf("addr add: %w", err)
	}
	if err := setUp("wg0"); err != nil {
		return fmt.Errorf("link up: %w", err)
	}
	if ifc, err = net.InterfaceByName("wg0"); err != nil {
		return err
	}
	addrs, _ := ifc.Addrs()
	fmt.Printf("wg0: mtu %d flags %v addrs %v\n", ifc.MTU, ifc.Flags, addrs)

	for _, op := range []struct{ kind, text string }{
		{"udpdial", "udp over a guest wireguard link"},
		{"tcpdial", "tcp over a guest wireguard link"},
		{"httpget", "/bytes?n=100000"},
	} {
		dst := "10.0.3.2:7"
		if op.kind == "httpget" {
			dst = "10.0.3.2:80"
		}
		if err := netOp(op.kind, dst, op.text); err != nil {
			return fmt.Errorf("%s: %w", op.kind, err)
		}
	}

	replies, err := genlCall(fam, unix.NLM_F_DUMP, cat([]byte{0, 1, 0, 0}, nlAttr(2, []byte("wg0\x00"))))
	if err != nil {
		return fmt.Errorf("wg show: %w", err)
	}
	for _, line := range wgShow(replies, port) {
		fmt.Println(line)
	}

	if err := nlCall(unix.RTM_DELLINK, ifinfomsg(int32(ifc.Index))); err != nil {
		return fmt.Errorf("link del: %w", err)
	}
	if _, err := net.InterfaceByName("wg0"); err != nil {
		fmt.Println("link del wg0: gone")
	}
	return nil
}

func cat(parts ...[]byte) []byte {
	var b []byte
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

// genlCall sends one generic netlink request of family fam and returns the
// payloads of its replies, up to the ack or NLMSG_DONE.
func genlCall(fam uint16, flags uint16, body []byte) ([][]byte, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_GENERIC)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	msg := make([]byte, unix.SizeofNlMsghdr+len(body))
	binary.LittleEndian.PutUint32(msg[0:], uint32(len(msg)))
	binary.LittleEndian.PutUint16(msg[4:], fam)
	binary.LittleEndian.PutUint16(msg[6:], unix.NLM_F_REQUEST|flags)
	binary.LittleEndian.PutUint32(msg[8:], 1)
	copy(msg[unix.SizeofNlMsghdr:], body)
	if err := unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	var out [][]byte
	buf := make([]byte, 65536)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return nil, err
		}
		for off := 0; off+unix.SizeofNlMsghdr <= n; {
			l := int(binary.LittleEndian.Uint32(buf[off:]))
			typ := binary.LittleEndian.Uint16(buf[off+4:])
			if l < unix.SizeofNlMsghdr || off+l > n {
				return nil, fmt.Errorf("bad netlink message")
			}
			payload := buf[off+unix.SizeofNlMsghdr : off+l]
			switch typ {
			case unix.NLMSG_ERROR:
				if e := int32(binary.LittleEndian.Uint32(payload)); e != 0 {
					return nil, unix.Errno(-e)
				}
				return out, nil
			case unix.NLMSG_DONE:
				return out, nil
			}
			out = append(out, append([]byte(nil), payload...))
			off += (l + 3) &^ 3
		}
	}
}

// genlFamily resolves a family name with CTRL_CMD_GETFAMILY.
func genlFamily(name string) (uint16, error) {
	replies, err := genlCall(unix.GENL_ID_CTRL, unix.NLM_F_ACK, cat([]byte{unix.CTRL_CMD_GETFAMILY, 1, 0, 0}, nlAttr(unix.CTRL_ATTR_FAMILY_NAME, append([]byte(name), 0))))
	if err != nil {
		return 0, err
	}
	for _, r := range replies {
		for typ, v := range nlParse(r[4:]) {
			if typ == unix.CTRL_ATTR_FAMILY_ID && len(v) == 2 {
				return binary.LittleEndian.Uint16(v), nil
			}
		}
	}
	return 0, fmt.Errorf("no family ID")
}

// nlParse returns the attributes of b by type, without the flag bits.
func nlParse(b []byte) map[uint16][]byte {
	attrs := map[uint16][]byte{}
	for _, a := range nlList(b) {
		attrs[a.typ] = a.val
	}
	return attrs
}

type nlA struct {
	typ uint16
	val []byte
}

func nlList(b []byte) []nlA {
	var out []nlA
	for len(b) >= 4 {
		l := int(binary.LittleEndian.Uint16(b))
		if l < 4 || l > len(b) {
			break
		}
		out = append(out, nlA{binary.LittleEndian.Uint16(b[2:]) &^ (unix.NLA_F_NESTED | unix.NLA_F_NET_BYTEORDER), b[4:l]})
		b = b[min((l+3)&^3, len(b)):]
	}
	return out
}

// wgShow prints the dump of a device as "wg show" lists it. The listen
// port is random, and the counters and the handshake time depend on the
// timing, so it prints only whether they are set.
func wgShow(replies [][]byte, peerPort int) []string {
	var lines []string
	type peer struct {
		key, endpoint string
		allowed       []string
		rx, tx, hs    bool
		keepalive     uint16
		version       uint32
	}
	peers := map[string]*peer{}
	var order []string
	for _, r := range replies {
		for _, a := range nlList(r[4:]) {
			switch a.typ {
			case 1:
				lines = append(lines, fmt.Sprintf("interface: index %s", map[bool]string{true: "set", false: "zero"}[binary.LittleEndian.Uint32(a.val) != 0]))
			case 2:
				lines = append(lines, fmt.Sprintf("interface: %s", strings.TrimRight(string(a.val), "\x00")))
			case 3:
				lines = append(lines, fmt.Sprintf("  private key: %s", map[bool]string{true: "(hidden)", false: "none"}[len(a.val) == 32]))
			case 4:
				lines = append(lines, fmt.Sprintf("  public key: %x", a.val))
			case 6:
				lines = append(lines, fmt.Sprintf("  listening port: %s", map[bool]string{true: "random", false: "zero"}[binary.LittleEndian.Uint16(a.val) != 0]))
			case 7:
				lines = append(lines, fmt.Sprintf("  fwmark: %d", binary.LittleEndian.Uint32(a.val)))
			case 8:
				for _, pe := range nlList(a.val) {
					attrs := nlParse(pe.val)
					key := hex.EncodeToString(attrs[1])
					p := peers[key]
					if p == nil {
						p = &peer{key: key}
						peers[key] = p
						order = append(order, key)
					}
					if v, ok := attrs[4]; ok && len(v) >= 8 {
						port := int(binary.BigEndian.Uint16(v[2:]))
						portText := strconv.Itoa(port)
						if port == peerPort {
							portText = "PEERPORT"
						}
						p.endpoint = fmt.Sprintf("%d.%d.%d.%d:%s", v[4], v[5], v[6], v[7], portText)
					}
					if v, ok := attrs[5]; ok {
						p.keepalive = binary.LittleEndian.Uint16(v)
					}
					if v, ok := attrs[6]; ok && len(v) == 16 {
						p.hs = binary.LittleEndian.Uint64(v) != 0
					}
					if v, ok := attrs[7]; ok {
						p.rx = binary.LittleEndian.Uint64(v) != 0
					}
					if v, ok := attrs[8]; ok {
						p.tx = binary.LittleEndian.Uint64(v) != 0
					}
					if v, ok := attrs[10]; ok {
						p.version = binary.LittleEndian.Uint32(v)
					}
					for _, ip := range nlList(attrs[9]) {
						ia := nlParse(ip.val)
						p.allowed = append(p.allowed, fmt.Sprintf("%v/%d", net.IP(ia[2]), ia[3][0]))
					}
				}
			}
		}
	}
	for _, k := range order {
		p := peers[k]
		sort.Strings(p.allowed)
		lines = append(lines, fmt.Sprintf("peer: %s", p.key),
			fmt.Sprintf("  endpoint: %s", p.endpoint),
			fmt.Sprintf("  allowed ips: %s", strings.Join(p.allowed, ", ")),
			fmt.Sprintf("  latest handshake: %v, received: %v, sent: %v", p.hs, p.rx, p.tx),
			fmt.Sprintf("  keepalive: %d, protocol version: %d", p.keepalive, p.version))
	}
	return lines
}
