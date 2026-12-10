package kernelgolden

// wgnetlink_golden_test.go writes the golden data of the device-dependent
// parts of pkg/sentry/socket/netlink/genetlink/wireguard: "ip link add type
// wireguard" through NETLINK_ROUTE, then WG_CMD_SET_DEVICE and
// WG_CMD_GET_DEVICE through NETLINK_GENERIC, on the socket fixture of
// sock_golden_test.go. The script follows the patterns of the package's own
// device_test.go: links start down, the listen port binds at link up, set
// requests keep the changes before a failure, peer flags, the peer with the
// key of the device, a new private key that removes a peer, dumps of many
// peers in several messages, busy ports, and the removal of the link.
// Every port is explicit, so no ephemeral port reaches the output, and no
// peer with an endpoint and a keepalive is up, so no handshake starts.
// tests/Gvx.Tests/WgNetlinkGoldenTests.cs replays it.

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/crypto/curve25519"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	ktime "z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/socket/netstack"
	"z.gfire.dev/gvx/pkg/usermem"

	"unsafe" // also for go:linkname

	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/genetlink"
	_ "z.gfire.dev/gvx/pkg/sentry/socket/netlink/genetlink/wireguard"
)

//go:linkname wgLookupFamily z.gfire.dev/gvx/pkg/sentry/socket/netlink/genetlink.lookupName
func wgLookupFamily(name string) *genetlink.Family

func TestGoldenWgNetlink(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_WGNETLINK")
	if dir == "" {
		t.Skip("GVX_GOLDEN_WGNETLINK is not set")
	}
	file, err := os.Create(filepath.Join(dir, "netlink.txt"))
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(file)
	kf := newKernelFixtureOpts(t, w, kernelFixtureOpts{netns: func(userNS *auth.UserNamespace) *inet.Namespace {
		ns, _ := sockNetNS(t, userNS)
		return ns
	}})
	f := &sockFixture{kernelFixture: kf, ports: make(map[uint16]int)}
	f.scratch = f.mmap(1)
	fam := wgLookupFamily("wireguard")
	if fam == nil {
		t.Fatal("the wireguard family is not registered")
	}
	f.wgFamily = fam.ID()
	for _, line := range wgScript() {
		f.wgOp(line)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

// wgOp runs one script line. "wgrecv <fd>" receives one datagram and prints
// it with the type of every message of the wireguard family, and of every
// request header that an error message quotes, replaced by ffff. Other lines
// are socket fixture operations.
func (f *sockFixture) wgOp(line string) {
	fs := strings.Fields(line)
	if fs[0] != "wgrecv" {
		f.sockOp(line)
		return
	}
	fmt.Fprintf(f.w, "> %s\n", line)
	var out string
	f.run(1, func(t *kernel.Task) {
		var fd int
		fmt.Sscan(fs[1], &fd)
		file, s := f.sock(t, fd)
		if file == nil {
			out = "-9"
			return
		}
		defer file.DecRef(t)
		buf := make([]byte, 8192)
		n, _, _, _, cms, err := s.RecvMsg(t, usermem.BytesIOSequence(buf), linux.MSG_DONTWAIT, false, ktime.Time{}, false, 0)
		cms.Release(t)
		if err != nil {
			out = sockErr(err)
			return
		}
		out = fmt.Sprintf("%d %s", n, hex.EncodeToString(wgNormalize(buf[:n], f.wgFamily)))
	})
	fmt.Fprintf(f.w, "= %s\n", out)
}

// wgNormalize replaces the family ID in the message types of b.
func wgNormalize(b []byte, fam uint16) []byte {
	b = append([]byte(nil), b...)
	for off := 0; off+16 <= len(b); {
		l := int(binary.LittleEndian.Uint32(b[off:]))
		typ := binary.LittleEndian.Uint16(b[off+4:])
		if typ == fam {
			binary.LittleEndian.PutUint16(b[off+4:], 0xffff)
		}
		if typ == linux.NLMSG_ERROR && off+24 <= len(b) && binary.LittleEndian.Uint16(b[off+24:]) == fam {
			binary.LittleEndian.PutUint16(b[off+24:], 0xffff)
		}
		if l < 16 {
			break
		}
		off += (l + 3) &^ 3
	}
	return b
}

// ---- builders ----

func wgKeyOf(b byte) []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = b
	}
	return k
}

// wgPublic returns the public key of the private key with every byte b.
func wgPublic(b byte) []byte {
	pub, err := curve25519.X25519(wgKeyOf(b), curve25519.Basepoint)
	if err != nil {
		panic(err)
	}
	return pub
}

func wgLE16(v uint16) []byte { return binary.LittleEndian.AppendUint16(nil, v) }
func wgLE32(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

// wgGenl is a WireGuard request body: the generic header and attributes.
func wgGenl(cmd uint8, attrs ...[]byte) string {
	return hex.EncodeToString(cat([]byte{cmd, 1, 0, 0}, cat(attrs...)))
}

func wgIfname(name string) []byte { return nlaStr(2, name) }
func wgIfindex(i uint32) []byte   { return nla(1, wgLE32(i)) }

func wgSockaddr4(ip [4]byte, port uint16) []byte {
	b := make([]byte, 16)
	binary.LittleEndian.PutUint16(b, linux.AF_INET)
	binary.BigEndian.PutUint16(b[2:], port)
	copy(b[4:], ip[:])
	return b
}

func wgSockaddr6(ip [16]byte, port uint16) []byte {
	b := make([]byte, 28)
	binary.LittleEndian.PutUint16(b, linux.AF_INET6)
	binary.BigEndian.PutUint16(b[2:], port)
	copy(b[8:], ip[:])
	return b
}

// wgAllowed is one allowed IP entry; flags < 0 leaves out the flags.
func wgAllowed(family uint16, ip []byte, cidr uint8, flags int) []byte {
	attrs := cat(nla(1, wgLE16(family)), nla(2, ip), nla(3, []byte{cidr}))
	if flags >= 0 {
		attrs = cat(attrs, nla(4, wgLE32(uint32(flags))))
	}
	return nla(linux.NLA_F_NESTED, attrs)
}

// wgPeer is one peer entry of WGDEVICE_A_PEERS.
func wgPeer(pub []byte, attrs ...[]byte) []byte {
	return nla(linux.NLA_F_NESTED, cat(nla(1, pub), cat(attrs...)))
}

func wgPeers(peers ...[]byte) []byte { return nla(8|linux.NLA_F_NESTED, cat(peers...)) }
func wgAllowedList(e ...[]byte) []byte {
	return nla(9|linux.NLA_F_NESTED, cat(e...))
}

// wgIfinfo is a NETLINK_ROUTE link request body: struct ifinfomsg and
// attributes.
func wgIfinfo(index int32, flags, change uint32, attrs ...[]byte) string {
	b := make([]byte, 16)
	binary.LittleEndian.PutUint32(b[4:], uint32(index))
	binary.LittleEndian.PutUint32(b[8:], flags)
	binary.LittleEndian.PutUint32(b[12:], change)
	return hex.EncodeToString(cat(b, cat(attrs...)))
}

// wgScript returns the operations. fd 0 is NETLINK_ROUTE, fd 1 is
// NETLINK_GENERIC, and later fds are UDP sockets that hold ports.
func wgScript() []string {
	var lines []string
	add := func(l ...string) { lines = append(lines, l...) }
	seq := 0
	// set sends WG_CMD_SET_DEVICE with an ack and reads the answer.
	set := func(attrs ...[]byte) {
		seq++
		add(fmt.Sprintf("nl 1 WG %d %d %s", linux.NLM_F_REQUEST|linux.NLM_F_ACK, seq, wgGenl(1, attrs...)), "wgrecv 1", "wgrecv 1")
	}
	// get dumps the device and reads n datagrams.
	get := func(n int, attrs ...[]byte) {
		seq++
		add(fmt.Sprintf("nl 1 WG %d %d %s", linux.NLM_F_REQUEST|linux.NLM_F_DUMP, seq, wgGenl(0, attrs...)))
		for i := 0; i < n; i++ {
			add("wgrecv 1")
		}
	}
	// route sends one NETLINK_ROUTE request and reads two datagrams.
	route := func(typ, flags uint16, body string) {
		seq++
		add(fmt.Sprintf("nl 0 %d %d %d %s", typ, flags|linux.NLM_F_REQUEST, seq, body), "recvx 0 0 8192", "recvx 0 0 8192")
	}
	wg0 := wgIfname("wg0")
	linkInfo := nla(linux.IFLA_LINKINFO|linux.NLA_F_NESTED, nlaStr(linux.IFLA_INFO_KIND, "wireguard"))

	add("socket 16 3 0", "bind 0 nl:0:0", "socket 16 3 16", "bind 1 nl:0:0")
	// ip link add wg0 type wireguard, and the link as RTM_GETLINK shows it.
	route(linux.RTM_NEWLINK, linux.NLM_F_CREATE|linux.NLM_F_EXCL|linux.NLM_F_ACK, wgIfinfo(0, 0, 0, nlaStr(linux.IFLA_IFNAME, "wg0"), linkInfo))
	route(linux.RTM_GETLINK, 0, wgIfinfo(3, 0, 0))
	// A second link without a name gets the prefix "wg".
	route(linux.RTM_NEWLINK, linux.NLM_F_CREATE|linux.NLM_F_EXCL|linux.NLM_F_ACK, wgIfinfo(0, 0, 0, linkInfo))

	// A new link is down, listens on port 0, and has no keys.
	get(2, wg0)
	get(2, wgIfindex(3))
	// Selectors: neither, both, an unknown name, an unknown index, and a
	// link of another kind.
	get(1)
	get(1, wg0, wgIfindex(3))
	get(1, wgIfname("nosuch"))
	get(1, wgIfindex(99))
	get(1, wgIfname("lo"))
	get(1, wgIfindex(1))
	// Policies: a short key, a long name, a nested flag on a number, peers
	// without the nested flag, an unknown attribute, a bad flag bit.
	set(wg0, nla(3, wgKeyOf(1)[:31]))
	set(nlaStr(2, "abcdefghijklmnopq"))
	set(wg0, nla(6|linux.NLA_F_NESTED, wgLE16(1)))
	set(wg0, nla(8, nil))
	set(wg0, nla(9, wgLE32(1)))
	set(wg0, nla(5, wgLE32(2)))
	set(wg0, wgPeers(wgPeer(wgPublic(2), nla(3, wgLE32(8)))))
	set(wg0, wgPeers(wgPeer(wgPublic(2)[:16])))
	set(wg0, wgPeers(wgPeer(wgPublic(2), wgAllowedList(nla(linux.NLA_F_NESTED, nla(4, wgLE32(2)))))))
	// A request without a device.
	set(nla(6, wgLE16(51820)))

	// The port, the mark, and the private key.
	set(wg0, nla(6, wgLE16(51820)), nla(7, wgLE32(7)), nla(3, wgKeyOf(1)))
	get(2, wg0)
	// Two peers: one with a preshared key, an IPv4 endpoint, two allowed
	// IPs, and a keepalive; one with an IPv6 endpoint.
	set(wg0, wgPeers(
		wgPeer(wgPublic(2), nla(2, wgKeyOf(9)), nla(4, wgSockaddr4([4]byte{127, 0, 0, 1}, 51821)),
			wgAllowedList(wgAllowed(linux.AF_INET, []byte{10, 9, 0, 0}, 24, -1), wgAllowed(linux.AF_INET6, append([]byte{0xfd}, make([]byte, 15)...), 64, 0)),
			nla(5, wgLE16(25))),
		wgPeer(wgPublic(3), nla(4, wgSockaddr6([16]byte{15: 1}, 51822)), wgAllowedList(wgAllowed(linux.AF_INET, []byte{10, 9, 1, 1}, 32, -1)), nla(10, wgLE32(1))),
	))
	get(2, wg0)
	// Flags: UPDATE_ONLY and REMOVE_ME of an unknown peer do nothing; the
	// key of the device is ignored; protocol version 2 fails.
	set(wg0, wgPeers(wgPeer(wgPublic(4), nla(3, wgLE32(4)), wgAllowedList(wgAllowed(linux.AF_INET, []byte{10, 9, 4, 0}, 24, -1)))))
	set(wg0, wgPeers(wgPeer(wgPublic(4), nla(3, wgLE32(1)))))
	set(wg0, wgPeers(wgPeer(wgPublic(1), wgAllowedList(wgAllowed(linux.AF_INET, []byte{10, 9, 5, 0}, 24, -1)))))
	set(wg0, wgPeers(wgPeer(wgPublic(4), nla(10, wgLE32(2)))))
	get(2, wg0)
	// REPLACE_ALLOWEDIPS, the removal of one allowed IP, the keepalive off,
	// and the removal of a peer.
	set(wg0, wgPeers(
		wgPeer(wgPublic(2), nla(3, wgLE32(2)), wgAllowedList(wgAllowed(linux.AF_INET, []byte{10, 9, 2, 0}, 24, -1), wgAllowed(linux.AF_INET, []byte{10, 9, 3, 0}, 24, -1)), nla(5, wgLE16(0))),
		wgPeer(wgPublic(3), wgAllowedList(wgAllowed(linux.AF_INET, []byte{10, 9, 1, 1}, 32, 1))),
	))
	get(2, wg0)
	// A failure in the middle keeps the changes before it: the first peer
	// stays, and the second stops at its bad entry (a prefix length of 33).
	set(wg0, wgPeers(
		wgPeer(wgPublic(5), wgAllowedList(wgAllowed(linux.AF_INET, []byte{10, 9, 5, 0}, 24, -1))),
		wgPeer(wgPublic(6), nla(4, wgSockaddr4([4]byte{127, 0, 0, 1}, 51823)), wgAllowedList(wgAllowed(linux.AF_INET, []byte{10, 9, 6, 0}, 24, -1), wgAllowed(linux.AF_INET, []byte{10, 9, 7, 0}, 33, -1))),
		wgPeer(wgPublic(7)),
	))
	get(2, wg0)
	// A new private key whose public key is the key of peer 5 removes it.
	set(wg0, nla(3, wgKeyOf(5)))
	get(2, wg0)
	set(wg0, wgPeers(wgPeer(wgPublic(6), nla(3, wgLE32(1)))))

	// Many peers with many allowed IPs need several messages, and a peer
	// continues in the next message with its key only.
	var many [][]byte
	for p := 0; p < 24; p++ {
		var ips [][]byte
		for i := 0; i < 20; i++ {
			ips = append(ips, wgAllowed(linux.AF_INET6, append([]byte{0xfd, byte(p), byte(i)}, make([]byte, 13)...), 48, -1))
		}
		many = append(many, wgPeer(wgPublic(byte(100+p)), wgAllowedList(ips...)))
	}
	set(wg0, wgPeers(many...))
	get(10, wg0)
	// One peer with more allowed IPs than one message holds.
	var big [][]byte
	for i := 0; i < 300; i++ {
		big = append(big, wgAllowed(linux.AF_INET, []byte{10, 20, byte(i >> 8), byte(i)}, 32, -1))
	}
	set(wg0, nla(5, wgLE32(1)), wgPeers(wgPeer(wgPublic(200), wgAllowedList(big...))))
	get(6, wg0)
	set(wg0, nla(5, wgLE32(1)))

	// Link up binds the port: a UDP socket cannot take it. A port change
	// of a link that is up rebinds, and frees the old port.
	route(linux.RTM_NEWLINK, linux.NLM_F_ACK, wgIfinfo(3, linux.IFF_UP, linux.IFF_UP))
	route(linux.RTM_GETLINK, 0, wgIfinfo(3, 0, 0))
	add("socket 2 2 0", "bind 2 in:0.0.0.0:51820", "socket 10 2 0", "bind 3 in6:00000000000000000000000000000000:51820:0")
	set(wg0, nla(6, wgLE16(51830)))
	add("bind 2 in:0.0.0.0:51820", "close 2", "close 3")
	get(2, wg0)
	// A busy port fails for a link that is up and keeps the old port.
	add("socket 2 2 0", "bind 2 in:0.0.0.0:51840")
	set(wg0, nla(6, wgLE16(51840)))
	get(2, wg0)
	// Down frees the port. A link that is down accepts the busy port, and
	// link up fails on it, then succeeds once it is free.
	route(linux.RTM_NEWLINK, linux.NLM_F_ACK, wgIfinfo(3, 0, linux.IFF_UP))
	set(wg0, nla(6, wgLE16(51840)))
	route(linux.RTM_NEWLINK, linux.NLM_F_ACK, wgIfinfo(3, linux.IFF_UP, linux.IFF_UP))
	route(linux.RTM_GETLINK, 0, wgIfinfo(3, 0, 0))
	add("close 2")
	route(linux.RTM_NEWLINK, linux.NLM_F_ACK, wgIfinfo(3, linux.IFF_UP, linux.IFF_UP))
	get(2, wg0)
	// The MTU of the link.
	route(linux.RTM_NEWLINK, linux.NLM_F_ACK, wgIfinfo(3, 0, 0, nla(linux.IFLA_MTU, wgLE32(1280))))
	route(linux.RTM_NEWLINK, linux.NLM_F_ACK, wgIfinfo(3, 0, 0, nla(linux.IFLA_MTU, wgLE32(67))))
	route(linux.RTM_GETLINK, 0, wgIfinfo(3, 0, 0))

	// REPLACE_PEERS and a zero private key leave an empty device.
	set(wg0, nla(5, wgLE32(1)), nla(3, make([]byte, 32)))
	get(2, wg0)
	// The removal of the links; the device is gone.
	route(linux.RTM_DELLINK, linux.NLM_F_ACK, wgIfinfo(3, 0, 0))
	route(linux.RTM_DELLINK, linux.NLM_F_ACK, wgIfinfo(4, 0, 0))
	get(1, wg0)
	add("socket 2 2 0", "bind 2 in:0.0.0.0:51840", "close 2")

	// The fixture creates lo and eth0 with explicit IDs, so the first IDs
	// that the stack hands out collide with them: the first named link
	// above failed with EEXIST. A named link now gets a free ID, and a
	// RTM_DELLINK by name removes it.
	route(linux.RTM_NEWLINK, linux.NLM_F_CREATE|linux.NLM_F_EXCL|linux.NLM_F_ACK, wgIfinfo(0, 0, 0, nlaStr(linux.IFLA_IFNAME, "wgnamed"), linkInfo))
	get(2, wgIfname("wgnamed"))
	set(wgIfname("wgnamed"), nla(3, wgKeyOf(8)), wgPeers(wgPeer(wgPublic(9), wgAllowedList(wgAllowed(linux.AF_INET, []byte{10, 30, 0, 0}, 16, -1)))))
	get(2, wgIfname("wgnamed"))
	route(linux.RTM_DELLINK, linux.NLM_F_ACK, wgIfinfo(0, 0, 0, nlaStr(linux.IFLA_IFNAME, "wgnamed")))
	get(1, wgIfname("wgnamed"))
	return lines
}

// The kernelsave scenario netwg: a guest wireguard link, configured through
// NETLINK_GENERIC and given an address, in the loopback netstack of
// kernel_save_test.go. No peer has a keepalive, so bringing the link up
// sends nothing. The link is down at the save, so its NIC is
// disabled and no packet or timer runs. The restore dumps the device,
// brings the link up, which binds the saved port again, and dumps it.
// Its "wg <op>" lines run wgOp on the socket fixture.
func init() {
	kernelSaveScenarios = append(kernelSaveScenarios, kernelSaveWgScenario())
	kernelSaveNet["netwg"] = true
	kernelSaveHook = kernelSaveWgKeepPeers
	kernelSaveExtraOp = func(f *kernelFixture, sf **sockFixture, line string) bool {
		rest, ok := strings.CutPrefix(line, "wg ")
		if !ok {
			return false
		}
		if rest == "keep" {
			kernelSaveWgKeepPeers(f)
			return true
		}
		s := kernelSaveSockFixture(f, sf)
		s.wgFamily = wgLookupFamily("wireguard").ID()
		s.wgOp(rest)
		return true
	}
}

// kernelSaveWgPeers holds the peers of the scenario's wireguard device.
// wireguard-go sets a finalizer on the inbound queue of each peer, which
// receives on a channel of the bubble, and the save removes the peers. A
// finalizer that runs outside the bubble is fatal, so the peers stay
// reachable.
var kernelSaveWgPeers []unsafe.Pointer

// kernelSaveWgKeepPeers adds the peers of wg0 in f's root network
// namespace to kernelSaveWgPeers. The scripts run it before a save and at
// the end of a restore, and kernelSaveHook after a save (whose resume adds
// peers) and before the save of a restored kernel.
func kernelSaveWgKeepPeers(f *kernelFixture) {
	ns := f.k.RootNetworkNamespace()
	if ns == nil {
		return
	}
	nst, ok := ns.Stack().(*netstack.Stack)
	if !ok {
		return
	}
	ep := nst.Stack.GetLinkEndpointByName("wg0")
	if ep == nil {
		return
	}
	dev := kernelField(reflect.ValueOf(ep).Elem(), "dev")
	keyMap := kernelField(kernelField(dev.Elem(), "peers"), "keyMap")
	for it := keyMap.MapRange(); it.Next(); {
		kernelSaveWgPeers = append(kernelSaveWgPeers, it.Value().UnsafePointer())
	}
}

func kernelSaveWgScenario() kernelSaveCase {
	wg0 := wgIfname("wg0")
	linkInfo := nla(linux.IFLA_LINKINFO|linux.NLA_F_NESTED, nlaStr(linux.IFLA_INFO_KIND, "wireguard"))
	open := []string{"sock socket 16 3 0", "sock bind 0 nl:0:0", "sock socket 16 3 16", "sock bind 1 nl:0:0"}
	route := func(seq int, typ, flags uint16, body string) []string {
		return []string{fmt.Sprintf("sock nl 0 %d %d %d %s", typ, flags|linux.NLM_F_REQUEST, seq, body), "sock recvx 0 0 8192"}
	}
	set := func(seq int, attrs ...[]byte) []string {
		return []string{fmt.Sprintf("wg nl 1 WG %d %d %s", linux.NLM_F_REQUEST|linux.NLM_F_ACK, seq, wgGenl(1, attrs...)), "wg wgrecv 1"}
	}
	get := func(seq int) []string {
		return []string{fmt.Sprintf("wg nl 1 WG %d %d %s", linux.NLM_F_REQUEST|linux.NLM_F_DUMP, seq, wgGenl(0, wg0)), "wg wgrecv 1", "wg wgrecv 1"}
	}
	// RTM_NEWADDR of 10.9.0.1/24 on link 2: struct ifaddrmsg, IFA_LOCAL,
	// and IFA_ADDRESS.
	ifaddr := hex.EncodeToString(cat([]byte{linux.AF_INET, 24, 0, 0}, wgLE32(2), nla(2, []byte{10, 9, 0, 1}), nla(1, []byte{10, 9, 0, 1})))
	var script []string
	script = append(script, open...)
	script = append(script, route(1, linux.RTM_NEWLINK, linux.NLM_F_CREATE|linux.NLM_F_EXCL|linux.NLM_F_ACK, wgIfinfo(0, 0, 0, nlaStr(linux.IFLA_IFNAME, "wg0"), linkInfo))...)
	script = append(script, set(2, wg0, nla(6, wgLE16(51820)), nla(7, wgLE32(7)), nla(3, wgKeyOf(1)), wgPeers(
		wgPeer(wgPublic(2), nla(2, wgKeyOf(9)), nla(4, wgSockaddr4([4]byte{127, 0, 0, 1}, 51821)),
			wgAllowedList(wgAllowed(linux.AF_INET, []byte{10, 9, 0, 0}, 24, -1), wgAllowed(linux.AF_INET6, append([]byte{0xfd}, make([]byte, 15)...), 64, 0))),
		wgPeer(wgPublic(3), nla(4, wgSockaddr6([16]byte{15: 1}, 51822)), wgAllowedList(wgAllowed(linux.AF_INET, []byte{10, 9, 1, 1}, 32, -1))),
	))...)
	script = append(script, route(3, linux.RTM_NEWADDR, linux.NLM_F_CREATE|linux.NLM_F_ACK, ifaddr)...)
	script = append(script, "sock close 0", "sock close 1", "wg keep")
	var restore []string
	restore = append(restore, open...)
	restore = append(restore, get(1)...)
	restore = append(restore, route(2, linux.RTM_GETLINK, 0, wgIfinfo(2, 0, 0))...)
	restore = append(restore, route(3, linux.RTM_NEWLINK, linux.NLM_F_ACK, wgIfinfo(2, linux.IFF_UP, linux.IFF_UP))...)
	restore = append(restore, "sock socket 2 2 0", "sock bind 2 in:0.0.0.0:51820")
	restore = append(restore, get(4)...)
	restore = append(restore, "wg keep")
	if os.Getenv("GVX_KERNELSAVE_PRINT") != "" {
		fmt.Fprintf(os.Stderr, "SCRIPT %q\nRESTORE %q\n", script, restore)
	}
	return kernelSaveCase{"netwg", script, restore}
}
