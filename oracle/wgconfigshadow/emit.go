//go:build ignore

package main

// Emitter of the wgconfig golden step (oracle/golden_wgconfig.go): it runs
// the parts of pkg/sentry/socket/netlink/genetlink/wireguard that need no
// wireguard-go device: the attribute policies (policy.go) and the UAPI text
// and attribute codecs (config.go). Every input is printed, so the C# replay
// (tests/Gvx.Tests/WireguardConfigGoldenTests.cs) needs no random source.
//
//	policy <name> <hex> => err=<errno> attrs=<type:hex,...>
//	ipcget <q> => err=<q>
//	ipcget <q> => priv=<hex> port=<n> fwmark=<n> peers=<n> set=<q>
//	peer <i> pub=<hex> psk=<hex> ep=<s> keep=<n> hs=<n>.<n> rx=<n> tx=<n> ips=<a,b> save=<q>/<q,..> enc=<hex> keyonly=<hex> load=<s>/<a,b>
//	endpoint <hex> => <s> <bool>
//	allowedip <hex> => <prefix> remove=<bool> err=<errno>
//	encallowed <prefix> => <hex>

import (
	"bufio"
	"fmt"
	"hash/fnv"
	"math/rand"
	"net/netip"
	"os"
	"sort"
	"strings"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/nlmsg"
	"z.gfire.dev/gvx/pkg/syserr"
)

func errno(e *syserr.Error) int {
	if e == nil {
		return 0
	}
	return int(e.ToLinux())
}

// attr encodes one attribute with its padding.
func attr(typ uint16, value []byte) []byte {
	n := linux.NetlinkAttrHeaderSize + len(value)
	b := make([]byte, (n+3)&^3)
	hostarch.ByteOrder.PutUint16(b, uint16(n))
	hostarch.ByteOrder.PutUint16(b[2:], typ)
	copy(b[4:], value)
	return b
}

func u16(v uint16) []byte { b := make([]byte, 2); hostarch.ByteOrder.PutUint16(b, v); return b }
func u32(v uint32) []byte { b := make([]byte, 4); hostarch.ByteOrder.PutUint32(b, v); return b }
func u64(v uint64) []byte { b := make([]byte, 8); hostarch.ByteOrder.PutUint64(b, v); return b }

func cat(parts ...[]byte) []byte {
	var b []byte
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

func key(c byte) []byte { return []byte(strings.Repeat(string([]byte{c}), keyLen)) }

func allowedIPAttrs(family uint16, addr []byte, cidr uint8, flags *uint32) []byte {
	b := cat(attr(allowedIPAttrFamily, u16(family)), attr(allowedIPAttrIPAddr, addr), attr(allowedIPAttrCIDR, []byte{cidr}))
	if flags != nil {
		b = append(b, attr(allowedIPAttrFlags, u32(*flags))...)
	}
	return b
}

func fixedPolicyInputs() [][]byte {
	one := uint32(1)
	two := uint32(2)
	ip4 := allowedIPAttrs(linux.AF_INET, []byte{10, 0, 0, 0}, 8, nil)
	ip6 := allowedIPAttrs(linux.AF_INET6, netip.MustParseAddr("fd00::1").AsSlice(), 64, &one)
	peer := cat(attr(peerAttrPublicKey, key(1)), attr(peerAttrFlags, u32(peerFlagReplaceAllowedIP)),
		attr(peerAttrAllowedIPs|linux.NLA_F_NESTED, cat(attr(linux.NLA_F_NESTED, ip4), attr(linux.NLA_F_NESTED, ip6))))
	return [][]byte{
		{},
		attr(deviceAttrIfindex, u32(3)),
		attr(deviceAttrIfname, []byte("wg0\x00")),
		attr(deviceAttrIfname, []byte("wg0")),
		attr(deviceAttrIfname, []byte("0123456789abcdef\x00")),
		attr(deviceAttrIfname, []byte("0123456789abcde\x00")),
		attr(deviceAttrIfname, []byte("ab\x00cd")),
		attr(deviceAttrIfname, nil),
		attr(deviceAttrPrivateKey, key(7)),
		attr(deviceAttrPrivateKey, key(7)[:31]),
		attr(deviceAttrFlags, u32(1)),
		attr(deviceAttrFlags, u32(2)),
		attr(deviceAttrListenPort, u16(51820)),
		attr(deviceAttrListenPort, u32(51820)),
		attr(deviceAttrFwmark|linux.NLA_F_NESTED, u32(1)),
		attr(0, nil),
		attr(9, u32(0)),
		cat(attr(deviceAttrIfindex, u32(3)), attr(deviceAttrIfindex, u32(4))),
		cat(attr(deviceAttrIfindex, u32(3)), []byte{1, 2}),
		cat(attr(deviceAttrIfindex, u32(3)), []byte{8, 0, 1, 0}),
		attr(deviceAttrPeers, peer),
		attr(deviceAttrPeers|linux.NLA_F_NESTED, nil),
		attr(deviceAttrPeers|linux.NLA_F_NESTED, []byte{1, 2}),
		attr(deviceAttrPeers|linux.NLA_F_NESTED, attr(linux.NLA_F_NESTED, nil)),
		attr(deviceAttrPeers|linux.NLA_F_NESTED, attr(linux.NLA_F_NESTED, []byte{1, 2, 3})),
		attr(deviceAttrPeers|linux.NLA_F_NESTED, attr(linux.NLA_F_NESTED, peer)),
		attr(deviceAttrPeers|linux.NLA_F_NESTED, attr(linux.NLA_F_NESTED, cat(peer, attr(peerAttrFlags, u32(8))))),
		attr(deviceAttrPeers|linux.NLA_F_NESTED, attr(linux.NLA_F_NESTED, attr(peerAttrEndpoint, make([]byte, 15)))),
		attr(deviceAttrPeers|linux.NLA_F_NESTED, attr(linux.NLA_F_NESTED, attr(peerAttrAllowedIPs|linux.NLA_F_NESTED,
			attr(linux.NLA_F_NESTED, allowedIPAttrs(linux.AF_INET, []byte{1, 2, 3}, 8, &two))))),
		attr(deviceAttrPeers|linux.NLA_F_NESTED, attr(linux.NLA_F_NESTED, attr(peerAttrAllowedIPs|linux.NLA_F_NESTED,
			attr(linux.NLA_F_NESTED, allowedIPAttrs(linux.AF_INET, []byte{1, 2, 3, 4}, 8, &two))))),
	}
}

// randomAttrs builds a random attribute stream from types and lengths that
// the policies care about.
func randomAttrs(r *rand.Rand, depth int) []byte {
	var b []byte
	for i := r.Intn(4); i >= 0; i-- {
		typ := uint16(r.Intn(11))
		if r.Intn(4) == 0 {
			typ |= linux.NLA_F_NESTED
		}
		var v []byte
		switch r.Intn(6) {
		case 0:
			v = make([]byte, []int{0, 1, 2, 4, 8, 15, 16, 32, 33}[r.Intn(9)])
			r.Read(v)
		case 1:
			v = u32(uint32(r.Intn(8)))
		case 2:
			v = []byte("wg" + strings.Repeat("x", r.Intn(16)) + "\x00")
		case 3:
			if depth < 2 {
				v = attr(linux.NLA_F_NESTED, randomAttrs(r, depth+1))
			}
		default:
			v = make([]byte, keyLen)
			r.Read(v)
		}
		b = append(b, attr(typ, v)...)
	}
	if r.Intn(8) == 0 {
		b = append(b, byte(r.Intn(256)))
	}
	return b
}

func emitPolicy(w *bufio.Writer, name string, p policy, in []byte) {
	attrs, err := parseWithPolicy(nlmsg.AttrsView(in), p)
	var parts []string
	for t, v := range attrs {
		parts = append(parts, fmt.Sprintf("%d:%x", t, []byte(v)))
	}
	sort.Strings(parts)
	fmt.Fprintf(w, "policy %s %x => err=%d attrs=%s\n", name, in, errno(err), strings.Join(parts, ","))
}

var ipcTexts = []string{
	"",
	"private_key=0101010101010101010101010101010101010101010101010101010101010101\nlisten_port=51820\nfwmark=0\n",
	"private_key=0101010101010101010101010101010101010101010101010101010101010101\nlisten_port=51820\nfwmark=7\n" +
		"public_key=0202020202020202020202020202020202020202020202020202020202020202\n" +
		"preshared_key=0303030303030303030303030303030303030303030303030303030303030303\n" +
		"protocol_version=1\nendpoint=192.0.2.1:51820\nlast_handshake_time_sec=1700000000\nlast_handshake_time_nsec=42\n" +
		"tx_bytes=100\nrx_bytes=200\npersistent_keepalive_interval=25\nallowed_ip=10.0.0.0/8\nallowed_ip=fd00::/64\n" +
		"public_key=0404040404040404040404040404040404040404040404040404040404040404\n" +
		"endpoint=[::ffff:198.51.100.7]:1234\nallowed_ip=0.0.0.0/0\n" +
		"public_key=0505050505050505050505050505050505050505050505050505050505050505\n" +
		"endpoint=[2001:db8::1]:443\nprotocol_version=1\n",
	"listen_port=0\nendpoint=1.2.3.4:5\n",
	"garbage\n",
	"private_key=01\n",
	"private_key=0g01010101010101010101010101010101010101010101010101010101010101\n",
	"private_key=0101010101010101010101010101010101010101010101010101010101010101f\n",
	"listen_port=65536\n",
	"listen_port=-1\n",
	"fwmark=4294967296\n",
	"public_key=0202020202020202020202020202020202020202020202020202020202020202\nendpoint=nonsense\n",
	"public_key=0202020202020202020202020202020202020202020202020202020202020202\nallowed_ip=10.0.0.0/33\n",
	"public_key=0202020202020202020202020202020202020202020202020202020202020202\npersistent_keepalive_interval=70000\n",
	"public_key=0202020202020202020202020202020202020202020202020202020202020202\nlast_handshake_time_sec=x\n",
	"public_key=0202020202020202020202020202020202020202020202020202020202020202\nrx_bytes=18446744073709551616\n",
	"public_key=0202020202020202020202020202020202020202020202020202020202020202\nunknown_key=1\nallowed_ip=192.168.1.1/32\n",
	"public_key=zz\n",
	"\n\npublic_key=0202020202020202020202020202020202020202020202020202020202020202\n\n",
}

func ips(p []netip.Prefix) string {
	s := make([]string, len(p))
	for i, x := range p {
		s[i] = x.String()
	}
	return strings.Join(s, ",")
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	policies := []struct {
		name string
		p    policy
	}{{"get", getDevicePolicy}, {"set", setDevicePolicy}, {"peer", peerPolicy}, {"allowedip", allowedIPPolicy}}
	for _, pol := range policies {
		for _, in := range fixedPolicyInputs() {
			emitPolicy(w, pol.name, pol.p, in)
		}
		h := fnv.New64a()
		h.Write([]byte("wgconfig/" + pol.name))
		r := rand.New(rand.NewSource(int64(h.Sum64())))
		for i := 0; i < 200; i++ {
			emitPolicy(w, pol.name, pol.p, randomAttrs(r, 0))
		}
	}
	for _, text := range ipcTexts {
		d, err := parseIpcGet(text)
		if err != nil {
			fmt.Fprintf(w, "ipcget %q => err=%q\n", text, err.Error())
			continue
		}
		fmt.Fprintf(w, "ipcget %q => priv=%x port=%d fwmark=%d peers=%d set=%q\n", text, d.privateKey, d.listenPort, d.fwmark, len(d.peers), formatIpcSet(d))
		for i := range d.peers {
			p := &d.peers[i]
			enc := encodePeer(p)
			ko := encodeKeyOnlyPeer(p)
			se, sa := p.saveEndpoint(), p.saveAllowedIPs()
			var l peerInfo
			l.loadEndpoint(nil, se)
			l.loadAllowedIPs(nil, sa)
			fmt.Fprintf(w, "peer %d pub=%x psk=%x ep=%s keep=%d hs=%d.%d rx=%d tx=%d ips=%s save=%q/%q enc=%x keyonly=%x load=%s/%s\n",
				i, p.publicKey, p.presharedKey, p.endpoint, p.keepalive, p.handshakeSec, p.handshakeNsec, p.rxBytes, p.txBytes,
				ips(p.allowedIPs), se, strings.Join(sa, ","), []byte(enc), []byte(ko), l.endpoint, ips(l.allowedIPs))
		}
	}
	fmt.Fprintf(w, "formatnil => %q\n", formatIpcSet(nil))
	endpoints := [][]byte{
		nil, {2}, encodeEndpoint(netip.MustParseAddrPort("192.0.2.1:51820")),
		encodeEndpoint(netip.MustParseAddrPort("[2001:db8::1]:443")),
		encodeEndpoint(netip.MustParseAddrPort("[::ffff:10.0.0.1]:80")),
		encodeEndpoint(netip.MustParseAddrPort("192.0.2.1:51820"))[:15],
		append(encodeEndpoint(netip.MustParseAddrPort("192.0.2.1:51820")), 0),
		append(u16(linux.AF_INET6), make([]byte, 14)...),
		append(u16(linux.AF_UNIX), make([]byte, 14)...),
	}
	for _, e := range endpoints {
		s, ok := endpointText(nlmsg.BytesView(e))
		fmt.Fprintf(w, "endpoint %x => %s %t\n", e, s, ok)
	}
	one, two := uint32(1), uint32(2)
	allowed := [][]byte{
		allowedIPAttrs(linux.AF_INET, []byte{10, 1, 2, 3}, 8, nil),
		allowedIPAttrs(linux.AF_INET, []byte{10, 1, 2, 3}, 33, nil),
		allowedIPAttrs(linux.AF_INET, []byte{10, 1, 2, 3, 4}, 8, nil),
		allowedIPAttrs(linux.AF_INET6, netip.MustParseAddr("fd00::1").AsSlice(), 128, &one),
		allowedIPAttrs(linux.AF_INET6, netip.MustParseAddr("fd00::1").AsSlice(), 129, &one),
		allowedIPAttrs(linux.AF_INET6, []byte{10, 1, 2, 3}, 8, &two),
		allowedIPAttrs(linux.AF_UNIX, []byte{10, 1, 2, 3}, 8, nil),
		cat(attr(allowedIPAttrFamily, u16(linux.AF_INET)), attr(allowedIPAttrCIDR, []byte{8})),
	}
	for _, a := range allowed {
		attrs, perr := parseWithPolicy(nlmsg.AttrsView(a), allowedIPPolicy)
		if perr != nil {
			fmt.Fprintf(w, "allowedip %x => policy err=%d\n", a, errno(perr))
			continue
		}
		pfx, remove, derr := decodeAllowedIP(attrs)
		fmt.Fprintf(w, "allowedip %x => %s remove=%t err=%d\n", a, pfx, remove, errno(derr))
	}
	for _, s := range []string{"10.0.0.0/8", "10.1.2.3/32", "fd00::/64", "::ffff:1.2.3.4/128", "0.0.0.0/0"} {
		fmt.Fprintf(w, "encallowed %s => %x\n", s, encodeAllowedIP(netip.MustParsePrefix(s)))
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
