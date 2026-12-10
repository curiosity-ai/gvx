package kernelgolden

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"

	"z.gfire.dev/gvx/pkg/abi/linux"
)

// The kernelsave scenario netveth: a veth pair in the loopback netstack of
// kernel_save_test.go, with an IPv4 address on each end and two static
// neighbor entries on veth0, which live in the NIC's ARP link address
// resolver. Both links are down at the save, so no packet, timer, or
// multicast membership runs. The restore dumps the neighbors, brings both
// links up, and dumps them again.
func init() {
	kernelSaveScenarios = append(kernelSaveScenarios, kernelSaveVethScenario())
	kernelSaveNet["netveth"] = true
}

// vethNdmsg is a struct ndmsg with attributes, as hex.
func vethNdmsg(family uint8, ifindex int32, state uint16, attrs ...[]byte) string {
	b := make([]byte, 12)
	b[0] = family
	binary.LittleEndian.PutUint32(b[4:], uint32(ifindex))
	binary.LittleEndian.PutUint16(b[8:], state)
	return hex.EncodeToString(cat(b, cat(attrs...)))
}

func kernelSaveVethScenario() kernelSaveCase {
	const nudPermanent = 0x80
	route := func(seq int, typ, flags uint16, body string) []string {
		return []string{fmt.Sprintf("sock nl 0 %d %d %d %s", typ, flags|linux.NLM_F_REQUEST, seq, body), "sock recvx 0 0 8192"}
	}
	// RTM_NEWLINK of veth0 with its peer veth1: IFLA_LINKINFO with the kind
	// and IFLA_INFO_DATA, whose VETH_INFO_PEER holds an ifinfomsg and the
	// peer's IFLA_IFNAME.
	peerInfo := cat(make([]byte, 16), nlaStr(linux.IFLA_IFNAME, "veth1"))
	linkInfo := nla(linux.IFLA_LINKINFO|linux.NLA_F_NESTED, cat(
		nlaStr(linux.IFLA_INFO_KIND, "veth"),
		nla(linux.IFLA_INFO_DATA|linux.NLA_F_NESTED, nla(linux.VETH_INFO_PEER|linux.NLA_F_NESTED, peerInfo))))
	// RTM_NEWADDR of an IPv4 address on a link: struct ifaddrmsg, IFA_LOCAL,
	// and IFA_ADDRESS.
	ifaddr := func(link uint32, ip [4]byte) string {
		return hex.EncodeToString(cat([]byte{linux.AF_INET, 24, 0, 0}, wgLE32(link), nla(2, ip[:]), nla(1, ip[:])))
	}
	neigh := func(ip [4]byte, mac []byte) string {
		return vethNdmsg(linux.AF_INET, 2, nudPermanent, nla(1, ip[:]), nla(2, mac))
	}
	var script []string
	script = append(script, "sock socket 16 3 0", "sock bind 0 nl:0:0")
	script = append(script, route(1, linux.RTM_NEWLINK, linux.NLM_F_CREATE|linux.NLM_F_EXCL|linux.NLM_F_ACK, wgIfinfo(0, 0, 0, nlaStr(linux.IFLA_IFNAME, "veth0"), linkInfo))...)
	script = append(script, route(2, linux.RTM_NEWADDR, linux.NLM_F_CREATE|linux.NLM_F_ACK, ifaddr(2, [4]byte{10, 8, 0, 1}))...)
	script = append(script, route(3, linux.RTM_NEWADDR, linux.NLM_F_CREATE|linux.NLM_F_ACK, ifaddr(3, [4]byte{10, 8, 0, 2}))...)
	script = append(script, route(4, linux.RTM_NEWNEIGH, linux.NLM_F_CREATE|linux.NLM_F_ACK, neigh([4]byte{10, 8, 0, 2}, []byte{2, 0, 0, 0, 0, 2}))...)
	script = append(script, route(5, linux.RTM_NEWNEIGH, linux.NLM_F_CREATE|linux.NLM_F_ACK, neigh([4]byte{10, 8, 0, 9}, []byte{2, 0, 0, 0, 0, 9}))...)
	script = append(script, "sock close 0")
	dump := func(seq int) []string {
		return []string{fmt.Sprintf("sock nl 0 %d %d %d %s", linux.RTM_GETNEIGH, linux.NLM_F_REQUEST|linux.NLM_F_DUMP, seq, vethNdmsg(linux.AF_INET, 0, 0)),
			"sock recvx 0 0 8192", "sock recvx 0 0 8192"}
	}
	var restore []string
	restore = append(restore, "sock socket 16 3 0", "sock bind 0 nl:0:0")
	restore = append(restore, dump(1)...)
	restore = append(restore, route(2, linux.RTM_NEWLINK, linux.NLM_F_ACK, wgIfinfo(2, linux.IFF_UP, linux.IFF_UP))...)
	restore = append(restore, route(3, linux.RTM_NEWLINK, linux.NLM_F_ACK, wgIfinfo(3, linux.IFF_UP, linux.IFF_UP))...)
	restore = append(restore, dump(4)...)
	if os.Getenv("GVX_KERNELSAVE_PRINT") != "" {
		fmt.Fprintf(os.Stderr, "SCRIPT %q\nRESTORE %q\n", script, restore)
	}
	return kernelSaveCase{"netveth", script, restore}
}
