package kernelgolden

import (
	"encoding/hex"
	"fmt"
	"os"

	"z.gfire.dev/gvx/pkg/abi/linux"
)

// The kernelsave scenario netneigh: a veth pair in the loopback netstack of
// kernel_save_test.go, both links up, with 10.8.0.1/24 on veth0 and
// 10.8.0.2 to .5 on veth1. A UDP socket bound to veth0 sends to the
// addresses of veth1, so veth0 resolves them with ARP instead of looping
// the packets back, and a UDP socket bound to port 9 receives them. When the kernel saves, veth0's neighbor cache holds
// dynamic entries in each state: Stale (.2, Reachable 46 s earlier),
// Delay (.5, Stale until a datagram just before the save), Probe (.4,
// whose address veth1 dropped before the probes), Reachable (.3), and
// Incomplete (.9, which nothing owns) with two
// datagrams waiting for the resolution; veth1's cache holds veth0's
// address. The script sleeps for distinct numbers of nanoseconds between
// operations, so no two timers fire at the same instant; they are multiples
// of 100, the tick of the port's wall clock, which stamps received packets. The restore dumps
// the neighbors, adds .9 to veth1, which resolves the Incomplete entry so
// its waiting datagrams go out, and dumps them again as the restarted
// timers run.
func init() {
	kernelSaveScenarios = append(kernelSaveScenarios, kernelSaveNeighScenario())
	kernelSaveNet["netneigh"] = true
}

// neighRoute is a NETLINK_ROUTE request on fd 0 and the read of its ack.
func neighRoute(seq int, typ, flags uint16, body string) []string {
	return []string{fmt.Sprintf("sock nl 0 %d %d %d %s", typ, flags|linux.NLM_F_REQUEST, seq, body), "sock recvx 0 0 8192"}
}

// neighIfaddr is a struct ifaddrmsg with IFA_LOCAL and IFA_ADDRESS of an
// IPv4 /24 address on a link.
func neighIfaddr(link uint32, ip [4]byte) string {
	return hex.EncodeToString(cat([]byte{linux.AF_INET, 24, 0, 0}, wgLE32(link), nla(2, ip[:]), nla(1, ip[:])))
}

// neighVethSetup returns the script lines that make the veth pair, add
// 10.8.0.1/24 to veth0 (ifindex 2) and the given last bytes of 10.8.0.0/24
// to veth1 (ifindex 3), and bring both links up, and the next request
// sequence number. fd 0 is the NETLINK_ROUTE socket.
func neighVethSetup(peer ...byte) ([]string, int) {
	return neighVethSetupNet([3]byte{10, 8, 0}, peer...)
}

// neighVethSetupNet is neighVethSetup on the network net.0/24.
func neighVethSetupNet(net [3]byte, peer ...byte) ([]string, int) {
	peerInfo := cat(make([]byte, 16), nlaStr(linux.IFLA_IFNAME, "veth1"))
	linkInfo := nla(linux.IFLA_LINKINFO|linux.NLA_F_NESTED, cat(
		nlaStr(linux.IFLA_INFO_KIND, "veth"),
		nla(linux.IFLA_INFO_DATA|linux.NLA_F_NESTED, nla(linux.VETH_INFO_PEER|linux.NLA_F_NESTED, peerInfo))))
	var s []string
	seq := 1
	route := func(typ, flags uint16, body string) {
		s = append(s, neighRoute(seq, typ, flags, body)...)
		seq++
	}
	s = append(s, "sock socket 16 3 0", "sock bind 0 nl:0:0")
	route(linux.RTM_NEWLINK, linux.NLM_F_CREATE|linux.NLM_F_EXCL|linux.NLM_F_ACK, wgIfinfo(0, 0, 0, nlaStr(linux.IFLA_IFNAME, "veth0"), linkInfo))
	route(linux.RTM_NEWADDR, linux.NLM_F_CREATE|linux.NLM_F_ACK, neighIfaddr(2, [4]byte{net[0], net[1], net[2], 1}))
	for _, p := range peer {
		route(linux.RTM_NEWADDR, linux.NLM_F_CREATE|linux.NLM_F_ACK, neighIfaddr(3, [4]byte{net[0], net[1], net[2], p}))
	}
	route(linux.RTM_NEWLINK, linux.NLM_F_ACK, wgIfinfo(2, linux.IFF_UP, linux.IFF_UP))
	route(linux.RTM_NEWLINK, linux.NLM_F_ACK, wgIfinfo(3, linux.IFF_UP, linux.IFF_UP))
	return s, seq
}

// neighDump is an RTM_GETNEIGH dump of the IPv4 neighbors on fd 0.
func neighDump(seq int) []string {
	return []string{fmt.Sprintf("sock nl 0 %d %d %d %s", linux.RTM_GETNEIGH, linux.NLM_F_REQUEST|linux.NLM_F_DUMP, seq, vethNdmsg(linux.AF_INET, 0, 0)),
		"sock recvx 0 0 8192", "sock recvx 0 0 8192", "sock recvx 0 0 8192"}
}

func kernelSaveNeighScenario() kernelSaveCase {
	script, seq := neighVethSetup(2, 3, 4, 5)
	// fd 1: a UDP socket bound to veth0 (SO_BINDTODEVICE); fd 2: a UDP
	// socket bound to port 9, which receives the datagrams.
	send := func(last byte) string {
		return fmt.Sprintf("sock send 1 0 6e6569676820%02x in:10.8.0.%d:9", last, last)
	}
	script = append(script,
		"sock socket 2 2 0",
		"sock setopt 1 1 25 "+hex.EncodeToString([]byte("veth0\x00")),
		"sock socket 2 2 0",
		"sock bind 2 in:0.0.0.0:9",
		// Router solicitations end after three, at most 9 s after the links
		// go up.
		"sleep 10000000100",
		send(2),
		"sleep 1100",
		send(4),
		"sleep 1300",
		send(5),
		// Reachable entries go stale within 45 s.
		"sleep 46000000300",
		send(4),
		"sleep 1500",
	)
	script = append(script, neighRoute(seq, linux.RTM_DELADDR, linux.NLM_F_ACK, neighIfaddr(3, [4]byte{10, 8, 0, 4}))...)
	script = append(script,
		// Delay lasts 5 s; Probe sends one probe a second, three in all.
		"sleep 5500000700",
		send(3),
		"sleep 1900",
		send(9),
		"sleep 2100",
		send(9),
		"sleep 2300",
		send(5),
		"sleep 2500",
		// The netlink socket closes before the save; the restore opens a
		// new one at fd 0.
		"sock close 0",
	)
	restore := []string{"sock socket 16 3 0", "sock bind 0 nl:0:0"}
	restore = append(restore, neighDump(1)...)
	restore = append(restore, "sleep 2700")
	restore = append(restore, neighRoute(2, linux.RTM_NEWADDR, linux.NLM_F_CREATE|linux.NLM_F_ACK, neighIfaddr(3, [4]byte{10, 8, 0, 9}))...)
	restore = append(restore, "sleep 1500001700")
	restore = append(restore, neighDump(3)...)
	restore = append(restore, "sleep 2500001900")
	restore = append(restore, neighDump(4)...)
	restore = append(restore, "sleep 3000002100")
	restore = append(restore, neighDump(5)...)
	for range 9 {
		restore = append(restore, "sock recv 2 0 64")
	}
	if os.Getenv("GVX_KERNELSAVE_PRINT") != "" {
		fmt.Fprintf(os.Stderr, "SCRIPT %q\nRESTORE %q\n", script, restore)
	}
	return kernelSaveCase{"netneigh", script, restore}
}
