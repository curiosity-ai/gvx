package kernelgolden

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/tcpip/checksum"
	"z.gfire.dev/gvx/pkg/tcpip/network/arp"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
)

// The kernelsave scenarios netmcast and netrs: a veth pair in the loopback
// netstack of kernel_save_test.go, saved while multicast and router
// solicitation timers of the endpoints of the preserved NICs run. Their
// stacks enable IGMP, MLD, router solicitation, and the handling of router
// advertisements, which runsc's options leave off. (Router advertisements
// add NDP routes and prefixes only through an NDP dispatcher, which no
// Sentry stack has.) Stack.Restore restarts the timers of each NIC and
// network endpoint in map order, and some draw from the stack's random
// source, among them the router solicitation of the loopback NIC that the
// restore creates, so the scenarios leave no saved timer whose restart
// draws: their restored deadlines stay the same from run to run. The
// scripts sleep for
// distinct multiples of 100 ns, so no two timers fire at the same instant.
// The restored stacks draw IPv4 header IDs from the global random source of
// zeros, which never gives a nonzero one, so no time passes after a
// restore, and no IGMP report goes out: the restores dump the IPv6 routes.
//
// netmcast: 10.9.0.1/24 on veth0 and 10.9.0.2/24 on veth1, both up; once
// router solicitation ends, a UDP socket joins 239.1.2.3 on veth0, and an
// IGMPv1 query from an IPPROTO_RAW socket on veth1 puts both links in
// IGMPv1 compatibility mode, with their router present timers (400 s), and
// delays a report of 239.1.2.3, whose job has fired by the save.
//
// netrs: the same pair with only veth0 up, saved while veth0 solicits
// routers. The restarted solicitation draws, but its delay is not saved.
func init() {
	kernelSaveScenarios = append(kernelSaveScenarios, kernelSaveMcastScenario(), kernelSaveRSScenario())
	for _, name := range []string{"netmcast", "netrs"} {
		kernelSaveNet[name] = true
		kernelSaveOnesRNG[name] = true
		kernelSaveNetProtos[name] = mcastProtos()
	}
}

// mcastProtos returns the network protocols of the scenarios' stacks.
func mcastProtos() []stack.NetworkProtocolFactory {
	return []stack.NetworkProtocolFactory{
		ipv4.NewProtocolWithOptions(ipv4.Options{IGMP: ipv4.IGMPOptions{Enabled: true}}),
		ipv6.NewProtocolWithOptions(ipv6.Options{
			MLD: ipv6.MLDOptions{Enabled: true},
			NDPConfigs: ipv6.NDPConfigurations{
				MaxRtrSolicitations:     3,
				RtrSolicitationInterval: 4 * time.Second,
				MaxRtrSolicitationDelay: time.Second,
				HandleRAs:               ipv6.HandlingRAsEnabledWhenForwardingDisabled,
				DiscoverDefaultRouters:  true,
				DiscoverOnLinkPrefixes:  true,
			},
		}),
		arp.NewProtocol,
	}
}

// mcastIGMPv1Query is an IPv4 packet from 10.9.0.2 to 224.0.0.1 with a
// TTL of 1, the router alert option, and a nonzero ID, which holds an IGMPv1
// membership query.
func mcastIGMPv1Query() string {
	q := []byte{0x11, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(q[2:], ^checksum.Checksum(q, 0))
	h := make([]byte, 24)
	h[0] = 0x46
	binary.BigEndian.PutUint16(h[2:], uint16(24+len(q)))
	binary.BigEndian.PutUint16(h[4:], 0x1234)
	h[8] = 1
	h[9] = 2
	copy(h[12:], []byte{10, 9, 0, 2})
	copy(h[16:], []byte{224, 0, 0, 1})
	copy(h[20:], []byte{0x94, 4, 0, 0})
	binary.BigEndian.PutUint16(h[10:], ^checksum.Checksum(h, 0))
	return hex.EncodeToString(cat(h, q))
}

// mcastRouteDump is an RTM_GETROUTE dump of the IPv6 routes on fd 0.
func mcastRouteDump(seq int) []string {
	rtmsg := make([]byte, 12)
	rtmsg[0] = linux.AF_INET6
	return []string{fmt.Sprintf("sock nl 0 %d %d %d %s", linux.RTM_GETROUTE, linux.NLM_F_REQUEST|linux.NLM_F_DUMP, seq, hex.EncodeToString(rtmsg)),
		"sock recvx 0 0 8192", "sock recvx 0 0 8192", "sock recvx 0 0 8192"}
}

// mcastRestore is the restore script of the scenarios.
func mcastRestore() []string {
	restore := []string{"sock socket 16 3 0", "sock bind 0 nl:0:0"}
	return append(restore, mcastRouteDump(1)...)
}

func kernelSaveMcastScenario() kernelSaveCase {
	script, _ := neighVethSetupNet([3]byte{10, 9, 0}, 2)
	le32 := func(v uint32) string { return hex.EncodeToString(wgLE32(v)) }
	script = append(script,
		// Router solicitations end after three, at most 9 s after the links
		// go up.
		"sleep 10000000100",
		// fd 1: a UDP socket that joins 239.1.2.3 on veth0 (struct
		// ip_mreqn).
		"sock socket 2 2 0",
		"sock setopt 1 0 35 ef010203"+"0a090001"+le32(2),
		"sleep 1300",
		// fd 2: an IPPROTO_RAW socket bound to veth1 that sends an IGMPv1
		// query to 224.0.0.1.
		"sock socket 2 3 255",
		"sock setopt 2 1 25 "+hex.EncodeToString([]byte("veth1\x00")),
		"sock send 2 0 "+mcastIGMPv1Query()+" in:224.0.0.1:0",
		// The report of 239.1.2.3 that the query delays goes out within
		// 10 s.
		"sleep 10000001500",
		"sock close 0",
	)
	restore := mcastRestore()
	if os.Getenv("GVX_KERNELSAVE_PRINT") != "" {
		fmt.Fprintf(os.Stderr, "SCRIPT %q\nRESTORE %q\n", script, restore)
	}
	return kernelSaveCase{"netmcast", script, restore}
}

func kernelSaveRSScenario() kernelSaveCase {
	script, seq := neighVethSetupNet([3]byte{10, 10, 0}, 2)
	// veth1 goes down again, so only veth0 solicits routers.
	script = append(script, neighRoute(seq, linux.RTM_NEWLINK, linux.NLM_F_ACK, wgIfinfo(3, 0, linux.IFF_UP))...)
	script = append(script,
		// The first solicitation goes out within 1 s, the next 4 s later.
		"sleep 1500000100",
		"sock close 0",
	)
	restore := mcastRestore()
	if os.Getenv("GVX_KERNELSAVE_PRINT") != "" {
		fmt.Fprintf(os.Stderr, "SCRIPT %q\nRESTORE %q\n", script, restore)
	}
	return kernelSaveCase{"netrs", script, restore}
}
