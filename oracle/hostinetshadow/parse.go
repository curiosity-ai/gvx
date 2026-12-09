//go:build ignore

package main

// Parsers of the hostinet shadow build (oracle/golden_hostinet.go), written
// to parse.txt next to sockopt.txt: readTCPBufferSizeFile and
// readPortRangeFile on fixture files, Stack.Statistics over fixture
// /proc/net/dev and /proc/net/snmp files, extractRoutes over random netlink
// dumps, and parseUnixControlMessages over random control messages, whose
// results print as marshal.Marshal gives them to the guest. Random
// inputs are printed, so the C# replay needs no random source.

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	unix "z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/marshal"
	"z.gfire.dev/gvx/pkg/sentry/inet"
)

func emitParse(dir string) {
	f, err := os.Create(filepath.Join(dir, "parse.txt"))
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	tmp, err := os.MkdirTemp("", "hostinet_parse_")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(tmp)
	file := filepath.Join(tmp, "f")
	norm := func(s string) string { return strings.ReplaceAll(s, file, "FILE") }

	// tcp_rmem and tcp_wmem.
	for _, c := range []string{
		"4096\t87380\t6291456\n", "4096 16384 4194304", "1 2", "1 2 3 4", "a b c", " 1\t2 3 ", "",
		"-1 2 3\n", "2147483648 1 1", "1 2 3\n\n", "1,2,3", "0x10 2 3", "+5 -6 7\n",
	} {
		if err := os.WriteFile(file, []byte(c), 0o644); err != nil {
			panic(err)
		}
		v, err := readTCPBufferSizeFile(file)
		if err != nil {
			fmt.Fprintf(w, "tcpbuf %x err %s\n", c, norm(err.Error()))
		} else {
			fmt.Fprintf(w, "tcpbuf %x ok %d %d %d\n", c, v.Min, v.Default, v.Max)
		}
	}

	// ip_local_port_range.
	for _, c := range []string{
		"32768\t60999\n", "1024 65535", "1 2 3", "5", "60000 1000", "a 1", "1 70000", " 10  10 ", "-1 5",
	} {
		if err := os.WriteFile(file, []byte(c), 0o644); err != nil {
			panic(err)
		}
		v, err := readPortRangeFile(file)
		if err != nil {
			fmt.Fprintf(w, "ports %x err %s\n", c, norm(err.Error()))
		} else {
			fmt.Fprintf(w, "ports %x ok %d %d\n", c, v[0], v[1])
		}
	}
	if _, err := readPortRangeFile(filepath.Join(tmp, "missing")); err != nil {
		fmt.Fprintf(w, "ports missing err %s\n", strings.ReplaceAll(err.Error(), tmp, "DIR"))
	}

	// Statistics over fixture files.
	netDev := "Inter-|   Receive                                                |  Transmit\n" +
		" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
		"    lo:  123456     789    0    0    0     0          0         0   123456     789    0    0    0     0       0          0\n" +
		"  eth0: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16\n" +
		"  bad0: 1 2 3\n" +
		"  neg0: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 -16\n" +
		"  big0: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 18446744073709551616\n"
	snmp := "Ip: Forwarding DefaultTTL InReceives InHdrErrors InAddrErrors ForwDatagrams InUnknownProtos InDiscards InDelivers OutRequests OutDiscards OutNoRoutes ReasmTimeout ReasmReqds ReasmOKs ReasmFails FragOKs FragFails FragCreates\n" +
		"Ip: 2 64 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17\n" +
		"Icmp: InMsgs InErrors\n" +
		"Icmp: 1 2 3\n" +
		"Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts InCsumErrors\n" +
		"Tcp: 1 200 120000 -1 5 6 7 8 9 10 11 12 13 14 15\n" +
		"Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti\n" +
		"Udp: 1 2 3 4 5 6 7 x\n" +
		"UdpLite: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti\n" +
		"UdpLite: 0 0 0 0 0 0 0 0\n"
	devPath := filepath.Join(tmp, "dev")
	snmpPath := filepath.Join(tmp, "snmp")
	if err := os.WriteFile(devPath, []byte(netDev), 0o644); err != nil {
		panic(err)
	}
	if err := os.WriteFile(snmpPath, []byte(snmp), 0o644); err != nil {
		panic(err)
	}
	fmt.Fprintf(w, "statfile dev %x\n", netDev)
	fmt.Fprintf(w, "statfile snmp %x\n", snmp)
	devF, err := os.Open(devPath)
	if err != nil {
		panic(err)
	}
	snmpF, err := os.Open(snmpPath)
	if err != nil {
		panic(err)
	}
	s := NewStack()
	s.SetHostConfig(devF, snmpF, [2]uint16{1, 2})
	stat := func(kind, arg string, v any) {
		err := s.Statistics(v, arg)
		if err != nil {
			fmt.Fprintf(w, "stat %s %s err %s\n", kind, arg, err.Error())
			return
		}
		fmt.Fprintf(w, "stat %s %s ok %v\n", kind, arg, toSlice(v))
	}
	for _, arg := range []string{"lo", "eth0", "bad0", "neg0", "big0", "none", "lo:"} {
		stat("dev", arg, &inet.StatDev{})
	}
	stat("ip", "Ip", &inet.StatSNMPIP{})
	stat("icmp", "Icmp", &inet.StatSNMPICMP{})
	stat("tcp", "Tcp", &inet.StatSNMPTCP{})
	stat("udp", "Udp", &inet.StatSNMPUDP{})
	stat("udplite", "UdpLite", &inet.StatSNMPUDPLite{})
	stat("ip", "Missing", &inet.StatSNMPIP{})
	s.Destroy()

	rng := rand.New(rand.NewSource(0x686f7374))
	// extractRoutes over random dumps.
	for i := 0; i < 60; i++ {
		b := randRouteDump(rng, i)
		line := fmt.Sprintf("routes %x", b)
		msgs, err := syscall.ParseNetlinkMessage(b)
		if err != nil {
			fmt.Fprintf(w, "%s perr %s\n", line, err.Error())
			continue
		}
		routes, err := extractRoutes(msgs)
		if err != nil {
			fmt.Fprintf(w, "%s err %s\n", line, err.Error())
			continue
		}
		fmt.Fprintf(w, "%s ok %d\n", line, len(routes))
		for _, r := range routes {
			fmt.Fprintf(w, "route %d %d %d %d %d %d %d %d %#x dst=%x src=%x gw=%x oif=%d\n", r.Family, r.DstLen, r.SrcLen, r.TOS, r.Table,
				r.Protocol, r.Scope, r.Type, r.Flags, r.DstAddr, r.SrcAddr, r.GatewayAddr, r.OutputInterface)
		}
	}

	// parseUnixControlMessages over random control messages.
	for i := 0; i < 80; i++ {
		b := randCmsgs(rng, i)
		cms, err := unix.ParseSocketControlMessage(b)
		if err != nil {
			fmt.Fprintf(w, "cmsg %x err %d\n", b, int(err.(unix.Errno)))
			continue
		}
		c := parseUnixControlMessages(cms).IP
		out := []string{}
		if c.HasTimestamp {
			out = append(out, fmt.Sprintf("ts=%d", c.Timestamp.UnixNano()))
		}
		if c.HasInq {
			out = append(out, fmt.Sprintf("inq=%d", c.Inq))
		}
		if c.HasTOS {
			out = append(out, fmt.Sprintf("tos=%d", c.TOS))
		}
		if c.HasTTL {
			out = append(out, fmt.Sprintf("ttl=%d", c.TTL))
		}
		if c.HasHopLimit {
			out = append(out, fmt.Sprintf("hop=%d", c.HopLimit))
		}
		if c.HasTClass {
			out = append(out, fmt.Sprintf("tclass=%d", c.TClass))
		}
		if c.HasIPPacketInfo {
			out = append(out, fmt.Sprintf("pktinfo=%x", marshal.Marshal(&c.PacketInfo)))
		}
		if c.HasIPv6PacketInfo {
			out = append(out, fmt.Sprintf("pktinfo6=%x", marshal.Marshal(&c.IPv6PacketInfo)))
		}
		if c.OriginalDstAddress != nil {
			out = append(out, fmt.Sprintf("origdst=%x", marshal.Marshal(c.OriginalDstAddress)))
		}
		if c.SockErr != nil {
			out = append(out, fmt.Sprintf("sockerr=%x", marshal.Marshal(c.SockErr)))
		}
		fmt.Fprintf(w, "cmsg %x ok %s\n", b, strings.Join(out, " "))
	}

	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}

func randBytes(rng *rand.Rand, n int) []byte {
	b := make([]byte, n)
	rng.Read(b)
	return b
}

func nlAlign(n int) int { return (n + 3) &^ 3 }

// randRouteDump builds netlink messages: mostly well-formed RTM_NEWROUTE
// messages with a mix of attributes, plus other types and broken lengths.
func randRouteDump(rng *rand.Rand, i int) []byte {
	var out []byte
	n := 1 + rng.Intn(3)
	for m := 0; m < n; m++ {
		typ := uint16(linux.RTM_NEWROUTE)
		switch rng.Intn(6) {
		case 0:
			typ = linux.RTM_NEWLINK
		case 1:
			typ = linux.NLMSG_DONE
		}
		var body []byte
		if typ == linux.RTM_NEWROUTE || rng.Intn(2) == 0 {
			body = append(body, randBytes(rng, 12)...)
			na := rng.Intn(5)
			for a := 0; a < na; a++ {
				at := []uint16{unix.RTA_DST, unix.RTA_SRC, unix.RTA_GATEWAY, unix.RTA_OIF, unix.RTA_PRIORITY}[rng.Intn(5)]
				vl := []int{4, 16, 4, 3}[rng.Intn(4)]
				if at == unix.RTA_OIF && rng.Intn(4) != 0 {
					vl = 4
				}
				hdr := make([]byte, 4)
				binary.LittleEndian.PutUint16(hdr, uint16(4+vl))
				binary.LittleEndian.PutUint16(hdr[2:], at)
				attr := append(hdr, randBytes(rng, vl)...)
				for len(attr) < nlAlign(len(attr)) {
					attr = append(attr, 0)
				}
				body = append(body, attr...)
			}
		}
		h := make([]byte, 16)
		l := 16 + len(body)
		if i%13 == 7 && m == n-1 {
			// A length past the end of the buffer.
			l += 64
		}
		if i%17 == 9 && m == 0 {
			// A length below the header size.
			l = 8
		}
		binary.LittleEndian.PutUint32(h, uint32(l))
		binary.LittleEndian.PutUint16(h[4:], typ)
		binary.LittleEndian.PutUint32(h[8:], 1)
		out = append(out, h...)
		out = append(out, body...)
	}
	return out
}

// randCmsgs builds control messages of the types parseUnixControlMessages
// knows, with the data sizes the host sends, plus unknown types and broken
// headers.
func randCmsgs(rng *rand.Rand, i int) []byte {
	type kind struct {
		level, typ int32
		size       int
	}
	kinds := []kind{
		{linux.SOL_SOCKET, linux.SO_TIMESTAMP, linux.SizeOfTimeval},
		{linux.SOL_IP, linux.IP_TOS, 1},
		{linux.SOL_IP, linux.IP_TTL, 4},
		{linux.SOL_IP, linux.IP_PKTINFO, linux.SizeOfControlMessageIPPacketInfo},
		{linux.SOL_IP, linux.IP_RECVORIGDSTADDR, linux.SockAddrInetSize},
		{linux.SOL_IP, unix.IP_RECVERR, (&linux.SockErrCMsgIPv4{}).SizeBytes()},
		{linux.SOL_IPV6, linux.IPV6_TCLASS, 4},
		{linux.SOL_IPV6, linux.IPV6_PKTINFO, linux.SizeOfControlMessageIPv6PacketInfo},
		{linux.SOL_IPV6, linux.IPV6_HOPLIMIT, 4},
		{linux.SOL_IPV6, linux.IPV6_RECVORIGDSTADDR, linux.SockAddrInet6Size},
		{linux.SOL_IPV6, unix.IPV6_RECVERR, (&linux.SockErrCMsgIPv6{}).SizeBytes()},
		{linux.SOL_TCP, linux.TCP_INQ, 4},
		{linux.SOL_SOCKET, 99, 5},
		{77, 1, 3},
	}
	var out []byte
	n := rng.Intn(4)
	for m := 0; m < n; m++ {
		k := kinds[rng.Intn(len(kinds))]
		data := randBytes(rng, k.size)
		if k.typ == linux.SO_TIMESTAMP {
			// A realistic time: seconds and microseconds in range.
			binary.LittleEndian.PutUint64(data, uint64(rng.Int63n(1<<34)))
			binary.LittleEndian.PutUint64(data[8:], uint64(rng.Int63n(1000000)))
		}
		h := make([]byte, 16)
		l := 16 + k.size
		if i%11 == 5 && m == n-1 {
			l += 40
		}
		if i%19 == 3 && m == 0 {
			l = 12
		}
		binary.LittleEndian.PutUint64(h, uint64(l))
		binary.LittleEndian.PutUint32(h[8:], uint32(k.level))
		binary.LittleEndian.PutUint32(h[12:], uint32(k.typ))
		msg := append(h, data...)
		for len(msg)%8 != 0 && m != n-1 {
			msg = append(msg, 0)
		}
		out = append(out, msg...)
	}
	return out
}
