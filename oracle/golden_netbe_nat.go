package main

// Golden data for the NAT data path of pkg/netbackend (nat_forwarder.go,
// nat_bandwidth_packets.go, udp_sessions.go, and the NAT half of
// dns_relay.go). Each scenario builds a real NATForwarder with NewNATStack
// and drives it from the guest stack through gonet: TCP connects, data in
// both directions, half-closes, UDP flows with replies, ICMP echo, DNS
// queries over UDP and TCP, IsolateLAN and policy changes, and a quiesce.
//
// The DialContext hook stands for the host network. It records every dial
// and either fails with a scripted errno (by target port) or connects to a
// loopback "internet" the driver owns: a TCP listener, a UDP socket, and a
// DNS server pair for the upstream resolvers 192.0.2.53:53 and
// 192.0.2.54:53. The driver answers each upstream DNS query with a drawn
// action and prints the query with its random transaction ID zeroed.
//
// Determinism: every operation waits for its effect (a guest connect
// result, the bytes or the EOF on the other end, the guest's DNS reply). The
// pipe between the stacks is synchronous, so a UDP dial and an ICMP echo
// reply happen before the guest's send returns. A DNS exchange prints every
// upstream query the relay dialed for before the guest's reply, even when a
// stalled server helper reports the query after the relay gave up on it.
// The upstream timeout is 10 s, so a loaded host cannot turn an answer the
// driver gives into a relay timeout; only a "drop" waits for it, and two
// drops fit in the guest's 30 s reply wait. Inputs are drawn from a
// seeded source and printed. tests/Gvx.Tests/NetbackendNatGoldenTests.cs
// replays the lines.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"z.gfire.dev/gvx/pkg/gvx/tuning"
	"z.gfire.dev/gvx/pkg/netbackend"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/checksum"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/transport/icmp"
	"z.gfire.dev/gvx/pkg/waiter"
)

func init() { registerGolden("netbe_nat", goldenNetbeNat) }

// The scripted failures of the dial hook, by target port.
var natDialErrnos = map[uint16]syscall.Errno{81: syscall.ECONNREFUSED, 82: syscall.EHOSTUNREACH, 83: syscall.ENETUNREACH}

const natGenericFailPort = 84

var (
	natTCPTargets  = []string{"93.184.216.34", "10.0.2.2", "192.168.1.10", "10.0.2.15", "127.0.0.1", "169.254.1.1", "198.51.100.7", "10.0.2.3"}
	natTCPPorts    = []uint16{80, 80, 443, 81, 82, 83, 84, 7777}
	natUDPTargets  = []string{"93.184.216.34", "10.0.2.2", "192.168.1.10", "198.51.100.7", "10.0.2.15"}
	natUDPPorts    = []uint16{53, 123, 9999}
	natPingTargets = []string{"93.184.216.34", "10.0.2.2", "192.168.1.10", "10.0.2.3", "169.254.1.1", "198.51.100.7"}
	natDNSNames    = []string{"localhost.", "LocalHost.", "gvx.", "host.docker.internal.", "gateway.docker.internal.", "example.com.", "www.example.org.", "localhost.localdomain."}
	natDNSTypes    = []uint16{1, 28, 16, 1, 1}
	natDNSActions  = []string{"answer", "answer", "servfail", "refused", "truncate", "drop", "badid", "nxdomain"}
	natPolicyCIDRs = []string{"93.184.216.0/24", "198.51.100.0/24", "10.0.2.3/32", "127.0.0.1/32", "192.0.2.0/24", "0.0.0.0/0"}
	natPolicyProto = []string{"", "tcp", "udp", "icmp"}
	natPolicyPorts = []string{"", "80", "53", "1-100"}
)

// natInternet is the loopback host network behind the dial hook.
type natInternet struct {
	tcp    net.Listener
	udp    *net.UDPConn
	dnsUDP *net.UDPConn
	dnsTCP net.Listener

	mu    sync.Mutex
	dials []string
	// dnsDials counts the dials of the upstream DNS servers.
	dnsDials int
}

func (in *natInternet) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	in.mu.Lock()
	in.dials = append(in.dials, "dial "+network+" "+addr)
	in.mu.Unlock()
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, err
	}
	if errno, ok := natDialErrnos[ap.Port()]; ok {
		return nil, &net.OpError{Op: "dial", Net: network, Err: os.NewSyscallError("connect", errno)}
	}
	if ap.Port() == natGenericFailPort {
		return nil, errors.New("scripted dial failure")
	}
	var d net.Dialer
	switch {
	case ap.Port() == 53 && strings.HasPrefix(ap.Addr().String(), "192.0.2."):
		in.mu.Lock()
		in.dnsDials++
		in.mu.Unlock()
		if network == "tcp" {
			return d.DialContext(ctx, "tcp", in.dnsTCP.Addr().String())
		}
		return d.DialContext(ctx, "udp", in.dnsUDP.LocalAddr().String())
	case network == "tcp":
		return d.DialContext(ctx, "tcp", in.tcp.Addr().String())
	default:
		return d.DialContext(ctx, "udp", in.udp.LocalAddr().String())
	}
}

// lookup is the LookupHost hook: example.com has three addresses,
// www.example.org does not exist, and other names fail, so the relay
// forwards them upstream.
func (in *natInternet) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	in.mu.Lock()
	in.dials = append(in.dials, "lookup "+host)
	in.mu.Unlock()
	switch host {
	case "example.com":
		return []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("::ffff:198.51.100.7")}, nil
	case "www.example.org":
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return nil, errors.New("scripted lookup failure")
}

func (in *natInternet) dnsDialCount() int {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.dnsDials
}

func (in *natInternet) takeDials() []string {
	in.mu.Lock()
	defer in.mu.Unlock()
	d := in.dials
	in.dials = nil
	return d
}

func natPattern(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*13) ^ seed
	}
	return b
}

// natDNSQuery builds a query with one question. A name of "!garbage" gives
// a short malformed message; "!noq" gives a header without a question.
func natDNSQuery(id uint16, name string, qtype uint16, rd bool) []byte {
	switch name {
	case "!garbage":
		return []byte{byte(id >> 8), byte(id), 1}
	case "!noq":
		h := make([]byte, 12)
		binary.BigEndian.PutUint16(h, id)
		return h
	}
	h := make([]byte, 12)
	binary.BigEndian.PutUint16(h, id)
	if rd {
		h[2] = 1
	}
	binary.BigEndian.PutUint16(h[4:], 1)
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		h = append(h, byte(len(label)))
		h = append(h, label...)
	}
	h = append(h, 0)
	h = binary.BigEndian.AppendUint16(h, qtype)
	return binary.BigEndian.AppendUint16(h, 1)
}

// natDNSAnswer answers query q with action. It copies the ID and question.
func natDNSAnswer(q []byte, action string) []byte {
	if len(q) < 12 {
		return nil
	}
	// The question ends after the name's zero byte and four bytes.
	end := 12
	for end < len(q) && q[end] != 0 {
		end += int(q[end]) + 1
	}
	end += 5
	if end > len(q) {
		end = len(q)
	}
	r := append([]byte(nil), q[:end]...)
	r[2] |= 0x80
	r[3] = 0x80
	switch action {
	case "servfail":
		r[3] |= 2
	case "refused":
		r[3] |= 5
	case "nxdomain":
		r[3] |= 3
	case "truncate":
		r[2] |= 2
	case "badid":
		r[0] ^= 0xff
	case "answer":
		binary.BigEndian.PutUint16(r[6:], 1)
		r = append(r, 0xc0, 12)
		r = binary.BigEndian.AppendUint16(r, binary.BigEndian.Uint16(q[end-4:]))
		r = append(r, 0, 1, 0, 0, 0, 30)
		if binary.BigEndian.Uint16(q[end-4:]) == 28 {
			r = append(r, 0, 16, 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7)
		} else {
			r = append(r, 0, 4, 1, 2, 3, 4)
		}
	}
	return r
}

func natZeroID(q []byte) string {
	c := append([]byte(nil), q...)
	if len(c) >= 2 {
		c[0], c[1] = 0, 0
	}
	return hex.EncodeToString(c)
}

type natTCPPair struct {
	guest *gonet.TCPConn
	host  net.Conn
	// guestShut and hostShut record half-closes; data no longer flows from that side.
	guestShut, hostShut bool
	// flow is the policy flow of the relay; dead marks a relay that a policy
	// change revoked, whose later I/O results would depend on timing.
	flow netbackend.NATPolicyFlow
	dead bool
}

func natRandomPolicy(r *rand.Rand) netbackend.NATPolicyConfig {
	cfg := netbackend.NATPolicyConfig{
		Egress:  netbackend.NATPolicyDirectionConfig{Default: netbePick(r, []string{"allow", "deny"})},
		Ingress: netbackend.NATPolicyDirectionConfig{Default: "allow"},
	}
	for range 1 + r.IntN(3) {
		rule := netbackend.NATPolicyRule{Action: netbePick(r, []string{"allow", "deny"}), CIDR: netbePick(r, natPolicyCIDRs)}
		rule.Protocol = netbePick(r, natPolicyProto)
		if rule.Protocol == "tcp" || rule.Protocol == "udp" {
			rule.Ports = netbePick(r, natPolicyPorts)
		}
		cfg.Egress.Rules = append(cfg.Egress.Rules, rule)
	}
	return cfg
}

// natSilentDrop reports whether the NAT completes a guest SYN to dst:port
// without an answer: the policy denies the flow, or the target is the
// control listener.
func natSilentDrop(nf *netbackend.NATForwarder, policy *netbackend.NATPolicy, dst string, port uint16) bool {
	if dst == "10.0.2.15" || dst == "127.0.0.1" {
		return false
	}
	flow := netbackend.NATPolicyFlow{Direction: netbackend.NATPolicyEgress, Protocol: 6, Guest: netip.MustParseAddr("10.0.2.15"), Remote: netip.MustParseAddr(dst), Port: port, PortKnown: true}
	if dst == "10.0.2.3" && port == 53 {
		return !policy.Allows(flow)
	}
	_, err := nf.ResolveOutboundTarget(netip.MustParseAddr(dst), port)
	if err != nil {
		return err.Error() == "netbackend: NAT denies outbound target"
	}
	if dst == "10.0.2.2" {
		flow.RemoteAlias = netip.MustParseAddr("127.0.0.1")
	}
	return !policy.Allows(flow)
}

// natDNSFlow is the policy flow of a guest query to the virtual resolver.
func natDNSFlow(viaTCP bool) netbackend.NATPolicyFlow {
	proto := uint8(17)
	if viaTCP {
		proto = 6
	}
	return netbackend.NATPolicyFlow{Direction: netbackend.NATPolicyEgress, Protocol: proto, Guest: netip.MustParseAddr("10.0.2.15"), Remote: netip.MustParseAddr("10.0.2.3"), Port: 53, PortKnown: true}
}

func goldenNetbeNat(dir string) error {
	return createText(filepath.Join(dir, "nat.txt"), func(w *bufio.Writer) {
		// Configuration checks.
		for _, c := range []struct {
			name string
			cfg  netbackend.NATConfig
		}{
			{"bw+interceptor", netbackend.NATConfig{Bandwidth: netbackend.NewBandwidthShaper(netbackend.BandwidthRates{TXBPS: 1000}), StreamInterceptor: func(context.Context, string, net.Conn, net.Conn) error { return nil }}},
			{"bw+lookup", netbackend.NATConfig{Bandwidth: netbackend.NewBandwidthShaper(netbackend.BandwidthRates{TXBPS: 1000}), LookupHost: func(context.Context, string) ([]netip.Addr, error) { return nil, nil }}},
			{"policy+lookup", netbackend.NATConfig{Policy: netbackend.NewNATPolicy(nil, netip.AddrPort{}), LookupHost: func(context.Context, string) ([]netip.Addr, error) { return nil, nil }}},
			{"policy+interceptor", netbackend.NATConfig{Policy: netbackend.NewNATPolicy(nil, netip.AddrPort{}), StreamInterceptor: func(context.Context, string, net.Conn, net.Conn) error { return nil }}},
		} {
			_, _, err := netbackend.NewNATStack(c.cfg)
			fmt.Fprintf(w, "config %s -> %s\n", c.name, netbeErr(err))
		}

		r := rand.New(rand.NewPCG(29, 31))
		for scenario := range 14 {
			goldenNatScenario(w, r, scenario, false)
		}
		// Scenarios with a LookupHost hook, which excludes a policy.
		for scenario := 14; scenario < 18; scenario++ {
			goldenNatScenario(w, r, scenario, true)
		}
	})
}

func goldenNatScenario(w *bufio.Writer, r *rand.Rand, scenario int, lookup bool) {
	in := &natInternet{}
	var err error
	if in.tcp, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
		panic(err)
	}
	if in.dnsTCP, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
		panic(err)
	}
	udpc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		panic(err)
	}
	in.udp = udpc
	dnsc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		panic(err)
	}
	in.dnsUDP = dnsc
	defer in.tcp.Close()
	defer in.dnsTCP.Close()
	defer in.udp.Close()
	defer in.dnsUDP.Close()

	isolate := r.IntN(3) == 0
	control := netbePick(r, []string{"", "127.0.0.1:7777"})
	sessions := netbePick(r, []string{"", "2"})
	var policyJSON string
	var policy *netbackend.NATPolicy
	var controlAP netip.AddrPort
	if control != "" {
		controlAP = netip.MustParseAddrPort(control)
	}
	if !lookup && r.IntN(3) == 0 {
		pc := natRandomPolicy(r)
		policyJSON = netbeJSON(pc)
		compiled, err := netbackend.CompileNATPolicy(&pc)
		if err != nil {
			panic(err)
		}
		policy = netbackend.NewNATPolicy(compiled, controlAP)
	}
	t, _ := tuning.Values{}.Set("net.dns.upstream_timeout", "10s")
	if sessions != "" {
		t, _ = t.Set("net.nat.udp_sessions", sessions)
	}
	fmt.Fprintf(w, "scenario %d isolate=%t control=%q sessions=%q policy=%s\n", scenario, isolate, control, sessions, policyJSON)
	cfg := netbackend.NATConfig{
		IsolateLAN:     isolate,
		DialContext:    in.dial,
		DNSServers:     []string{"192.0.2.53:53", "192.0.2.54:53"},
		Tuning:         t,
		ControlTCPAddr: controlAP,
		Policy:         policy,
	}
	if lookup {
		fmt.Fprintf(w, "lookup hook\n")
		cfg.LookupHost = in.lookup
	}
	s, nf, err := netbackend.NewNATStack(cfg)
	if err != nil {
		panic(err)
	}
	fmt.Fprintf(w, "resolv %q\n", nf.GuestResolvConf())

	// The upstream DNS servers run on their own goroutines and report each
	// query; the driver picks the action.
	type upstreamQuery struct {
		proto string
		q     []byte
		reply func([]byte)
	}
	upstream := make(chan upstreamQuery)
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := in.dnsUDP.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			upstream <- upstreamQuery{"udp", q, func(b []byte) { _, _ = in.dnsUDP.WriteToUDPAddrPort(b, from) }}
		}
	}()
	go func() {
		for {
			c, err := in.dnsTCP.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var l [2]byte
				if _, err := io.ReadFull(c, l[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				done := make(chan struct{})
				upstream <- upstreamQuery{"tcp", q, func(b []byte) {
					if b != nil {
						_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...))
					}
					close(done)
				}}
				<-done
			}()
		}
	}()

	printDials := func() {
		d := in.takeDials()
		for _, l := range d {
			fmt.Fprintln(w, l)
		}
	}

	var pairs []*natTCPPair
	var lastUDP *gonet.UDPConn

	// dnsExchange runs one guest DNS exchange. send writes the query; read
	// returns the guest's reply. It answers upstream queries until the guest
	// gets its reply.
	dnsExchange := func(send func() error, read func() ([]byte, error)) {
		// recorded counts the upstream dials whose queries are printed.
		recorded := in.dnsDialCount()
		if err := send(); err != nil {
			fmt.Fprintf(w, "send -> %s\n", netbeErr(err))
			return
		}
		type result struct {
			b   []byte
			err error
		}
		got := make(chan result, 1)
		go func() {
			b, err := read()
			got <- result{b, err}
		}()
		answer := func(uq upstreamQuery) {
			recorded++
			action := netbePick(r, natDNSActions)
			printDials()
			fmt.Fprintf(w, "upstream %s %s -> %s\n", uq.proto, natZeroID(uq.q), action)
			switch action {
			case "drop":
				uq.reply(nil)
			case "badid":
				uq.reply(natDNSAnswer(uq.q, "badid"))
				if uq.proto == "udp" {
					// The relay drops the mismatched answer and waits for this one.
					uq.reply(natDNSAnswer(uq.q, "answer"))
				}
			default:
				uq.reply(natDNSAnswer(uq.q, action))
			}
		}
		for {
			select {
			case uq := <-upstream:
				answer(uq)
			case res := <-got:
				// Each upstream dial carries one query. A server helper can
				// report its query after the reply, if the relay timed out
				// first; record the query before the reply all the same.
				for recorded < in.dnsDialCount() {
					select {
					case uq := <-upstream:
						answer(uq)
					case <-time.After(30 * time.Second):
						w.Flush()
						panic(fmt.Sprintf("netbe_nat: the relay dialed an upstream DNS server, but no query arrived: recorded=%d dials=%d %q", recorded, in.dnsDialCount(), in.takeDials()))
					}
				}
				printDials()
				if res.err != nil {
					fmt.Fprintf(w, "reply none\n")
				} else {
					fmt.Fprintf(w, "reply %s\n", hex.EncodeToString(res.b))
				}
				return
			}
		}
	}

	ping := func(dst string, ident uint16) {
		var wq waiter.Queue
		ep, terr := s.NewEndpoint(icmp.ProtocolNumber4, ipv4.ProtocolNumber, &wq)
		if terr != nil {
			panic(terr.String())
		}
		echo := make([]byte, header.ICMPv4MinimumSize+4)
		ih := header.ICMPv4(echo)
		ih.SetType(header.ICMPv4Echo)
		ih.SetIdent(ident)
		ih.SetSequence(7)
		copy(echo[header.ICMPv4MinimumSize:], "ping")
		ih.SetChecksum(0)
		ih.SetChecksum(^checksum.Checksum(echo, 0))
		ap := netip.MustParseAddr(dst)
		_, terr = ep.Write(bytes.NewReader(echo), tcpip.WriteOptions{To: &tcpip.FullAddress{Addr: tcpip.AddrFrom4(ap.As4())}})
		var out bytes.Buffer
		res, rerr := ep.Read(&out, tcpip.ReadOptions{NeedRemoteAddr: true})
		ep.Close()
		switch {
		case terr != nil:
			fmt.Fprintf(w, "ping send %s\n", terr)
		case rerr != nil:
			fmt.Fprintf(w, "ping none %s\n", rerr)
		default:
			fmt.Fprintf(w, "ping reply from %s %s\n", res.RemoteAddr.Addr, hex.EncodeToString(out.Bytes()[header.ICMPv4MinimumSize:]))
		}
	}

	for op := 0; op < 30; op++ {
		switch c := r.IntN(100); {
		case c < 20:
			dst := netbePick(r, natTCPTargets)
			port := netbePick(r, natTCPPorts)
			if dst == "10.0.2.3" {
				port = 53
			}
			fmt.Fprintf(w, "tcp %s:%d\n", dst, port)
			ap := netip.MustParseAddrPort(fmt.Sprintf("%s:%d", dst, port))
			// A connect that the NAT drops silently (a policy denial or the
			// control listener) can only time out. Give it one second and
			// every other connect thirty, so a loaded host cannot turn a
			// slow answer into a timeout.
			wait := 30 * time.Second
			if natSilentDrop(nf, policy, dst, port) {
				wait = time.Second
			}
			ctx, cancel := context.WithTimeout(context.Background(), wait)
			gc, err := gonet.DialContextTCP(ctx, s, tcpip.FullAddress{Addr: tcpip.AddrFrom4(ap.Addr().As4()), Port: port}, ipv4.ProtocolNumber)
			cancel()
			printDials()
			switch {
			case errors.Is(err, context.DeadlineExceeded):
				fmt.Fprintf(w, "connect timeout\n")
			case err != nil:
				fmt.Fprintf(w, "connect %s\n", netbeErr(err))
			case dst == "10.0.2.3":
				fmt.Fprintf(w, "connect dns\n")
				_ = gc.Close()
			default:
				_ = in.tcp.(*net.TCPListener).SetDeadline(time.Now().Add(30 * time.Second))
				hc, err := in.tcp.Accept()
				if err != nil {
					panic(err)
				}
				flow := netbackend.NATPolicyFlow{Direction: netbackend.NATPolicyEgress, Protocol: 6, Guest: netip.MustParseAddr("10.0.2.15"), Remote: ap.Addr(), Port: port, PortKnown: true}
				if dst == "10.0.2.2" {
					flow.RemoteAlias = netip.MustParseAddr("127.0.0.1")
				}
				pairs = append(pairs, &natTCPPair{guest: gc, host: hc, flow: flow})
				fmt.Fprintf(w, "connect ok %d\n", len(pairs)-1)
			}
		case c < 32 && len(pairs) > 0:
			i := r.IntN(len(pairs))
			n := netbePick(r, []int{1, 100, 3000, 70000})
			seed := byte(r.IntN(256))
			toHost := r.IntN(2) == 0
			p := pairs[i]
			if p.dead {
				fmt.Fprintf(w, "data %d %d %d tohost=%t -> revoked\n", i, n, seed, toHost)
				break
			}
			if (toHost && p.guestShut) || (!toHost && p.hostShut) {
				fmt.Fprintf(w, "data %d %d %d tohost=%t -> shut\n", i, n, seed, toHost)
				break
			}
			data := natPattern(n, seed)
			got := make([]byte, n)
			var werr, rerr error
			var wg sync.WaitGroup
			wg.Add(1)
			if toHost {
				go func() { defer wg.Done(); _, werr = p.guest.Write(data) }()
				_ = p.host.SetReadDeadline(time.Now().Add(30 * time.Second))
				_, rerr = io.ReadFull(p.host, got)
			} else {
				go func() { defer wg.Done(); _, werr = p.host.Write(data) }()
				_ = p.guest.SetReadDeadline(time.Now().Add(30 * time.Second))
				_, rerr = io.ReadFull(p.guest, got)
			}
			wg.Wait()
			fmt.Fprintf(w, "data %d %d %d tohost=%t -> write=%s read=%s match=%t\n", i, n, seed, toHost, netbeErr(werr), netbeErr(rerr), bytes.Equal(got, data))
		case c < 38 && len(pairs) > 0:
			i := r.IntN(len(pairs))
			fromGuest := r.IntN(2) == 0
			p := pairs[i]
			var one [1]byte
			var rerr error
			if p.dead {
				fmt.Fprintf(w, "shut %d -> revoked\n", i)
				break
			}
			if fromGuest {
				werr := p.guest.CloseWrite()
				p.guestShut = true
				_ = p.host.SetReadDeadline(time.Now().Add(30 * time.Second))
				_, rerr = p.host.Read(one[:])
				fmt.Fprintf(w, "shut %d guest -> %s eof=%t\n", i, netbeErr(werr), rerr == io.EOF)
			} else {
				werr := p.host.(*net.TCPConn).CloseWrite()
				p.hostShut = true
				_ = p.guest.SetReadDeadline(time.Now().Add(30 * time.Second))
				_, rerr = p.guest.Read(one[:])
				fmt.Fprintf(w, "shut %d host -> %s eof=%t\n", i, netbeErr(werr), rerr == io.EOF)
			}
		case c < 55:
			dst := netbePick(r, natUDPTargets)
			port := netbePick(r, natUDPPorts)
			n := netbePick(r, []int{0, 5, 512, 1400})
			seed := byte(r.IntN(256))
			reply := r.IntN(2) == 0
			fmt.Fprintf(w, "udp %s:%d %d %d reply=%t\n", dst, port, n, seed, reply)
			uc, err := gonet.DialUDP(s, nil, nil, ipv4.ProtocolNumber)
			if err != nil {
				panic(err)
			}
			ap := netip.MustParseAddrPort(fmt.Sprintf("%s:%d", dst, port))
			_, werr := uc.WriteTo(natPattern(n, seed), net.UDPAddrFromAddrPort(ap))
			d := in.takeDials()
			for _, l := range d {
				fmt.Fprintln(w, l)
			}
			fmt.Fprintf(w, "send %s\n", netbeErr(werr))
			if len(d) == 0 {
				_ = uc.Close()
				break
			}
			buf := make([]byte, 65535)
			_ = in.udp.SetReadDeadline(time.Now().Add(30 * time.Second))
			m, from, err := in.udp.ReadFromUDPAddrPort(buf)
			if err != nil {
				panic(err)
			}
			fmt.Fprintf(w, "host got %s\n", hex.EncodeToString(buf[:m]))
			if lastUDP != nil {
				_ = lastUDP.Close()
			}
			lastUDP = uc
			if reply {
				rp := natPattern(n/2+1, seed+1)
				if _, err := in.udp.WriteToUDPAddrPort(rp, from); err != nil {
					panic(err)
				}
				_ = uc.SetReadDeadline(time.Now().Add(30 * time.Second))
				k, src, err := uc.ReadFrom(buf)
				if err != nil {
					panic(err)
				}
				fmt.Fprintf(w, "guest got %s from %s\n", hex.EncodeToString(buf[:k]), src)
			}
		case c < 68:
			dst := netbePick(r, natPingTargets)
			ident := uint16(r.IntN(65536))
			fmt.Fprintf(w, "ping %s %d\n", dst, ident)
			ping(dst, ident)
		case c < 82:			viaTCP := r.IntN(3) == 0
			name := netbePick(r, append(natDNSNames, "!garbage", "!noq"))
			qtype := netbePick(r, natDNSTypes)
			id := uint16(r.IntN(65536))
			rd := r.IntN(2) == 0
			q := natDNSQuery(id, name, qtype, rd)
			fmt.Fprintf(w, "dns tcp=%t %s\n", viaTCP, hex.EncodeToString(q))
			// A query that gets no reply can only time out; others get 30 s.
			replyWait := 30 * time.Second
			if len(q) < 12 || !policy.Allows(natDNSFlow(viaTCP)) {
				replyWait = 2 * time.Second
			}
			if viaTCP {
				cwait := 30 * time.Second
				if natSilentDrop(nf, policy, "10.0.2.3", 53) {
					cwait = time.Second
				}
				ctx, cancel := context.WithTimeout(context.Background(), cwait)
				gc, err := gonet.DialContextTCP(ctx, s, tcpip.FullAddress{Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 3}), Port: 53}, ipv4.ProtocolNumber)
				cancel()
				if err != nil {
					printDials()
					fmt.Fprintf(w, "connect %s\n", netbeErr(err))
					break
				}
				dnsExchange(func() error {
					_, err := gc.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...))
					return err
				}, func() ([]byte, error) {
					_ = gc.SetReadDeadline(time.Now().Add(replyWait))
					var l [2]byte
					if _, err := io.ReadFull(gc, l[:]); err != nil {
						return nil, err
					}
					b := make([]byte, binary.BigEndian.Uint16(l[:]))
					_, err := io.ReadFull(gc, b)
					return b, err
				})
				_ = gc.Close()
				break
			}
			uc, err := gonet.DialUDP(s, nil, &tcpip.FullAddress{Addr: tcpip.AddrFrom4([4]byte{10, 0, 2, 3}), Port: 53}, ipv4.ProtocolNumber)
			if err != nil {
				panic(err)
			}
			dnsExchange(func() error {
				_, err := uc.Write(q)
				return err
			}, func() ([]byte, error) {
				_ = uc.SetReadDeadline(time.Now().Add(replyWait))
				b := make([]byte, 65535)
				n, err := uc.Read(b)
				return b[:n], err
			})
			_ = uc.Close()
		case c < 86:
			v := r.IntN(2) == 0
			nf.SetIsolateLAN(v)
			fmt.Fprintf(w, "isolate %t -> %t\n", v, nf.IsolateLAN())
		case c < 90 && policy != nil:
			pc := natRandomPolicy(r)
			compiled, err := netbackend.CompileNATPolicy(&pc)
			if err != nil {
				panic(err)
			}
			fmt.Fprintf(w, "policy %s -> %s\n", netbeJSON(pc), netbeErr(policy.Replace(compiled)))
			// The relay of a denied flow closes on its own goroutine. Wait for
			// the host side to see it, so later operations do not race it.
			for i, p := range pairs {
				if p.dead || policy.Allows(p.flow) {
					continue
				}
				_ = p.host.SetReadDeadline(time.Now().Add(30 * time.Second))
				n, _ := p.host.Read(make([]byte, 1))
				p.dead = true
				fmt.Fprintf(w, "revoked %d n=%d\n", i, n)
			}
		case c < 94:
			// While quiesced, both ends of eth0 drop every packet.
			dst := netbePick(r, natPingTargets)
			fmt.Fprintf(w, "quiesce %s\n", dst)
			nf.QuiesceForSave()
			ping(dst, 1)
			fmt.Fprintf(w, "resume %s\n", netbeErr(nf.ResumeAfterSave()))
			ping(dst, 2)
		default:
			target := netbePick(r, []string{"93.184.216.34", "10.0.2.2", "10.0.2.15", "127.0.0.1", "192.168.1.10", "::ffff:8.8.8.8", "0.0.0.0"})
			port := netbePick(r, []uint16{80, 7777, 0})
			res, err := nf.ResolveOutboundTarget(netip.MustParseAddr(target), port)
			fmt.Fprintf(w, "resolve %s %d -> %q %s\n", target, port, res, netbeErr(err))
		}
	}
	for _, p := range pairs {
		_ = p.guest.Close()
		_ = p.host.Close()
	}
	if lastUDP != nil {
		_ = lastUDP.Close()
	}
	fmt.Fprintf(w, "close %s\n", netbeErr(nf.Close()))
	s.Close()
	fmt.Fprintf(w, "end %d\n", scenario)
}
