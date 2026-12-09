package main

// Golden data for the port forwarding half of pkg/netbackend
// (port_forwarder.go, dynamic_forwarder.go, dynamic_control.go). Each
// scenario binds static rules with PreBind (TCP, UDP, a host Unix socket,
// a guest Unix socket through a dialer hook, and a loopback guest target),
// starts the forwarder on a NAT guest stack, and drives it: guest listeners
// come and go, host clients connect over TCP, Unix sockets, and UDP, the
// control socket adds and removes rules, a quiesce holds a client, and, in
// half the scenarios, auto-publish follows the guest's listeners.
//
// Host ports: static rules bind port 0, so their ports print as "*".
// Control-socket and auto-publish rules bind through hooks that listen on a
// random loopback port but report the requested one, so those print as
// requested. Unix socket paths print with the scenario directory as $D.
//
// Determinism: a host client's outcome is either an accept by one guest
// listener or the close at the end of the guest dial window; the driver
// waits for one of them. Auto-publish runs on a 20 ms poll; after each
// change to the guest listeners the driver opens a new sentinel listener on
// a higher port and waits for its publish event. It prints the events up to
// that one sorted, since the split of a change across polls varies.
// tests/Gvx.Tests/NetbackendFwdGoldenTests.cs replays the lines.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"z.gfire.dev/gvx/pkg/gvx/tuning"
	"z.gfire.dev/gvx/pkg/netbackend"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
)

func init() { registerGolden("netbe_fwd", goldenNetbeFwd) }

// fwdFakeListener reports the requested port while listening on a random one.
type fwdFakeListener struct {
	net.Listener
	port int
}

func (l fwdFakeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: l.port} }

// fwdFakeUDP reports the requested port while bound to a random one.
type fwdFakeUDP struct {
	*net.UDPConn
	port int
}

type fwdWorld struct {
	w   *bufio.Writer
	dir string

	mu        sync.Mutex
	actual    map[int]int // reported port -> bound port
	fakePorts map[int]bool
	binds     []string
	bindFail  map[int]bool

}

// hooks returns listen functions that report each bind to record.
func (fw *fwdWorld) hooks(record func(string)) (func(string, string) (net.Listener, error), func(string, string) (net.PacketConn, error)) {
	return func(network, addr string) (net.Listener, error) {
			record("bind " + network + " " + addr)
			return fw.listenTCP(network, addr)
		}, func(network, addr string) (net.PacketConn, error) {
			record("bind " + network + " " + addr)
			return fw.listenUDP(network, addr)
		}
}

func (fw *fwdWorld) listenTCP(network, addr string) (net.Listener, error) {
	host, ps, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(ps)
	fw.mu.Lock()
	fail := fw.bindFail[port]
	fw.mu.Unlock()
	if fail {
		return nil, errors.New("scripted bind failure")
	}
	ln, err := net.Listen("tcp4", net.JoinHostPort(host, "0"))
	if err != nil {
		return nil, err
	}
	real := ln.Addr().(*net.TCPAddr).Port
	if port == 0 {
		fw.mu.Lock()
		fw.actual[real] = real
		fw.mu.Unlock()
		return ln, nil
	}
	fw.mu.Lock()
	fw.actual[port] = real
	fw.fakePorts[port] = true
	fw.mu.Unlock()
	return fwdFakeListener{ln, port}, nil
}

func (fw *fwdWorld) listenUDP(network, addr string) (net.PacketConn, error) {
	host, ps, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(ps)
	// The forwarder needs a *net.UDPConn and reads its local port, so a
	// requested port binds for real here: the scenario only asks for 0.
	_ = port
	return net.ListenPacket("udp4", net.JoinHostPort(host, "0"))
}

func (fw *fwdWorld) ruleText(r netbackend.PortForwardRule, static bool) string {
	hp := strconv.Itoa(int(r.HostPort))
	fw.mu.Lock()
	if r.HostPort != 0 && (static || !fw.fakePorts[int(r.HostPort)]) {
		hp = "*"
	}
	fw.mu.Unlock()
	return fmt.Sprintf("%s %s:%s %s:%d hs=%q gs=%q", r.Proto, r.HostIP, hp, r.GuestIP, r.GuestPort, strings.ReplaceAll(r.HostSocket, fw.dir, "$D"), r.GuestSocket)
}

func (fw *fwdWorld) listRules(pf *netbackend.PortForwarder) []netbackend.BoundPortRule {
	rules := pf.BoundRulesWithSource()
	for i, b := range rules {
		fmt.Fprintf(fw.w, "rule %d %s %s\n", i, b.Source, fw.ruleText(b.Rule, b.Source == netbackend.PortSourceStatic))
	}
	return rules
}

func (fw *fwdWorld) hostAddr(r netbackend.PortForwardRule) (string, string) {
	if r.HostSocket != "" {
		return "unix", r.HostSocket
	}
	fw.mu.Lock()
	p, ok := fw.actual[int(r.HostPort)]
	fw.mu.Unlock()
	if !ok {
		p = int(r.HostPort)
	}
	return "tcp", net.JoinHostPort(r.HostIP, strconv.Itoa(p))
}

type fwdAccepted struct {
	id   string
	conn net.Conn
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func goldenNetbeFwd(dir string) error {
	return createText(filepath.Join(dir, "fwd.txt"), func(w *bufio.Writer) {
		r := rand.New(rand.NewPCG(37, 41))
		for scenario := range 10 {
			goldenFwdScenario(w, r, scenario)
		}
	})
}

func goldenFwdScenario(w *bufio.Writer, r *rand.Rand, scenario int) {
	dir, err := os.MkdirTemp("", "nbf")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	fw := &fwdWorld{w: w, dir: dir, actual: map[int]int{}, fakePorts: map[int]bool{}, bindFail: map[int]bool{7000: true}}

	auto := r.IntN(2) == 0
	var policy *netbackend.NATPolicy
	var policyJSON string
	if r.IntN(3) == 0 {
		pc := netbackend.NATPolicyConfig{
			Egress:  netbackend.NATPolicyDirectionConfig{Default: "allow"},
			Ingress: netbackend.NATPolicyDirectionConfig{Default: netbePick(r, []string{"allow", "deny"})},
		}
		pc.Ingress.Rules = append(pc.Ingress.Rules, netbackend.NATPolicyRule{Action: "allow", CIDR: "127.0.0.0/8", Protocol: netbePick(r, []string{"tcp", "udp", ""})})
		pc.Ingress.Rules = append(pc.Ingress.Rules, netbackend.NATPolicyRule{Action: "deny", CIDR: "0.0.0.0/0", Protocol: "tcp", Ports: netbePick(r, []string{"9090", "8080", "1-100"})})
		policyJSON = netbeJSON(pc)
		compiled, err := netbackend.CompileNATPolicy(&pc)
		if err != nil {
			panic(err)
		}
		policy = netbackend.NewNATPolicy(compiled, netip.AddrPort{})
	}
	fmt.Fprintf(w, "scenario %d auto=%t policy=%s\n", scenario, auto, policyJSON)

	s, nf, err := netbackend.NewNATStack(netbackend.NATConfig{
		DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no host network") },
		DNSServers:  []string{"192.0.2.53:53"},
	})
	if err != nil {
		panic(err)
	}
	t, _ := tuning.Values{}.Set("net.forward.guest_dial_window", "300ms")
	pf := netbackend.NewPortForwarder(t)
	if policy != nil {
		pf.SetNATPolicy(policy)
	}

	// The guest Unix socket dialer: /run/g.sock answers while guestUnix is
	// set, /run/gone.sock is unavailable, and others refuse.
	var guestUnixMu sync.Mutex
	guestUnix := false
	accepted := make(chan fwdAccepted, 16)
	pf.SetGuestUnixDialer(func(ctx context.Context, p string) (net.Conn, error) {
		guestUnixMu.Lock()
		up := guestUnix
		guestUnixMu.Unlock()
		switch {
		case p == "/run/gone.sock":
			return nil, netbackend.ErrGuestUnixUnavailable
		case p == "/run/g.sock" && up:
			a, b := net.Pipe()
			accepted <- fwdAccepted{"unix", b}
			return a, nil
		}
		return nil, errors.New("connection refused")
	})

	all := []netbackend.PortForwardRule{
		{Proto: "tcp", HostIP: "127.0.0.1", GuestPort: 8080},
		{Proto: "tcp", GuestPort: 9090},
		{Proto: "udp", HostIP: "127.0.0.1", GuestPort: 5353},
		{Proto: "tcp", GuestPort: 8080, HostSocket: filepath.Join(dir, "a.sock")},
		{Proto: "unix", HostIP: "127.0.0.1", GuestSocket: "/run/g.sock"},
		{Proto: "unix", HostIP: "127.0.0.1", GuestSocket: "/run/gone.sock"},
		{Proto: "tcp", HostIP: "127.0.0.1", GuestIP: "127.0.0.1", GuestPort: 7000},
		{Proto: "tcp", GuestPort: 1, GuestSocket: "/run/x.sock"},
	}
	var rules []netbackend.PortForwardRule
	var picks []string
	for i, rule := range all {
		if r.IntN(3) != 0 {
			rules = append(rules, rule)
			picks = append(picks, strconv.Itoa(i))
		}
	}
	fmt.Fprintf(w, "prebind [%s] -> %s\n", strings.Join(picks, " "), netbeErr(pf.PreBind(rules)))
	fw.listRules(pf)

	events := make(chan string, 256)
	if auto {
		autoTCP, autoUDP := fw.hooks(func(e string) { events <- e })
		pf.EnableDynamicLoopback(netbackend.DynamicForwardOptions{
			ListenTCP:    autoTCP,
			ListenUDP:    autoUDP,
			PollInterval: 20 * time.Millisecond,
			OnPublish: func(rule netbackend.PortForwardRule, added bool) {
				events <- fmt.Sprintf("publish %s added=%t", fw.ruleText(rule, false), added)
			},
			OnBindError: func(proto string, port uint16, err error) {
				events <- fmt.Sprintf("binderror %s %d %s", proto, port, err)
			},
		})
	}
	pf.Start(s)

	type guestListener struct {
		addr string
		port uint16
		ln   *gonet.TCPListener
	}
	listeners := map[int]*guestListener{}
	nextListener := 0
	sentinel := 0
	var sentinelLn *gonet.TCPListener

	type guestUDP struct {
		conn *gonet.UDPConn
	}
	udpSocks := map[uint16]*gonet.UDPConn{}
	udpGot := make(chan string, 16)

	listen := func(id int, addr string, port uint16) (*gonet.TCPListener, error) {
		fa := tcpip.FullAddress{Port: port}
		if addr != "" {
			fa.Addr = tcpip.AddrFrom4(netip.MustParseAddr(addr).As4())
		}
		ln, err := gonet.ListenTCP(s, fa, ipv4.ProtocolNumber)
		if err != nil {
			return nil, err
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				accepted <- fwdAccepted{"L" + strconv.Itoa(id), c}
			}
		}()
		return ln, nil
	}

	// syncAuto waits for auto-publish to catch up with the guest listeners.
	syncAuto := func() {
		if !auto {
			return
		}
		if sentinelLn != nil {
			_ = sentinelLn.Close()
		}
		sentinel++
		port := uint16(30000 + sentinel)
		var err error
		sentinelLn, err = listen(-1, "", port)
		if err != nil {
			panic(err)
		}
		want := fmt.Sprintf("publish tcp 127.0.0.1:%d 10.0.2.15:%d hs=\"\" gs=\"\" added=true", port, port)
		var got []string
		timeout := time.After(30 * time.Second)
		for {
			select {
			case e := <-events:
				got = append(got, e)
				if e != want {
					continue
				}
			case <-timeout:
				got = append(got, "sync timeout")
			}
			break
		}
		sort.Strings(got)
		for _, e := range got {
			fmt.Fprintf(w, "event %s\n", strings.ReplaceAll(e, fmt.Sprint(port), "SENTINEL"))
		}
	}
	syncAuto()

	// client connects to rule k and reports who accepted it.
	client := func(rule netbackend.PortForwardRule, before func(), after func()) {
		network, addr := fw.hostAddr(rule)
		if before != nil {
			before()
		}
		c, err := net.Dial(network, addr)
		if err != nil {
			fmt.Fprintf(w, "dial %s\n", netbeErr(err))
			if after != nil {
				after()
			}
			return
		}
		defer c.Close()
		got := make(chan string, 1)
		go func() {
			_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
			b := make([]byte, 5)
			n, err := io.ReadFull(c, b)
			if err != nil {
				got <- fmt.Sprintf("closed n=%d %s", n, netbeErr(err))
				return
			}
			got <- "read " + string(b)
		}()
		if after != nil {
			after()
		}
		var who string
		var gconn net.Conn
		for {
			select {
			case a := <-accepted:
				who, gconn = a.id, a.conn
				go func() { _, _ = gconn.Write([]byte("hello")) }()
				continue
			case res := <-got:
				if gconn == nil {
					fmt.Fprintf(w, "client -> %s\n", res)
					return
				}
				// The client says world back.
				go func() { _, _ = c.Write([]byte("world")) }()
				b := make([]byte, 5)
				_ = gconn.SetReadDeadline(time.Now().Add(30 * time.Second))
				_, rerr := io.ReadFull(gconn, b)
				remote := "-"
				if ta, ok := gconn.RemoteAddr().(*net.TCPAddr); ok {
					remote = ta.IP.String()
				}
				fmt.Fprintf(w, "client -> accepted %s from %s %s back=%q %s\n", who, remote, res, b, netbeErr(rerr))
				_ = gconn.Close()
				return
			}
		}
	}

	// setWindow gives a client the guest dial window it needs: 300 ms when
	// no guest socket could take it, so the close comes fast, and 30 s
	// otherwise, so a loaded host cannot turn a slow accept into a close.
	setWindow := func(rule netbackend.PortForwardRule) {
		reachable := false
		if rule.GuestSocket != "" {
			guestUnixMu.Lock()
			reachable = guestUnix && rule.GuestSocket == "/run/g.sock"
			guestUnixMu.Unlock()
		} else {
			for _, l := range listeners {
				reachable = reachable || l.port == rule.GuestPort
			}
			reachable = reachable || (sentinelLn != nil && rule.GuestPort == uint16(30000+sentinel))
		}
		if reachable {
			pf.SetGuestDialWindow(30 * time.Second)
		} else {
			pf.SetGuestDialWindow(300 * time.Millisecond)
		}
	}

	streamRules := func(rules []netbackend.BoundPortRule) []netbackend.PortForwardRule {
		var out []netbackend.PortForwardRule
		for _, b := range rules {
			if b.Rule.Proto != "udp" {
				out = append(out, b.Rule)
			}
		}
		return out
	}

	for op := 0; op < 25; op++ {
		switch c := r.IntN(100); {
		case c < 18:
			addr := netbePick(r, []string{"", "10.0.2.15", "127.0.0.1"})
			port := netbePick(r, []uint16{8080, 9090, 7000})
			id := nextListener
			nextListener++
			ln, err := listen(id, addr, port)
			fmt.Fprintf(w, "glisten L%d %q %d -> %s\n", id, addr, port, netbeErr(err))
			if err == nil {
				listeners[id] = &guestListener{addr, port, ln}
				syncAuto()
			}
		case c < 26 && len(listeners) > 0:
			ids := make([]int, 0, len(listeners))
			for id := range listeners {
				ids = append(ids, id)
			}
			sort.Ints(ids)
			id := ids[r.IntN(len(ids))]
			_ = listeners[id].ln.Close()
			delete(listeners, id)
			fmt.Fprintf(w, "gclose L%d\n", id)
			syncAuto()
		case c < 30:
			v := r.IntN(2) == 0
			guestUnixMu.Lock()
			guestUnix = v
			guestUnixMu.Unlock()
			fmt.Fprintf(w, "gunix %t\n", v)
		case c < 50:
			sr := streamRules(pf.BoundRulesWithSource())
			if len(sr) == 0 {
				fmt.Fprintf(w, "client none\n")
				break
			}
			k := r.IntN(len(sr))
			fmt.Fprintf(w, "client %d %s\n", k, fw.ruleText(sr[k], true))
			setWindow(sr[k])
			client(sr[k], nil, nil)
		case c < 55:
			sr := streamRules(pf.BoundRulesWithSource())
			if len(sr) == 0 {
				fmt.Fprintf(w, "qclient none\n")
				break
			}
			k := r.IntN(len(sr))
			fmt.Fprintf(w, "qclient %d %s\n", k, fw.ruleText(sr[k], true))
			setWindow(sr[k])
			client(sr[k], pf.QuiesceForSave, func() { _ = pf.ResumeAfterSave() })
		case c < 63:
			port := netbePick(r, []uint16{5353, 8080})
			if udpSocks[port] != nil {
				_ = udpSocks[port].Close()
				delete(udpSocks, port)
				fmt.Fprintf(w, "gudp close %d\n", port)
				break
			}
			uc, err := gonet.DialUDP(s, &tcpip.FullAddress{Port: port}, nil, ipv4.ProtocolNumber)
			if err != nil {
				panic(err)
			}
			udpSocks[port] = uc
			go func() {
				b := make([]byte, 65535)
				for {
					n, from, err := uc.ReadFrom(b)
					if err != nil {
						return
					}
					msg := append([]byte(nil), b[:n]...)
					_, _ = uc.WriteTo(append([]byte("re:"), msg...), from)
					udpGot <- fmt.Sprintf("G%d %q from %s", port, msg, from.(*net.UDPAddr).IP)
				}
			}()
			fmt.Fprintf(w, "gudp %d\n", port)
		case c < 73:
			var udpRules []netbackend.PortForwardRule
			for _, b := range pf.BoundRulesWithSource() {
				if b.Rule.Proto == "udp" {
					udpRules = append(udpRules, b.Rule)
				}
			}
			if len(udpRules) == 0 {
				fmt.Fprintf(w, "uclient none\n")
				break
			}
			k := r.IntN(len(udpRules))
			msg := fmt.Sprintf("m%d", r.IntN(1000))
			rule := udpRules[k]
			fmt.Fprintf(w, "uclient %d %s %s\n", k, fw.ruleText(rule, true), msg)
			if udpSocks[rule.GuestPort] == nil {
				fmt.Fprintf(w, "uclient skip\n")
				break
			}
			_, addr := fw.hostAddr(rule)
			c, err := net.Dial("udp", addr)
			if err != nil {
				panic(err)
			}
			if _, err := c.Write([]byte(msg)); err != nil {
				panic(err)
			}
			// A datagram the ingress policy drops can only time out; others get 30 s.
			uwait := 30 * time.Second
			if !policy.Allows(netbackend.NATPolicyFlow{Direction: netbackend.NATPolicyIngress, Protocol: 17, Guest: netip.MustParseAddr("10.0.2.15"), Remote: netip.MustParseAddr("127.0.0.1"), Port: rule.GuestPort, PortKnown: true}) {
				uwait = 3 * time.Second
			}
			select {
			case g := <-udpGot:
				fmt.Fprintf(w, "uclient guest %s\n", g)
			case <-time.After(uwait):
				fmt.Fprintf(w, "uclient guest timeout\n")
			}
			_ = c.SetReadDeadline(time.Now().Add(uwait))
			b := make([]byte, 100)
			n, err := c.Read(b)
			if isTimeout(err) {
				fmt.Fprintf(w, "uclient reply timeout\n")
			} else {
				fmt.Fprintf(w, "uclient reply %q %s\n", b[:n], netbeErr(err))
			}
			_ = c.Close()
		case c < 83:
			n := 1 + r.IntN(2)
			var batch []netbackend.PortForwardRule
			var texts []string
			for range n {
				rule := netbackend.PortForwardRule{
					Proto:     netbePick(r, []string{"tcp", "udp", "tcp", "unix", "sctp"}),
					HostIP:    netbePick(r, []string{"", "127.0.0.1"}),
					HostPort:  netbePick(r, []uint16{41000, 41001, 41002, 0}),
					GuestPort: netbePick(r, []uint16{8080, 9090, 5353, 0}),
				}
				if rule.Proto == "udp" {
					rule.HostPort = 0
				}
				if rule.Proto == "unix" {
					rule.GuestPort = 0
					rule.GuestSocket = netbePick(r, []string{"/run/g.sock", "relative"})
				}
				batch = append(batch, rule)
				texts = append(texts, fmt.Sprintf("%s/%s/%d/%d/%s", rule.Proto, rule.HostIP, rule.HostPort, rule.GuestPort, rule.GuestSocket))
			}
			replace := r.IntN(2) == 0
			var binds []string
			dynTCP, dynUDP := fw.hooks(func(e string) { binds = append(binds, e) })
			bound, err := pf.AddDynamicRules(batch, replace, dynTCP, dynUDP)
			for _, b := range binds {
				fmt.Fprintf(w, "%s\n", b)
			}
			var bt []string
			for _, b := range bound {
				bt = append(bt, fw.ruleText(b, false))
			}
			fmt.Fprintf(w, "dynadd [%s] replace=%t -> [%s] %s\n", strings.Join(texts, " "), replace, strings.Join(bt, "; "), netbeErr(err))
			syncAuto()
		case c < 90:
			q := netbackend.PortForwardRule{
				Proto:     netbePick(r, []string{"", "tcp", "udp"}),
				HostPort:  netbePick(r, []uint16{0, 41000, 41001}),
				GuestPort: netbePick(r, []uint16{0, 8080, 9090, 5353}),
			}
			force := r.IntN(3) == 0
			removed, err := pf.RemoveRule(q, force)
			var rt []string
			for _, b := range removed {
				rt = append(rt, b.Source+" "+fw.ruleText(b.Rule, b.Source == netbackend.PortSourceStatic))
			}
			sort.Strings(rt)
			fmt.Fprintf(w, "remove %s/%d/%d force=%t -> [%s] %s\n", q.Proto, q.HostPort, q.GuestPort, force, strings.Join(rt, "; "), netbeErr(err))
			syncAuto()
		case c < 93:
			removed := pf.RemoveAllDynamic()
			var rt []string
			for _, b := range removed {
				rt = append(rt, fw.ruleText(b.Rule, false))
			}
			fmt.Fprintf(w, "removeall [%s]\n", strings.Join(rt, "; "))
			syncAuto()
		default:
			fmt.Fprintf(w, "list\n")
			fw.listRules(pf)
		}
	}
	for _, l := range listeners {
		_ = l.ln.Close()
	}
	if sentinelLn != nil {
		_ = sentinelLn.Close()
	}
	for _, u := range udpSocks {
		_ = u.Close()
	}
	fmt.Fprintf(w, "close %s\n", netbeErr(pf.Close()))
	_ = nf.Close()
	s.Close()
	fmt.Fprintf(w, "end %d\n", scenario)
}
