package main

// Golden data for pkg/netbackend/nat_policy.go: ParseNATPolicy over valid,
// handwritten, and mutated JSON (Decoder.Token errors), CompileNATPolicy
// over random configs, CompiledNATPolicy decisions over random flows, the
// NATPolicy controller (Track, Replace, Close, AllowsHostDial), and
// netip.ParsePrefix. tests/Gvx.Tests/NetbackendPolicyGoldenTests.cs
// replays every line. Inputs print in full, so the replay needs no random
// source.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"path/filepath"
	"strings"

	"z.gfire.dev/gvx/pkg/netbackend"
)

func init() { registerGolden("netbe_policy", goldenNetbePolicy) }

var (
	netbePolicyActions   = []string{"allow", "deny", "allow", "deny", "", "Allow", "x"}
	netbePolicyCIDRs     = []string{"", "", "", "10.0.0.0/8", "192.168.1.5", "::ffff:10.0.0.0/104", "::ffff:10.0.0.0/90", "fd00::/8", "fe80::1%eth0", "10.0.0.1/33", "bad", "0.0.0.0/0", "::/0", "1.2.3.4/024", "10.1.2.3/16", "2001:db8::/32", "8.8.8.8", "fe80::/10"}
	netbePolicyProtocols = []string{"", "", "", "tcp", "udp", "icmp", "icmpv6", "47", "0", "256", "TCP", "6"}
	netbePolicyPorts     = []string{"", "", "", "80", "1-1024", "443-80", "0", "65535", "70000", "1-", "-5", "22-22", "53", "1-65535"}
	netbePolicyGuests    = []string{"", "", "", "10.0.2.15", "10.0.2.0/24", "fd00::2/128", "10.0.3.0/24"}
	netbePolicyFlowAddrs = []string{"", "10.0.2.15", "10.0.3.4", "10.1.1.1", "192.168.1.5", "8.8.8.8", "::ffff:10.0.0.7", "fd00::2", "2001:db8::1", "fe80::1%eth0", "0.0.0.0", "::"}
)

func netbePick[T any](r *rand.Rand, xs []T) T { return xs[r.IntN(len(xs))] }

func netbeRandomPolicy(r *rand.Rand, valid bool) netbackend.NATPolicyConfig {
	dir := func() netbackend.NATPolicyDirectionConfig {
		d := netbackend.NATPolicyDirectionConfig{Default: netbePick(r, []string{"allow", "deny"})}
		if !valid && r.IntN(8) == 0 {
			d.Default = netbePick(r, netbePolicyActions)
		}
		for range r.IntN(5) {
			rule := netbackend.NATPolicyRule{
				Action:    netbePick(r, netbePolicyActions[:4]),
				CIDR:      netbePick(r, netbePolicyCIDRs),
				Protocol:  netbePick(r, netbePolicyProtocols),
				Ports:     netbePick(r, netbePolicyPorts),
				GuestCIDR: netbePick(r, netbePolicyGuests),
			}
			if !valid && r.IntN(6) == 0 {
				rule.Action = netbePick(r, netbePolicyActions)
			}
			d.Rules = append(d.Rules, rule)
		}
		return d
	}
	return netbackend.NATPolicyConfig{Egress: dir(), Ingress: dir()}
}

func netbeErr(err error) string {
	if err == nil {
		return "ok"
	}
	return "err " + fmt.Sprintf("%q", err.Error())
}

func netbeJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func netbeAddr(s string) netip.Addr {
	if s == "" {
		return netip.Addr{}
	}
	return netip.MustParseAddr(s)
}

func netbeAddrText(a netip.Addr) string {
	if !a.IsValid() {
		return "-"
	}
	return a.String()
}

func netbeRandomFlow(r *rand.Rand) netbackend.NATPolicyFlow {
	f := netbackend.NATPolicyFlow{
		Direction:   netbackend.NATPolicyDirection(r.IntN(3)),
		Protocol:    netbePick(r, []uint8{0, 6, 6, 17, 17, 1, 58, 47}),
		Guest:       netbeAddr(netbePick(r, netbePolicyFlowAddrs)),
		Remote:      netbeAddr(netbePick(r, netbePolicyFlowAddrs)),
		RemoteAlias: netbeAddr(netbePick(r, netbePolicyFlowAddrs)),
		Port:        netbePick(r, []uint16{0, 22, 53, 80, 443, 1024, 8080, 65535}),
		PortKnown:   r.IntN(4) != 0,
	}
	if r.IntN(2) == 0 {
		f.RemoteAlias = netip.Addr{}
	}
	return f
}

func netbeFlowText(f netbackend.NATPolicyFlow) string {
	return fmt.Sprintf("%d %d %s %s %s %d %t", f.Direction, f.Protocol, netbeAddrText(f.Guest), netbeAddrText(f.Remote), netbeAddrText(f.RemoteAlias), f.Port, f.PortKnown)
}

func goldenNetbePolicy(dir string) error {
	return createText(filepath.Join(dir, "policy.txt"), func(w *bufio.Writer) {
		r := rand.New(rand.NewPCG(31, 7))
		parse := func(data []byte) {
			cfg, err := netbackend.ParseNATPolicy(bytes.NewReader(data))
			res := netbeErr(err)
			if err == nil {
				res = "ok " + netbeJSON(cfg)
			}
			fmt.Fprintf(w, "parse %s -> %s\n", hex.EncodeToString(data), res)
		}

		// Handwritten inputs.
		big := `{"egress":{"default":"allow","rules":[` + strings.Repeat(`{"action":"deny"},`, 1024) + `{"action":"deny"}]},"ingress":{"default":"deny"}}`
		for _, s := range []string{
			`{"egress":{"default":"allow"},"ingress":{"default":"deny"}}`,
			` { "egress" : { "default" : "allow" , "rules" : [ ] } } `,
			`{"egress":{"default":"allow","rules":[{"action":"allow","cidr":"10.0.0.0/8","protocol":"tcp","ports":"80","guest_cidr":"10.0.2.15"}]}}`,
			`{"egress":{"default":"allow"}}`,
			`{"egress":{"default":"a<b>&c "}}`,
			`{"egress":{"default":"allow"},"egress":{}}`,
			`{"bogus":1}`,
			`{"egress":{"default":1}}`,
			`{"egress":{"default":null}}`,
			`{"egress":{"default":{"a":[1,2,{"b":true}]}}}`,
			`{"egress":{"rules":[{"action":""}]}}`,
			`{"egress":{"rules":[{"action":"allow","port":"1"}]}}`,
			`{"egress":{"rules":{}}}`,
			`{"egress":[]}`,
			`[]`,
			`"x"`,
			`{} {}`,
			`{}x`,
			`{}`,
			``,
			`   `,
			`{"egress":{"default":"allow"}`,
			`{"egress":{"default":"al`,
			`{"egress":{"default":"allow\x"}}`,
			`{"egress":{"default":tru}}`,
			`{"egress":{"default":-}}`,
			`{"egress":{"default":01}}`,
			`{"egress" {}}`,
			`{"egress":{},}`,
			`{,}`,
			`{"egress":{"rules":[{"action":"deny"},]}}`,
			`{"egress":{"rules":[{"action":"deny"} {"action":"deny"}]}}`,
			"{\"egress\":{\"default\":\"\xff\"}}",
			"{\"egress\":{\"default\":\"a\nb\"}}",
			`{'egress':1}`,
			`{"egress":{"default":"allow"}}]`,
			big,
		} {
			parse([]byte(s))
		}
		parse(bytes.Repeat([]byte(" "), 64<<10+1))

		// Mutations of marshaled random policies.
		for range 40 {
			cfg := netbeRandomPolicy(r, false)
			data := []byte(netbeJSON(cfg))
			parse(data)
			for range 8 {
				m := append([]byte(nil), data...)
				switch r.IntN(3) {
				case 0:
					m = m[:r.IntN(len(m))]
				case 1:
					m[r.IntN(len(m))] = netbePick(r, []byte(`}],:x"1 {[-tn`))
				default:
					i := r.IntN(len(m))
					m = append(m[:i], m[i+1:]...)
				}
				parse(m)
			}
		}

		// Compile random configs.
		var compiled []*netbackend.CompiledNATPolicy
		for range 300 {
			cfg := netbeRandomPolicy(r, false)
			c, err := netbackend.CompileNATPolicy(&cfg)
			fmt.Fprintf(w, "compile %s -> %s\n", netbeJSON(cfg), netbeErr(err))
			if err == nil {
				compiled = append(compiled, c)
				fmt.Fprintf(w, "policy %d\n", len(compiled)-1)
				for range 12 {
					f := netbeRandomFlow(r)
					fmt.Fprintf(w, "allows %d %s -> %t\n", len(compiled)-1, netbeFlowText(f), netbackend.NewNATPolicy(c, netip.AddrPort{}).Allows(f))
				}
			}
		}
		// Compiler bounds.
		tooMany := netbackend.NATPolicyConfig{Egress: netbackend.NATPolicyDirectionConfig{Default: "allow"}}
		for range 1025 {
			tooMany.Egress.Rules = append(tooMany.Egress.Rules, netbackend.NATPolicyRule{Action: "deny"})
		}
		_, err := netbackend.CompileNATPolicy(&tooMany)
		fmt.Fprintf(w, "compile toomany -> %s\n", netbeErr(err))
		long := netbackend.NATPolicyConfig{Egress: netbackend.NATPolicyDirectionConfig{Default: strings.Repeat("a", 64<<10+1)}}
		_, err = netbackend.CompileNATPolicy(&long)
		fmt.Fprintf(w, "compile longdefault -> %s\n", netbeErr(err))
		esc := netbackend.NATPolicyConfig{Egress: netbackend.NATPolicyDirectionConfig{Default: "allow"}, Ingress: netbackend.NATPolicyDirectionConfig{Default: "deny"}}
		for range 900 {
			esc.Egress.Rules = append(esc.Egress.Rules, netbackend.NATPolicyRule{Action: "allow", CIDR: "10.0.0.0/8", Ports: "1-65535", GuestCIDR: "10.0.2.15", Protocol: "tcp"})
		}
		_, err = netbackend.CompileNATPolicy(&esc)
		fmt.Fprintf(w, "compile encoded -> %s\n", netbeErr(err))
		c, err := netbackend.CompileNATPolicy(nil)
		fmt.Fprintf(w, "compile nil -> %s %t\n", netbeErr(err), c == nil)

		// Host dials around the control listener.
		for _, l := range []string{"", "127.0.0.1:9000", "0.0.0.0:9000", "[::]:9000", "[::1]:9000", "[::ffff:127.0.0.1]:9000"} {
			var lap netip.AddrPort
			if l != "" {
				lap = netip.MustParseAddrPort(l)
			}
			p := netbackend.NewNATPolicy(nil, lap)
			for _, t := range []string{"127.0.0.1:9000", "127.0.0.1:9001", "10.0.0.1:9000", "0.0.0.0:9000", "[::1]:9000", "[::]:9000", "[::ffff:127.0.0.1]:9000", "[fe80::1%eth0]:9000"} {
				tap := netip.MustParseAddrPort(t)
				fmt.Fprintf(w, "hostdial %s %s -> %t %t\n", l, t, p.AllowsHostDial(6, tap), p.AllowsHostDial(17, tap))
			}
		}

		// The controller.
		for scenario := range 20 {
			var start *netbackend.CompiledNATPolicy
			startIdx := -1
			if r.IntN(3) != 0 {
				startIdx = r.IntN(len(compiled))
				start = compiled[startIdx]
			}
			p := netbackend.NewNATPolicy(start, netip.AddrPort{})
			fmt.Fprintf(w, "controller %d start=%d active=%t restore=%t\n", scenario, startIdx, p.Active(), p.RequiredOnRestore())
			type rel struct {
				ctx     context.Context
				release func()
				done    bool
			}
			var rels []*rel
			state := func() string {
				var b strings.Builder
				for i, rl := range rels {
					cause := "-"
					if err := context.Cause(rl.ctx); err != nil {
						cause = fmt.Sprintf("%q", err.Error())
						if errors.Is(err, netbackend.ErrNATPolicyRevoked) {
							cause = "revoked"
						}
					}
					fmt.Fprintf(&b, " %d:%s", i, cause)
				}
				return b.String()
			}
			for range 15 {
				switch op := r.IntN(10); {
				case op < 5:
					n := r.IntN(3)
					flows := make([]netbackend.NATPolicyFlow, n)
					texts := make([]string, n)
					for i := range flows {
						flows[i] = netbeRandomFlow(r)
						texts[i] = netbeFlowText(flows[i])
					}
					parent := context.Background()
					canceled := r.IntN(8) == 0
					if canceled {
						cctx, cancel := context.WithCancel(parent)
						cancel()
						parent = cctx
					}
					ctx, release, ok := p.Track(parent, flows...)
					fmt.Fprintf(w, "track canceled=%t [%s] -> %t", canceled, strings.Join(texts, ";"), ok)
					if ok {
						rels = append(rels, &rel{ctx: ctx, release: release})
						fmt.Fprintf(w, " id=%d", len(rels)-1)
					}
					fmt.Fprintf(w, " |%s\n", state())
				case op < 7:
					idx := r.IntN(len(compiled) + 1)
					var c *netbackend.CompiledNATPolicy
					if idx < len(compiled) {
						c = compiled[idx]
					}
					err := p.Replace(c)
					fmt.Fprintf(w, "replace %d -> %s active=%t restore=%t |%s\n", idx, netbeErr(err), p.Active(), p.RequiredOnRestore(), state())
				case op < 9:
					if len(rels) == 0 {
						fmt.Fprintf(w, "release none\n")
						continue
					}
					i := r.IntN(len(rels))
					if !rels[i].done {
						rels[i].release()
						rels[i].done = true
					}
					fmt.Fprintf(w, "release %d |%s\n", i, state())
				default:
					p.Close()
					cfg := p.Config()
					fmt.Fprintf(w, "close active=%t restore=%t config=%t |%s\n", p.Active(), p.RequiredOnRestore(), cfg != nil, state())
				}
			}
			if cfg := p.Config(); cfg != nil {
				fmt.Fprintf(w, "config %s\n", netbeJSON(cfg))
			}
		}
		var nilp *netbackend.NATPolicy
		_, _, ok := nilp.Track(context.Background())
		fmt.Fprintf(w, "nil active=%t allows=%t track=%t replace=%s replacenil=%s\n", nilp.Active(), nilp.Allows(netbackend.NATPolicyFlow{}), ok, netbeErr(nilp.Replace(compiled[0])), netbeErr(nilp.Replace(nil)))
		p := netbackend.NewNATPolicy(nil, netip.AddrPort{})
		_, _, ok = p.Track(context.Background())
		fmt.Fprintf(w, "empty track=%t\n", ok)

		// Prefixes.
		for _, s := range []string{"10.0.0.0/8", "10.1.2.3/8", "1.2.3.4/32", "1.2.3.4/33", "1.2.3.4/-1", "1.2.3.4/+1", "1.2.3.4/01", "1.2.3.4/", "1.2.3.4", "::/0", "::1/128", "::1/129", "fe80::1%eth0/64", "::ffff:1.2.3.4/120", "x/8", "1.2.3.4/99999", "1.2.3.4/0", "2001:db8::1/33", "1.2.3.4/1a"} {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				fmt.Fprintf(w, "prefix %q -> %s\n", s, netbeErr(err))
				continue
			}
			fmt.Fprintf(w, "prefix %q -> %s masked=%s c1=%t c2=%t\n", s, p, p.Masked(), p.Contains(netip.MustParseAddr("10.0.0.1")), p.Contains(netip.MustParseAddr("2001:db8::5")))
		}
	})
}
