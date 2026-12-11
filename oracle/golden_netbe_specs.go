package main

// Golden data for the publish specification parsers of
// pkg/netbackend/port_forwarder.go: ParsePortForwardSpecs,
// ParsePortForwardSpec, and ValidateGuestUnixSocketPath over handwritten
// and random specifications. tests/Gvx.Tests/NetbackendSpecsGoldenTests.cs
// replays the lines.

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strings"

	"z.gfire.dev/gvx/pkg/gvx/tuning"
	"z.gfire.dev/gvx/pkg/netbackend"
)

func init() { registerGolden("netbe_specs", goldenNetbeSpecs) }

func netbeRulesText(rules []netbackend.PortForwardRule) string {
	var b strings.Builder
	for _, r := range rules {
		fmt.Fprintf(&b, " {%s|%s|%d|%s|%d|%s|%s}", r.Proto, r.HostIP, r.HostPort, r.GuestIP, r.GuestPort, r.HostSocket, r.GuestSocket)
	}
	return b.String()
}

func goldenNetbeSpecs(dir string) error {
	return createText(filepath.Join(dir, "specs.txt"), func(w *bufio.Writer) {
		small, err := tuning.Values{}.Set("net.forward.max_port_range", "4")
		if err != nil {
			panic(err)
		}
		specs := []string{
			"8080:80", "127.0.0.1:8080:80", "8080:80/tcp", "5353:53/udp", "5353:53/UDP ", " 80 ", "80", ":80", "0.0.0.0::80",
			"[::1]:8080:80", "[::1]::80", "[::1]80", "[1.2.3.4]:80:80", "[zz]:1:2", "x:1:2", ":1:2", "1:2:3:4", "8080:0", "8080:x",
			"99999:80", "8080:80/sctp", "", "/tcp", "8000-8009:8000-8009", "127.0.0.1:8000-8009:9000-9009", "8000-8009", "8000-8003",
			"8000-8001:9000-9009", "9-8", "0-5", "1-70000", "[::1]:8000-8001:9000-9001", "[::1:8000-8001", "a-b", "1:2:3-4:5",
			"unix:/tmp/x.sock:2375", "unix:/tmp/x.sock:2375/tcp", "unix:/tmp/x.sock:2375/udp", "unix:C:\\x\\d.sock:80", "unix::80",
			"unix:/tmp/x.sock", "unix:/tmp/x.sock:0", "unix:/tmp/x.sock:unix:/var/run/docker.sock", "unix::unix:/a", "unix:/h:unix:rel",
			"unix:/h:unix:/a/../b", "unix:/h:unix:/", "unix:/h:unix:/" + strings.Repeat("a", 107), "unix:/h:unix:/" + strings.Repeat("a", 106),
			"127.0.0.1:2375:unix:/var/run/docker.sock", "2375:unix:/s", ":unix:/s", "[::1]:2375:unix:/s", "[::1]2375:unix:/s",
			"[x]:1:unix:/s", "a:b:c:unix:/s", "x:2375:unix:/s", ":2375:unix:/s", "1-2:unix:/s", "abc:unix:/s", "unix:/tmp/x.sock:unix:",
			"unix:/a/b:unix:/c/./d", "unix:/a:unix:/x//y", "unix:/a:unix:/x\x00y", "127.0.0.1:80:80/tcp/udp", "8080::80", "1:2/",
		}
		toks := []string{"8080", "80", "1", "0", "65535", "65536", "x", "127.0.0.1", "", "[::1]", "::1", "8000-8002", "9000-9002", "1-3", "unix", "/tmp/s", "/udp", "/tcp", " ", "-", "[", "]"}
		r := rand.New(rand.NewPCG(5, 9))
		for range 400 {
			n := 1 + r.IntN(4)
			parts := make([]string, n)
			for i := range parts {
				parts[i] = netbePick(r, toks)
			}
			specs = append(specs, strings.Join(parts, netbePick(r, []string{":", ":", ":", "", "/"})))
		}
		for _, s := range specs {
			for _, t := range []struct {
				name string
				v    tuning.Values
			}{{"default", tuning.Values{}}, {"small", small}} {
				for _, single := range []bool{false, true} {
					for _, strict := range []bool{false, true} {
						rules, err := netbackend.ParsePortForwardSpecs(s, single, strict, t.v)
						res := netbeErr(err)
						if err == nil {
							res = "ok" + netbeRulesText(rules)
						}
						fmt.Fprintf(w, "specs %s %s %t %t -> %s\n", hex.EncodeToString([]byte(s)), t.name, single, strict, res)
					}
				}
			}
			for _, single := range []bool{false, true} {
				for _, strict := range []bool{false, true} {
					rule, err := netbackend.ParsePortForwardSpec(s, single, strict)
					res := netbeErr(err)
					if err == nil {
						res = "ok" + netbeRulesText([]netbackend.PortForwardRule{rule})
					}
					fmt.Fprintf(w, "spec %s %t %t -> %s\n", hex.EncodeToString([]byte(s)), single, strict, res)
				}
			}
		}
		for _, p := range []string{"", "a", "/", "/a", "/a/", "/a//b", "/a/./b", "/a/../b", "/a\x00b", "/" + strings.Repeat("x", 106), "/" + strings.Repeat("x", 107), "/\u00e9" + strings.Repeat("x", 105)} {
			fmt.Fprintf(w, "unixpath %s -> %s\n", hex.EncodeToString([]byte(p)), netbeErr(netbackend.ValidateGuestUnixSocketPath(p)))
		}
	})
}
