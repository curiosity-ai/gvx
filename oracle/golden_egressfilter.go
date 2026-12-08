package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net"
	"path/filepath"

	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/runsc/gofer/net/egressfilter"
)

func init() { registerGolden("egressfilter", goldenEgressFilter) }

var egressLocal = []string{"192.168.1.10", "10.0.0.5", "fe80::1", "2001:db8::7", "::ffff:172.16.0.9", "127.0.0.1", "::1"}

var egressDests = []string{
	"8.8.8.8", "192.168.1.10", "192.168.1.11", "10.0.0.5", "172.16.0.9", "127.0.0.1", "127.255.0.3", "0.0.0.0",
	"255.255.255.255", "0.1.2.3", "224.0.0.1", "224.0.1.1", "239.1.1.1", "169.254.1.1", "100.64.0.1",
	"::", "::1", "2001:db8::7", "2001:db8::8", "fe80::1", "fe80::2", "ff02::1", "ff01::1", "ff05::1", "ff12::1",
	"::ffff:8.8.4.4", "::ffff:127.0.0.1", "::ffff:192.168.1.10", "::ffff:255.255.255.255", "::ffff:0.0.0.0", "64:ff9b::1",
}

// goldenEgressFilter writes Allows and AllowsAddr for each destination and
// port, with and without loopback, against a fixed set of local addresses.
func goldenEgressFilter(dir string) error {
	return createText(filepath.Join(dir, "filter.txt"), func(w *bufio.Writer) {
		var local []net.IP
		for _, s := range egressLocal {
			local = append(local, net.ParseIP(s))
		}
		for _, loop := range []bool{false, true} {
			f, err := egressfilter.New(egressfilter.Options{AllowLoopback: loop, LocalAddrs: local})
			if err != nil {
				panic(err)
			}
			fmt.Fprintf(w, "filter %t %t\n", loop, f.AllowsLoopback())
			for _, d := range egressDests {
				ip := net.ParseIP(d)
				for _, raw := range [][]byte{ip.To4(), ip.To16()} {
					if raw == nil {
						continue
					}
					a := tcpip.AddrFromSlice(raw)
					fmt.Fprintf(w, "dest %s %t %t %t\n", hex.EncodeToString(raw), f.AllowsAddr(a), f.Allows(a, 0), f.Allows(a, 443))
				}
			}
			for _, bad := range [][]byte{{}, {1, 2, 3}, make([]byte, 8)} {
				a := tcpip.AddrFromSlice(bad)
				fmt.Fprintf(w, "dest %s %t %t %t\n", hex.EncodeToString(bad), f.AllowsAddr(a), f.Allows(a, 0), f.Allows(a, 443))
			}
		}
		var nf *egressfilter.Filter
		fmt.Fprintf(w, "nil %t %t\n", nf.AllowsAddr(tcpip.AddrFrom4([4]byte{8, 8, 8, 8})), nf.AllowsLoopback())
	})
}
