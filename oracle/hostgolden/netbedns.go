package main

import (
	"bufio"
	"os"
	"path/filepath"
)

func init() { register("netbedns", netbednsStep) }

// netbednsStep records pkg/netbackend's discoverHostDNSConfig on this host
// (oracle/netbeshadow/hostdns.go next to the package's sources): resolv.conf
// on Linux and macOS, GetAdaptersAddresses on Windows.
func netbednsStep(w *bufio.Writer) error {
	tmp, err := os.MkdirTemp("", "hostgolden_netbedns_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	out := filepath.Join(tmp, "out.txt")
	if err := runModuleShadow("pkg/netbackend", "netbackend", "netbeshadow", "hostdns.go", "z.gfire.dev/gvx/hostgoldennetbedns", out); err != nil {
		return err
	}
	return copyFileTo(w, out)
}
