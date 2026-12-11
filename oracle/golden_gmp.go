package main

// Golden data for the generic multicast protocol of
// pkg/tcpip/network/internal/ip, emitted by oracle/gmpshadow inside a copy of
// the package (see runPackageShadow).

import "path/filepath"

func init() { registerGolden("gmp", goldenGmp) }

func goldenGmp(dir string) error {
	return runPackageShadow("pkg/tcpip/network/internal/ip", "ip", "gmpshadow", filepath.Join(dir, "gmp.txt"))
}
