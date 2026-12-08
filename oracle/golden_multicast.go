package main

// Golden data for pkg/tcpip/network/internal/multicast, emitted by
// oracle/multicastshadow inside a copy of the package (see runPackageShadow).

import "path/filepath"

func init() { registerGolden("multicast", goldenMulticast) }

func goldenMulticast(dir string) error {
	return runPackageShadow("pkg/tcpip/network/internal/multicast", "multicast", "multicastshadow", filepath.Join(dir, "routetable.txt"))
}
