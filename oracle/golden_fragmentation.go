package main

// Golden data for pkg/tcpip/network/internal/fragmentation, emitted by
// oracle/fragshadow inside a copy of the package (see runPackageShadow).

import "path/filepath"

func init() { registerGolden("fragmentation", goldenFragmentation) }

func goldenFragmentation(dir string) error {
	return runPackageShadow("pkg/tcpip/network/internal/fragmentation", "fragmentation", "fragshadow", filepath.Join(dir, "fragmentation.txt"))
}
