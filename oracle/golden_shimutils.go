package main

// Golden data for pkg/shim/v1/utils (tests/golden/shimutils). The package
// imports internal/xsys/unix, so oracle/shimutilsshadow/emit.go runs in a
// nested module shadow that points the kubelet, mountinfo, and fusectl paths
// and statfs at fixtures.

import "path/filepath"

func init() { registerGolden("shimutils", goldenShimUtils) }

func goldenShimUtils(dir string) error {
	return runInternalShadow("pkg/shim/v1/utils", "utils", "shimutilsshadow", "z.gfire.dev/gvx/shimutilsshadow", filepath.Join(dir, "utils.txt"))
}
