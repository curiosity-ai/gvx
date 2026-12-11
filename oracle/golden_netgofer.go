package main

// Golden data for runsc/gofer/net: the passt framing, payload, and egress
// checks, and the two copy loops of passt mode, from a shadow copy of the
// package (oracle/netgofershadow/emit.go). Proxy mode runs end to end in the
// sandboxe2e cases.

import "path/filepath"

func init() { registerGolden("netgofer", goldenNetgofer) }

func goldenNetgofer(dir string) error {
	return runInternalShadow("runsc/gofer/net", "net", "netgofershadow", "z.gfire.dev/gvx/netgofershadow", filepath.Join(dir, "passt.txt"))
}
