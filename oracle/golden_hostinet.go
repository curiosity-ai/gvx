package main

// Golden data for the host-independent decisions of
// pkg/sentry/socket/hostinet: a shadow build of the package runs the real
// GetSockOpt, SetSockOpt, and isOversizedPing (oracle/hostinetshadow).
// tests/Gvx.Tests/HostinetGoldenTests.cs replays the lines. The package
// imports internal/xsys/unix, so the shadow is a nested module.

import "path/filepath"

func init() { registerGolden("hostinet", goldenHostinet) }

func goldenHostinet(dir string) error {
	return runInternalShadow("pkg/sentry/socket/hostinet", "hostinet", "hostinetshadow",
		"z.gfire.dev/gvx/hostinetshadow", filepath.Join(dir, "sockopt.txt"))
}
