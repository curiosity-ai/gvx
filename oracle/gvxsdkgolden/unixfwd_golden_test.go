package gvxsdkgolden

// The seccomp rules that Unix forwards and helper processes add to the
// embedding process (syscallfilter_linux.go). The forwards themselves run in
// the whole-system cases of oracle/golden_gvxboot.go.
// tests/Gvx.Tests/GvxSdkUnixForwardGoldenTests.cs replays the file.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	_ "unsafe"

	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/seccomp"
)

//go:linkname helperChildSeccompRules z.gfire.dev/gvx/pkg/gvx.helperChildSeccompRules
func helperChildSeccompRules(helperPIDs []int) seccomp.SyscallRules

func TestGoldenGvxUnixForward(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_GVXSDK")
	if dir == "" {
		t.Skip("GVX_GOLDEN_GVXSDK is not set")
	}
	var b strings.Builder
	for _, c := range []struct {
		name string
		cfg  gvx.Config
	}{
		{"unix-forward", gvx.Config{NetworkMode: gvx.NetModeNone, UnixForwards: []gvx.UnixForward{{GuestPath: "/run/a.sock", HostSocket: "/tmp/a.sock"}}}},
		{"publish-unix", gvx.Config{NetworkMode: gvx.NetModeNone, PortForwards: []gvx.PortForward{{Protocol: "unix", HostSocket: "/tmp/p.sock", GuestSocket: "/run/p.sock"}}}},
	} {
		fmt.Fprintf(&b, "embedder %s\n%s\n", c.name, embedderRules(c.cfg, false, false))
	}
	for _, pids := range [][]int{nil, {0, 42, -1, 7}} {
		fmt.Fprintf(&b, "helper %v\n%s\n", pids, helperChildSeccompRules(pids))
	}
	if err := os.WriteFile(filepath.Join(dir, "unixfwd.txt"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}
