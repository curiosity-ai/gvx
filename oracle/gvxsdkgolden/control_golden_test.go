package gvxsdkgolden

// The pure helpers of the control handlers (control_*.go) and the seccomp
// rules that control listeners add to the embedding process
// (syscallfilter_linux.go). The handlers themselves run in the
// whole-system control cases of oracle/golden_gvxboot.go.
// tests/Gvx.Tests/GvxSdkControlGoldenTests.cs replays the file.

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	_ "unsafe"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/gvx/control"
	"z.gfire.dev/gvx/pkg/netbackend"
)

//go:linkname mergeExecEnv z.gfire.dev/gvx/pkg/gvx.mergeExecEnv
func mergeExecEnv(base, overrides []string) []string

//go:linkname cleanRelativeTarName z.gfire.dev/gvx/pkg/gvx.cleanRelativeTarName
func cleanRelativeTarName(raw string) (string, bool)

//go:linkname dynamicBindAddrAllowed z.gfire.dev/gvx/pkg/gvx.dynamicBindAddrAllowed
func dynamicBindAddrAllowed(allowed []string, ipStr string) bool

//go:linkname hasLoopbackBindAddr z.gfire.dev/gvx/pkg/gvx.hasLoopbackBindAddr
func hasLoopbackBindAddr(addrs []string) bool

//go:linkname hasNonLoopbackBindAddr z.gfire.dev/gvx/pkg/gvx.hasNonLoopbackBindAddr
func hasNonLoopbackBindAddr(addrs []string) bool

//go:linkname parsePortRemoveQueryWith z.gfire.dev/gvx/pkg/gvx.parsePortRemoveQueryWith
func parsePortRemoveQueryWith(spec, workDir, homeDir string, allowHostLookup bool) (netbackend.PortForwardRule, error)

//go:linkname parseLinuxSignal z.gfire.dev/gvx/pkg/gvx.parseLinuxSignal
func parseLinuxSignal(raw string) (linux.Signal, error)

//go:linkname matchesEventFilters z.gfire.dev/gvx/pkg/gvx.matchesEventFilters
func matchesEventFilters(ev control.SandboxEvent, filters []string) bool

//go:linkname supportsBindAttach z.gfire.dev/gvx/pkg/gvx.supportsBindAttach
func supportsBindAttach(goos string, locked, allowBindAttach bool) bool

//go:linkname supportsVolumeAttach z.gfire.dev/gvx/pkg/gvx.supportsVolumeAttach
func supportsVolumeAttach(goos string, locked, allowVolumeAttach bool) bool

// fakeListener stands in for Config.ControlListener; the rules only test
// that one is set.
type fakeListener struct{}

func (fakeListener) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (fakeListener) Close() error              { return nil }
func (fakeListener) Addr() net.Addr            { return &net.UnixAddr{Name: "x", Net: "unix"} }

func TestGoldenGvxControl(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_GVXSDK")
	if dir == "" {
		t.Skip("GVX_GOLDEN_GVXSDK is not set")
	}
	var b strings.Builder
	ln := fakeListener{}
	for _, c := range []struct {
		name string
		cfg  gvx.Config
	}{
		{"control", gvx.Config{NetworkMode: gvx.NetModeNone, ControlListener: ln}},
		{"control-attach", gvx.Config{NetworkMode: gvx.NetModeNone, ControlListener: ln, AllowVolumeAttach: true}},
		{"checkpoint-bind-attach", gvx.Config{NetworkMode: gvx.NetModeNone, CheckpointListener: ln, AllowBindAttach: true}},
	} {
		fmt.Fprintf(&b, "embedder %s\n%s\n", c.name, embedderRules(c.cfg, false, false))
	}
	for _, goos := range []string{"linux", "android", "darwin", "windows"} {
		for _, locked := range []bool{false, true} {
			for _, allow := range []bool{false, true} {
				fmt.Fprintf(&b, "attach %s locked=%v allow=%v bind=%v volume=%v\n", goos, locked, allow, supportsBindAttach(goos, locked, allow), supportsVolumeAttach(goos, locked, allow))
			}
		}
	}
	for _, c := range []struct{ base, over []string }{
		{nil, nil},
		{[]string{"A=1", "B=2", "noeq"}, []string{"B=3", "C=4", "=x", "bad", "A="}},
		{[]string{"A=1", "A=2"}, []string{"A=3"}},
	} {
		fmt.Fprintf(&b, "mergeenv %q %q -> %q\n", c.base, c.over, mergeExecEnv(c.base, c.over))
	}
	for _, n := range []string{"a/b", "/a/b/", "./a", ".", "", "/", "a/../b", "..", `a\..\b`, `a\b`, "a//b/./c", "...", "a/..b"} {
		got, ok := cleanRelativeTarName(n)
		fmt.Fprintf(&b, "tarname %q -> %q %v\n", n, got, ok)
	}
	addrSets := [][]string{nil, {}, {"127.0.0.1"}, {"10.0.0.1", "::1"}, {"localhost"}, {"", "fe80::1%eth0"}, {"0.0.0.0"}, {"::ffff:127.0.0.1"}, {"bogus"}}
	for _, as := range addrSets {
		fmt.Fprintf(&b, "bindaddrs %q loopback=%v nonloopback=%v", as, hasLoopbackBindAddr(as), hasNonLoopbackBindAddr(as))
		for _, ip := range []string{"", "127.0.0.1", "::1", "10.0.0.1", "::ffff:10.0.0.1", "fe80::1%eth0", "x"} {
			fmt.Fprintf(&b, " %q=%v", ip, dynamicBindAddrAllowed(as, ip))
		}
		b.WriteByte('\n')
	}
	for _, spec := range []string{"", "  ", "8080", "8080/tcp", "8080/udp", "8080/sctp", "0", "99999", "x", "127.0.0.1:8080:80", "127.0.0.1:8080:80/tcp", "8080:80/udp",
		"unix:/tmp/h.sock", "unix:/tmp/h.sock:2375", "unix:/tmp/h.sock:unix:/run/g.sock", "unix:", "unix:  ", "unix:rel.sock", "unix:~/h.sock", "2375:unix:/run/d.sock", "a:b:c:d:e"} {
		r, err := parsePortRemoveQueryWith(spec, "/work", "/home/u", false)
		if err != nil {
			fmt.Fprintf(&b, "portremove %q -> error %v\n", spec, err)
			continue
		}
		fmt.Fprintf(&b, "portremove %q -> %+v\n", spec, r)
	}
	for _, s := range []string{"", " ", "9", "SIGTERM", "term", "sigkill", " HUP ", "0", "65", "-1", "64", "SIGBOGUS", "+5", "WINCH", "SIGRTMIN"} {
		sig, err := parseLinuxSignal(s)
		if err != nil {
			fmt.Fprintf(&b, "signal %q -> error %v\n", s, err)
			continue
		}
		fmt.Fprintf(&b, "signal %q -> %d\n", s, sig)
	}
	ev := control.SandboxEvent{Type: "exec", Action: "start", Attributes: map[string]string{"pid": "7", "argv": "a b"}}
	for _, f := range [][]string{nil, {}, {"exec"}, {"mount"}, {"type=exec"}, {"TYPE = exec"}, {"type=mount", "type=exec"}, {"type=exec", "action=exit"}, {"action=start", "pid=7"},
		{"pid=8"}, {"missing=1"}, {"=x"}, {" ", "exec"}, {"Pid=7"}, {"action = start ", "type=exec"}} {
		fmt.Fprintf(&b, "filter %q -> %v\n", f, matchesEventFilters(ev, f))
	}
	if err := os.WriteFile(filepath.Join(dir, "control.txt"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}
