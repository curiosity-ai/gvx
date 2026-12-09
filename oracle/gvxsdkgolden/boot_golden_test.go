package gvxsdkgolden

// The pure parts of the boot path of pkg/gvx: tmpfs mount data, PATH
// candidates, published socket paths, port forward rules, reboot statuses,
// mount coverage, image volume paths, ONLCR translation, the seccomp rules
// of the embedding process, and the line discipline of the guest terminal.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/netbackend"
	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/usermem"
)

//go:linkname tmpfsMountData z.gfire.dev/gvx/pkg/gvx.tmpfsMountData
func tmpfsMountData(sizeBytes int64) string

//go:linkname joinPathCandidate z.gfire.dev/gvx/pkg/gvx.joinPathCandidate
func joinPathCandidate(dir, cmd string) string

//go:linkname resolvePublishedHostSocketWith z.gfire.dev/gvx/pkg/gvx.resolvePublishedHostSocketWith
func resolvePublishedHostSocketWith(socket, workDir, homeDir string, allowHostLookup bool) (string, error)

//go:linkname buildPortForwardRule z.gfire.dev/gvx/pkg/gvx.buildPortForwardRule
func buildPortForwardRule(pfSpec gvx.PortForward) (netbackend.PortForwardRule, error)

//go:linkname rebootExitStatus z.gfire.dev/gvx/pkg/gvx.rebootExitStatus
func rebootExitStatus(cmd uint32) (linux.WaitStatus, bool)

//go:linkname coveredByMount z.gfire.dev/gvx/pkg/gvx.coveredByMount
func coveredByMount(mounts []gvx.Mount) func(string) bool

//go:linkname validateImageVolumePath z.gfire.dev/gvx/pkg/gvx.validateImageVolumePath
func validateImageVolumePath(p string) bool

//go:linkname translateONLCR z.gfire.dev/gvx/pkg/gvx.translateONLCR
func translateONLCR(src []byte) []byte

//go:linkname rejectedRules z.gfire.dev/gvx/pkg/gvx.rejectedRules
func rejectedRules() seccomp.SyscallRules

//go:linkname embedderRules z.gfire.dev/gvx/pkg/gvx.embedderRules
func embedderRules(cfg gvx.Config, hostDirs, volumes bool) seccomp.SyscallRules

//go:linkname newTTYState z.gfire.dev/gvx/pkg/gvx.newTTYState
func newTTYState(in io.Reader, out io.Writer, rawHost bool, rows, cols uint16) unsafe.Pointer

//go:linkname ttyConsumeInputState z.gfire.dev/gvx/pkg/gvx.(*ttyState).consumeInputState
func ttyConsumeInputState(t unsafe.Pointer, chunk []byte) (bool, io.Writer, []byte)

//go:linkname ttyRead z.gfire.dev/gvx/pkg/gvx.(*ttyState).read
func ttyRead(t unsafe.Pointer, ctx gvcontext.Context, dst usermem.IOSequence) (int64, error)

//go:linkname ttySetTermios z.gfire.dev/gvx/pkg/gvx.(*ttyState).setTermios
func ttySetTermios(t unsafe.Pointer, kt linux.KernelTermios, flushInput bool)

// bootErr names an error the way both sides print it.
func bootErr(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, io.EOF):
		return "EOF"
	case linuxerr.Equals(linuxerr.ErrWouldBlock, err):
		return "EWOULDBLOCK"
	default:
		return err.Error()
	}
}

func TestGoldenGvxBoot(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_GVXSDK")
	if dir == "" {
		t.Skip("GVX_GOLDEN_GVXSDK is not set")
	}
	var b strings.Builder
	for _, n := range []int64{0, 1, 16 << 20} {
		fmt.Fprintf(&b, "tmpfsdata %d %q\n", n, tmpfsMountData(n))
	}
	for _, c := range [][2]string{{"", "ls"}, {"/bin", "ls"}, {"/bin/", "ls"}, {"../x", "ls"}, {".", "a/b"}} {
		fmt.Fprintf(&b, "pathcand %q %q %q\n", c[0], c[1], joinPathCandidate(c[0], c[1]))
	}
	for _, c := range []struct {
		socket, wd, home string
		allow            bool
	}{
		{"~/a.sock", "/w", "/h", false},
		{"~/a.sock", "/w", "", false},
		{"rel/a.sock", "/w", "/h", false},
		{"rel/a.sock", "", "/h", false},
		{"/abs//a.sock", "", "", false},
		{"/abs/../b.sock", "/w", "/h", true},
		{"~x/a.sock", "/w", "/h", false},
	} {
		got, err := resolvePublishedHostSocketWith(c.socket, c.wd, c.home, c.allow)
		fmt.Fprintf(&b, "pubsock %q %q %q %t %q %s\n", c.socket, c.wd, c.home, c.allow, got, bootErr(err))
	}
	for _, pf := range []gvx.PortForward{
		{HostPort: 8080, GuestPort: 80},
		{HostPort: 53, GuestPort: 53, Protocol: "udp", BindAddress: "0.0.0.0"},
		{GuestSocket: "/run/app.sock", HostSocket: "/tmp/h.sock"},
		{GuestSocket: "/run/app.sock", Protocol: "unix", BindAddress: "::1"},
		{GuestPort: 22, HostSocket: "/tmp/ssh.sock", Protocol: "tcp"},
	} {
		r, err := buildPortForwardRule(pf)
		fmt.Fprintf(&b, "pfrule %q %q %d %q %d %q %q %s\n", r.Proto, r.HostIP, r.HostPort, r.GuestIP, r.GuestPort, r.HostSocket, r.GuestSocket, bootErr(err))
	}
	for _, cmd := range []uint32{0x01234567, 0xcdef0123, 0x89abcdef, 0, 0x4321fedc, 0xa1b2c3d4, 7} {
		ws, ok := rebootExitStatus(cmd)
		fmt.Fprintf(&b, "reboot %#x %d %t\n", cmd, uint32(ws), ok)
	}
	covered := coveredByMount([]gvx.Mount{{GuestPath: "/data"}, {GuestPath: "/a/b/"}, {GuestPath: "etc/ssl"}})
	for _, p := range []string{"/data", "/data/x", "/datax", "/a/b", "/a/b/c", "/a", "/etc/ssl/certs", "/etc/sslx", "/data/../etc"} {
		fmt.Fprintf(&b, "covered %q %t\n", p, covered(p))
	}
	for _, p := range []string{"/var/lib/docker", "/", "", "relative", "/dev/shm", "/dev/shm/x", "/proc/x", "/a/../b", "/a\x00b", "/data", "/dev/shmx"} {
		fmt.Fprintf(&b, "imagevol %q %t\n", p, validateImageVolumePath(p))
	}
	for _, s := range []string{"", "abc", "a\nb\n", "\n\n", "\r\n"} {
		fmt.Fprintf(&b, "onlcr %q %q\n", s, translateONLCR([]byte(s)))
	}
	fmt.Fprintf(&b, "rejected\n%s\n", rejectedRules())
	for _, c := range []struct {
		name     string
		cfg      gvx.Config
		hostDirs bool
	}{
		{"none", gvx.Config{NetworkMode: gvx.NetModeNone}, false},
		{"hostdirs", gvx.Config{NetworkMode: gvx.NetModeNone}, true},
		{"nat-forwards", gvx.Config{NetworkMode: gvx.NetModeNAT, PortForwards: []gvx.PortForward{{GuestPort: 80}}}, false},
		{"udp-forward", gvx.Config{NetworkMode: gvx.NetModeNAT, PortForwards: []gvx.PortForward{{GuestPort: 53, Protocol: "udp"}}}, true},
		{"link", gvx.Config{NetworkMode: gvx.NetModeLink, PortForwards: []gvx.PortForward{{GuestSocket: "/s"}}}, false},
	} {
		fmt.Fprintf(&b, "embedder %s\n%s\n", c.name, embedderRules(c.cfg, c.hostDirs, false))
	}

	// The line discipline of the guest terminal.
	ctx := gvcontext.Background()
	readAll := func(tty unsafe.Pointer) string {
		var out strings.Builder
		for i := 0; i < 4; i++ {
			buf := make([]byte, 64)
			n, err := ttyRead(tty, ctx, usermem.BytesIOSequence(buf))
			fmt.Fprintf(&out, "[%q %s]", buf[:n], bootErr(err))
			if err != nil {
				break
			}
		}
		return out.String()
	}
	noncanon := linux.DefaultReplicaTermios
	noncanon.LocalFlags &^= linux.ICANON
	noecho := linux.DefaultReplicaTermios
	noecho.LocalFlags &^= linux.ECHO | linux.ECHOCTL
	noecho.LocalFlags |= linux.ECHONL
	strip := linux.DefaultReplicaTermios
	strip.InputFlags |= linux.ISTRIP | linux.IUCLC | linux.IGNCR
	noutf8 := linux.DefaultReplicaTermios
	noutf8.InputFlags &^= linux.IUTF8
	for _, c := range []struct {
		name   string
		raw    bool
		termio *linux.KernelTermios
		inputs []string
	}{
		{"erase", true, nil, []string{"ab\x7fc\n"}},
		{"backspace", true, nil, []string{"ab\bc\r"}},
		{"werase", true, nil, []string{"hello wor_ld\x17x\n"}},
		{"kill", true, nil, []string{"abc\x15def\n"}},
		{"eof-empty", true, nil, []string{"\x04"}},
		{"eof-line", true, nil, []string{"xy\x04"}},
		{"intr", true, nil, []string{"ab\x03", "c\n"}},
		{"quit-susp", true, nil, []string{"\x1c\x1a\n"}},
		{"control-echo", true, nil, []string{"a\x01\t\x7f\x7f\n"}},
		{"utf8-erase", true, nil, []string{"x\xc3\xa9\x7f\n"}},
		{"noutf8-erase", true, &noutf8, []string{"x\xc3\xa9\x7f\n"}},
		{"noncanon", true, &noncanon, []string{"ab\x7f", "\n"}},
		{"noecho", true, &noecho, []string{"secret\n"}},
		{"strip", true, &strip, []string{"AB\xe1\r\n"}},
		{"partial-line", true, nil, []string{"pending"}},
		{"cooked-host", false, nil, []string{"ab\x7fc\n\x03"}},
	} {
		tty := newTTYState(nil, nil, c.raw, 0, 0)
		if c.termio != nil {
			ttySetTermios(tty, *c.termio, false)
		}
		fmt.Fprintf(&b, "tty %s", c.name)
		for _, in := range c.inputs {
			keep, _, echo := ttyConsumeInputState(tty, []byte(in))
			fmt.Fprintf(&b, " in=%q keep=%t echo=%q", in, keep, echo)
		}
		fmt.Fprintf(&b, " read=%s\n", readAll(tty))
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "boot.txt"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}
