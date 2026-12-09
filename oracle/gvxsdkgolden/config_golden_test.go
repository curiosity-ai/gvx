// Package gvxsdkgolden writes the golden vectors of the pure logic of
// pkg/gvx: Config normalization, the mount, volume, tmpfs, unix forward, and
// port forward parsers, the resource parsers, user resolution, command and
// environment composition, the ELF checks, and the backend selection. It is
// a separate test binary because pkg/gvx registers syscall tables and
// process-wide runtime state in init.
//
// Unexported functions are reached with go:linkname. Their structs are
// mirrored here with the same layout.
package gvxsdkgolden

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	_ "unsafe" // for go:linkname

	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/gvx/control"
	"z.gfire.dev/gvx/pkg/gvx/tuning"
	"z.gfire.dev/gvx/pkg/hostlockdown"
	"z.gfire.dev/gvx/pkg/netbackend"
	"z.gfire.dev/gvx/pkg/oci"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/platform/whpx"
)

type execUser struct {
	UID, GID  uint32
	ExtraGIDs []uint32
	Home      string
}

type hostIdentity struct {
	uid, gid uint32
	groups   []uint32
}

type commandSource struct {
	Argv          []string
	Entrypoint    []string
	EntrypointSet bool
	Cmd           []string
}

type guestEnvDefaults struct {
	Home     string
	Hostname string
	TTY      bool
}

type loadSegment struct {
	index  int
	flags  uint32
	offset uint64
	vaddr  uint64
	memsz  uint64
}

type opener func() (platform.Platform, string, error)

type openedPlatform struct {
	plat         platform.Platform
	name         string
	fallbackFrom error
}

//go:linkname guestCPUs z.gfire.dev/gvx/pkg/gvx.guestCPUs
func guestCPUs(quotaMillis int64, hostCPUs int) int

//go:linkname validateGuestPath z.gfire.dev/gvx/pkg/gvx.validateGuestPath
func validateGuestPath(p string) error

//go:linkname parseTmpfsSize z.gfire.dev/gvx/pkg/gvx.parseTmpfsSize
func parseTmpfsSize(s string) (int64, error)

//go:linkname parseVolumeSize z.gfire.dev/gvx/pkg/gvx.parseVolumeSize
func parseVolumeSize(s string) (int64, error)

//go:linkname splitUserSpec z.gfire.dev/gvx/pkg/gvx.splitUserSpec
func splitUserSpec(spec string) (string, string, bool, error)

//go:linkname resolveExecUser z.gfire.dev/gvx/pkg/gvx.resolveExecUser
func resolveExecUser(spec string, passwd, group []byte) (execUser, error)

//go:linkname hostExecUser z.gfire.dev/gvx/pkg/gvx.hostExecUser
func hostExecUser(id hostIdentity, passwd []byte) execUser

//go:linkname buildHostIdentity z.gfire.dev/gvx/pkg/gvx.buildHostIdentity
func buildHostIdentity(euid, egid int, groups []int, groupsErr error) (hostIdentity, error)

//go:linkname hostsWithEntries z.gfire.dev/gvx/pkg/gvx.hostsWithEntries
func hostsWithEntries(hosts []byte, hostname string) []byte

//go:linkname composeCommand z.gfire.dev/gvx/pkg/gvx.composeCommand
func composeCommand(img oci.RuntimeConfig, src commandSource) ([]string, error)

//go:linkname mergeEnv z.gfire.dev/gvx/pkg/gvx.mergeEnv
func mergeEnv(base, overrides []string) ([]string, error)

//go:linkname finalizeEnv z.gfire.dev/gvx/pkg/gvx.finalizeEnv
func finalizeEnv(env []string, d guestEnvDefaults) []string

//go:linkname parseLoadSegments z.gfire.dev/gvx/pkg/gvx.parseLoadSegments
func parseLoadSegments(header []byte) (uint16, []loadSegment, bool)

//go:linkname nonPIEHint z.gfire.dev/gvx/pkg/gvx.nonPIEHint
func nonPIEHint(header []byte, guestMin uint64, goos string) string

//go:linkname validateELF64Arch z.gfire.dev/gvx/pkg/gvx.validateELF64Arch
func validateELF64Arch(elfData []byte, arch string) error

//go:linkname linuxSystrapFailureHint z.gfire.dev/gvx/pkg/gvx.linuxSystrapFailureHint
func linuxSystrapFailureHint(err error, apparmorLabel string, ptraceScope int) string

//go:linkname platformFailureHint z.gfire.dev/gvx/pkg/gvx.platformFailureHint
func platformFailureHint(goos string, err error) string

//go:linkname parseEnforcingAppArmorLabel z.gfire.dev/gvx/pkg/gvx.parseEnforcingAppArmorLabel
func parseEnforcingAppArmorLabel(raw string) (string, bool, bool)

//go:linkname securityPostureFor z.gfire.dev/gvx/pkg/gvx.securityPostureFor
func securityPostureFor(goos, platName string, lockdown hostlockdown.Status) gvx.SecurityPosture

//go:linkname openAutoForOSWithHint z.gfire.dev/gvx/pkg/gvx.openAutoForOSWithHint
func openAutoForOSWithHint(goos string, hardware, fallback opener, allowUnconfinedSystrap bool, hintFn func(string, error) string) (openedPlatform, error)

//go:linkname restorePlatform z.gfire.dev/gvx/pkg/gvx.restorePlatform
func restorePlatform(goos string, requested gvx.PlatformType, manifestPlatform string, allowUnconfinedSystrap bool) (gvx.PlatformType, error)

//go:linkname wireGuardPeerPort z.gfire.dev/gvx/pkg/gvx.wireGuardPeerPort
func wireGuardPeerPort(endpoint string) (uint16, error)

//go:linkname reportedMemory z.gfire.dev/gvx/pkg/gvx.reportedMemory
func reportedMemory(configured int64, hostRAM uint64) uint64

//go:linkname effectiveMemoryLimit z.gfire.dev/gvx/pkg/gvx.effectiveMemoryLimit
func effectiveMemoryLimit(configured int64, hostRAM uint64, t tuning.Values) (uint64, time.Duration)

//go:linkname restoreFileLimit z.gfire.dev/gvx/pkg/gvx.restoreFileLimit
func restoreFileLimit(restoreLimit, savedLimit uint64) uint64

//go:linkname defaultVolumeDirFor z.gfire.dev/gvx/pkg/gvx.defaultVolumeDirFor
func defaultVolumeDirFor(goos string, getenv func(string) string, userHomeDir func() (string, error)) (string, error)

//go:linkname normalizeWithMode z.gfire.dev/gvx/pkg/gvx.(*Config).normalizeWithMode
func normalizeWithMode(c *gvx.Config, hasManifestLayers bool) error

// out collects the golden lines: op, input JSON, result JSON.
type out struct {
	b    strings.Builder
	repl func(string) string
}

func (o *out) rec(op string, in, res any) {
	ib, err := json.Marshal(in)
	if err != nil {
		panic(err)
	}
	rb, err := json.Marshal(res)
	if err != nil {
		panic(err)
	}
	s := op + "\t" + string(ib) + "\t" + string(rb) + "\n"
	if o.repl != nil {
		s = o.repl(s)
	}
	o.b.WriteString(s)
}

// errRes is the result of a call that failed.
type errRes struct {
	Err string   `json:"err"`
	Is  []string `json:"is,omitempty"`
}

var sentinels = []struct {
	name string
	err  error
}{
	{"invalid", gvx.ErrInvalidConfig},
	{"ephemeral", gvx.ErrCheckpointEphemeralVolume},
	{"platform", gvx.ErrPlatformUnavailable},
	{"notexist", fs.ErrNotExist},
}

func errOf(err error) errRes {
	r := errRes{Err: err.Error()}
	for _, s := range sentinels {
		if errors.Is(err, s.err) {
			r.Is = append(r.Is, s.name)
		}
	}
	return r
}

func res(v any, err error) any {
	if err != nil {
		return errOf(err)
	}
	return map[string]any{"ok": v}
}

func TestGoldenGvxConfig(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_GVXSDK")
	if dir == "" {
		t.Skip("GVX_GOLDEN_GVXSDK is not set")
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("the golden vectors are linux/amd64")
	}
	tmp, err := os.MkdirTemp("", "gvx2-golden-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmp)
	tmp, err = filepath.EvalSymlinks(tmp)
	if err != nil {
		t.Fatal(err)
	}
	mkFixture(t, tmp)
	o := &out{repl: func(s string) string { return strings.ReplaceAll(s, tmp, "$T") }}

	parsers(o)
	users(o)
	commands(o)
	elfs(o)
	platforms(o)
	configs(o, tmp)

	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.txt"), []byte(o.b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

// mkFixture builds the host tree that mount validation inspects. The C#
// test builds the same tree (GvxSdkGoldenTests.MakeFixture).
func mkFixture(t *testing.T, tmp string) {
	for _, d := range []string{"dir", "dir/sub", "meta", "vols", "vols/legacy"} {
		if err := os.MkdirAll(filepath.Join(tmp, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"file", "dir/inner", "vols/img.ext4"} {
		if err := os.WriteFile(filepath.Join(tmp, f), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Mkfifo(filepath.Join(tmp, "fifo"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("dir", filepath.Join(tmp, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(tmp, "missing"), filepath.Join(tmp, "dangling")); err != nil {
		t.Fatal(err)
	}
}

func parsers(o *out) {
	for _, s := range []string{
		"/run/a.sock=/tmp/h.sock", " /run/a.sock = /tmp/h.sock ,uid=1000,gid=2000,mode=0600",
		"/run/a.sock", "run/a.sock=/x", "/run/a.sock=", "/run/a.sock=/x,uid", "/run/a.sock=/x,uid=-1",
		"/run/a.sock=/x,gid=4294967296", "/run/a.sock=/x,mode=0", "/run/a.sock=/x,mode=1000", "/run/a.sock=/x,mode=9",
		"/run/a.sock=/x,MODE=777", "/run/a.sock=/x,foo=1", "/run/a.sock=/x,,uid=5,", "/proc/a=/x", "/a/../b=/x",
		"/" + strings.Repeat("a", 107) + "=/x", "/" + strings.Repeat("a", 106) + "=/x",
	} {
		uf, err := gvx.ParseUnixForward(s)
		o.rec("unixforward", s, res(map[string]any{"guest": uf.GuestPath, "host": uf.HostSocket, "uid": uf.UID, "gid": uf.GID, "mode": uf.Mode}, err))
	}
	for _, s := range []string{
		"8080", "8080:80", "127.0.0.1:8080:80/udp", "[::1]:9000:90", "0:80", "8000-8002:9000-9002", "unix:/tmp/s.sock:80",
		"unix:/tmp/h.sock:unix:/run/g.sock", "8080:unix:/run/g.sock", "bad", "1:2:3:4", "70000:80",
	} {
		pfs, err := gvx.ParsePortForwards(s)
		o.rec("portforwards", s, res(pfs, err))
		pf, err := gvx.ParsePortForward(s)
		o.rec("portforward", s, res(pf, err))
	}
	for _, s := range []string{
		"", " ", "0", "0.0", "00", "0m", "6m", "6M", "5m", "512m", "1.5g", "4194304", "6291456", "1t", "1tb", "1kb", "3x", "1e3", ".5g",
		"-1", "1..5m", "9999999999t", "8589934592g", "NaN", "inf", "0x10", "6291456b", "1.5", "m",
	} {
		n, err := gvx.ParseMemory(s)
		o.rec("memory", s, res(n, err))
	}
	for _, s := range []string{"0", "1", "1.5", "0.001", "0.0004", "0.0005", "8", "8.0004", "8.0005", "9", "-1", "x", "", " 2 ", "1e-3", "NaN", "Inf"} {
		n, err := gvx.ParseCPUs(s, 8)
		o.rec("cpus", s, res(n, err))
	}
	for _, q := range []int64{-5, 0, 1, 999, 1000, 1001, 7999, 8000, 9000} {
		for _, h := range []int{0, 1, 8} {
			o.rec("guestcpus", []any{q, h}, map[string]any{"ok": guestCPUs(q, h)})
		}
	}
	for _, s := range []string{"", "022", "0777", "0", "777", "1000", "8", "0o22", " 027 ", "-1", "07777"} {
		n, err := gvx.ParseUmask(s)
		o.rec("umask", s, res(n, err))
	}
	for _, s := range []string{"", "ALWAYS", " never ", "missing", "sometimes"} {
		p, err := gvx.ParsePullPolicy(s)
		o.rec("pullpolicy", s, res(p, err))
	}
	for _, s := range []string{"", "host", "HOST", "portable", "x86-64-v2", " X86-64-V3 ", "armv8.0", "bogus"} {
		p, err := gvx.ParseCPUProfile(s)
		o.rec("cpuprofile", s, res(p, err))
	}
	for _, s := range []string{
		"data:/data", "data:/data:ro", "data:/data:rw", "data:/data:xx", "data:data", "/host:/data", "./rel:/data", `C:\data:/data:ro`,
		"c:/data:ro", "C:/x:/y", "a:b:c:d", ":/data", "data:", "bad name:/d", "-x:/d", "x\\y:/d", "C:", "v.1_2-3:/v",
	} {
		m, err := gvx.ParseVolume(s)
		o.rec("volume", s, res(m, err))
	}
	for _, s := range []string{
		"type=bind,src=/a,dst=/b", "type=bind,source=/a,target=/b,readonly", "type=bind,src=/a,dst=/b,ro=false", "type=bind,src=/a,dst=/b,ro=maybe",
		"src=vol,dst=/v", "src=vol,dst=/v,size=64m", "src=vol,dst=/v,size=64m,size=1g", "src=vol,dst=/v,size=", "src=vol,dst=/v,size=10m",
		"src=vol,dst=/v,size=16mib", "src=vol,dst=/v,size=1x", "src=vol,dst=/v,size=0", "dst=/e,ephemeral", "dst=/e,ephemeral=1",
		"dst=/e,ephemeral,ephemeral", "src=a,dst=/e,ephemeral", "dst=/e,ephemeral,ro", "src=/img.ext4,dst=/v", "src=/img,dst=/v,driver=hostfs",
		"src=vol,dst=/v,driver=hostfs,symlinks=contained", "src=vol,dst=/v,driver=zfs", "type=tmpfs,dst=/t,driver=ext4lite",
		"type=tmpfs,dst=/t", "type=tmpfs,dst=/t,tmpfs-size=1m", "type=tmpfs,dst=/t,tmpfs-size=0", "type=tmpfs,src=x,dst=/t",
		"type=overlay,src=base,dst=/o", "type=overlay,src=base,dst=/o,upper=up", "type=overlay,src=base,dst=/o,upper=base",
		"type=overlay,src=base,dst=/o,upper=", "type=overlay,src=base,dst=/o,upper=/u/", "type=overlay,src=base,dst=/o,upper=/u.ext4,ro",
		"type=overlay,src=/lower/,dst=/o", "type=overlay,src=/tmp,dst=/o", "type=overlay,src=/nonexistent/x,dst=/o",
		"type=overlay,src=/a.ext4,dst=/o,driver=ext4lite", "type=overlay,src=/a/,dst=/o,driver=ext4lite", "type=overlay,src=base,dst=/o,driver=hostfs",
		"type=overlay,src=/l,dst=/o,driver=hostfs,symlinks=host,perms=host", "type=overlay,src=base,dst=/o,perms=host",
		"type=overlay,src=base,dst=/o,scratch", "type=overlay,src=base,dst=/o,scratch,ro", "type=volume,src=v,dst=/v,scratch",
		"type=overlay,src=base,dst=/proc/x", "type=overlay,dst=/o", "type=overlay,src=base,dst=/o,tmpfs-size=2g",
		"type=overlay,src=base,dst=/o,upper=u,tmpfs-size=2g", "type=bind,src=/a,dst=/b,meta-dir=/m", "type=bind,src=/a,dst=/b,meta-dir=",
		"type=bind,src=/a,dst=/b,meta-dir=/m,meta-dir=/n", "type=bind,src=/a,dst=/b,perms=host,meta-dir=/m",
		"type=bind,src=/a,dst=/b,perms=host,symlinks=virtual", "type=bind,src=/a,dst=/b,perms=weird", "type=bind,src=/a,dst=/b,symlinks=weird",
		"type=bind,src=/a,dst=/b,symlinks=", "type=bind,src=/a,dst=/b,symlinks=host", "type=bind,src=/a,dst=/b,symlinks=host,symlinks=host",
		"type=bind,dst=/b", "src=vol", "type=weird,dst=/x", "type=bind,src=/a,dst=/b,foo=bar", `"type=bind,src=/a",dst=/b`,
		`type=bind,"src=/a,b",dst=/c`, `type=bind,src="/a",dst=/b`, `type=bind,src=/a"b,dst=/c`, `"unterminated,dst=/b`, "", "\n\ntype=tmpfs,dst=/t",
		"type=bind,src=/a,dst=/b\r\n", "src=/img.ext4,dst=/v,symlinks=host", "type=volume,dst=/v,upper=x", "type=bind,src=/a,dst=/b,size=1g",
		"type=volume,src=vol,dst=/v,ephemeral,driver=hostfs", "type=volume,src=vol,dst=/v,perms=host,size=32m",
		"type=overlay,src=base,dst=/o,meta-dir=/m", "type=tmpfs,dst=/t,symlinks=host", "TYPE=Tmpfs,DST=/t", " type = bind ,src=/a,dst=/b",
		"type=overlay,src=/lo.ext4,dst=/o,upper=/lo.ext4", "type=overlay,src=a b,dst=/o", "type=overlay,src=base,dst=/o,upper=b c",
	} {
		m, err := gvx.ParseMount(s)
		o.rec("mount", s, res(m, err))
	}
	for _, s := range []string{"/t", "/t:size=1m", "/t:ro", "/t:rw,ro", "/t:ro,rw", "/t:size", "/t:size=0", "/t:size=1x", "/t:foo", ":ro", "/t:", "/t:size=8g, ro"} {
		m, err := gvx.ParseTmpfs(s)
		o.rec("tmpfs", s, res(m, err))
	}
	for _, s := range []string{"/h:/g", "/h:/g:ro", "/h:/g:READONLY", "/h:/g:rw", "/h:/g:x", "", " ", "/h", " /h : /g ", `C:\h:/g`} {
		m, err := gvx.ParseServeMount(s)
		o.rec("servemount", s, res(m, err))
	}
	for _, s := range []string{"/a", "a", "/a/", "/a//b", "/a/./b", "/", "/proc", "/proc/x", "/procx", "/sys/a", "/dev", "/dev/shm", "/dev/shm/x", "/dev/x", "/workspace"} {
		o.rec("guestpath", s, res(true, validateGuestPath(s)))
	}
	for _, s := range []string{"1", "1b", "1k", "1m", "1g", "1t", "0", "-1", "", "k", "9223372036854775807", "9223372036854775807k", "8589934591g", "8589934592g", " 2M "} {
		n, err := parseTmpfsSize(s)
		o.rec("tmpfssize", s, res(n, err))
	}
	for _, s := range []string{"16m", "16mib", "32MB", "1g", "64t", "65t", "17m", "15m", "0", "", "x", "1x", "16", "16777216", "16777216b", "9999999999999t", "1kib"} {
		n, err := parseVolumeSize(s)
		o.rec("volumesize", s, res(n, err))
	}
	o.rec("hostdns", []string{"8.8.8.8", "", " 1.1.1.1:5353 ", "[::1]:53", "::1"}, res(gvx.ParseHostDNSServers([]string{"8.8.8.8", "", " 1.1.1.1:5353 ", "[::1]:53", "::1"})))
	o.rec("hostdns", []string{"8.8.8.8", "bogus"}, res(gvx.ParseHostDNSServers([]string{"8.8.8.8", "bogus"})))
	for _, e := range []string{"", "host:51820", "host:0", "host:x", "host", "[::1]:65535", "1.2.3.4:65536"} {
		p, err := wireGuardPeerPort(e)
		o.rec("wgport", e, res(p, err))
	}
	for _, c := range [][2]int64{{0, 0}, {100, 0}, {0, 1000}, {100, 1000}, {2000, 1000}, {-1, 1000}} {
		o.rec("reportedmem", c, map[string]any{"ok": reportedMemory(c[0], uint64(c[1]))})
		lim, iv := effectiveMemoryLimit(c[0], uint64(c[1]), tuning.Values{})
		o.rec("effectivemem", c, map[string]any{"ok": []any{lim, int64(iv)}})
	}
	for _, c := range [][2]uint64{{0, 0}, {1, 0}, {0, 5}, {1 << 30, 1 << 31}} {
		o.rec("restorefilelimit", c, map[string]any{"ok": restoreFileLimit(c[0], c[1])})
	}
	type vdCase struct {
		Goos, Local, XDG, Home string
		HomeErr               bool
	}
	for _, c := range []vdCase{
		{"windows", `C:\Users\a\AppData\Local`, "", "", false}, {"windows", "", "", "/h", false},
		{"linux", "", "/xdg", "/h", false}, {"linux", "", "rel", "/h", false}, {"linux", "", "", "/h", false},
		{"linux", "", "", "", true}, {"darwin", "", "/xdg", "/Users/a", false}, {"android", "", "", "/data", false},
	} {
		getenv := func(k string) string {
			switch k {
			case "LOCALAPPDATA":
				return c.Local
			case "XDG_DATA_HOME":
				return c.XDG
			}
			return ""
		}
		home := func() (string, error) {
			if c.HomeErr {
				return "", errors.New("$HOME is not defined")
			}
			return c.Home, nil
		}
		d, err := defaultVolumeDirFor(c.Goos, getenv, home)
		o.rec("volumedirfor", c, res(d, err))
	}
}

func users(o *out) {
	passwd := []byte("root:x:0:0:root:/root:/bin/sh\n# comment\n\nbad\nalice:x:1000:1000::/home/alice:/bin/sh\r\nbob:x:1001:100:Bob:/home/bob:/bin/sh\n" +
		"  carol:x:4294967294:5:c:/c:/bin/sh  \nbig:x:4294967295:5:b:/b:/x\nshort:x:7:7:s\nneg:x:-1:0::/n:/x\n:x:9:9::/e:/x\nnohome:x:1002:1002:::\n")
	group := []byte("root:x:0:\nwheel:x:10:alice, bob ,\nusers:x:100:alice\nstaff:x:20:bob\nalice:x:1000:\ndev:x:30: alice\nbadgid:x:abc:alice\n:x:40:alice\nshort:x\nother:x:50\n")
	for _, s := range []string{"", "0", "root", "alice", "bob", "carol", "1001", "1000:10", "alice:wheel", "alice:staff", "bob:99", "alice:nogroup",
		"nobody", "12345", "12345:6", "4294967295", "4294967294", "99999999999", "alice:4294967295", ":g", "u:", "a:b:c", "nohome", "big", "0:0"} {
		u, err := resolveExecUser(s, passwd, group)
		o.rec("execuser", s, res(u, err))
		a, b, c, err := splitUserSpec(s)
		o.rec("splituser", s, res([]any{a, b, c}, err))
	}
	u, err := resolveExecUser("", []byte("toor:x:0:0::/toor:/bin/sh\n"), nil)
	o.rec("execuser-otherroot", "", res(u, err))
	u, err = resolveExecUser("", nil, nil)
	o.rec("execuser-empty", "", res(u, err))
	long := []byte("x:x:5:5::/" + strings.Repeat("a", 70000) + ":/sh\nlate:x:6:6::/late:/sh\n")
	u, err = resolveExecUser("late", long, nil)
	o.rec("execuser-longline", "late", res(u, err))
	type hid struct {
		UID, GID int
		Groups   []int
		Err      bool
	}
	for _, c := range []hid{{0, 0, nil, false}, {1000, 1000, []int{1000, 10, 10, 20}, false}, {-1, 0, nil, false}, {0, 4294967295, nil, false},
		{0, 0, []int{5, -3}, false}, {0, 0, nil, true}, {4294967294, 1, []int{4294967296}, false}} {
		var gerr error
		if c.Err {
			gerr = errors.New("getgroups: operation not permitted")
		}
		id, err := buildHostIdentity(c.UID, c.GID, c.Groups, gerr)
		if err != nil {
			o.rec("hostidentity", c, errOf(err))
			continue
		}
		o.rec("hostidentity", c, map[string]any{"ok": []any{id.uid, id.gid, id.groups}})
		o.rec("hostexecuser", c, map[string]any{"ok": hostExecUser(id, passwd)})
	}
	for _, c := range []struct{ Hosts, Name string }{
		{"", "gvx"}, {"127.0.0.1 localhost\n", "gvx"}, {"127.0.0.1 localhost", "gvx"}, {"10.0.2.15 GVX # me\n", "gvx"},
		{"1.2.3.4 a host.docker.internal\n", "box"}, {"# 1.2.3.4 gvx\n", "gvx"}, {"gvx\n", "gvx"}, {"1.1.1.1\tfoo\u00a0gvx\n", "gvx"},
		{"1.1.1.1 \u00c9T\n", "\u00e9t"}, {"1.1.1.1 a\r\n", "a"},
	} {
		o.rec("hosts", c, map[string]any{"ok": string(hostsWithEntries([]byte(c.Hosts), c.Name))})
	}
}

func commands(o *out) {
	type cc struct {
		ImgEntry, ImgCmd []string
		Src              commandSource
	}
	for _, c := range []cc{
		{[]string{"/ep"}, []string{"a"}, commandSource{}},
		{[]string{"/ep"}, []string{"a"}, commandSource{Argv: []string{"x", "y"}}},
		{[]string{"/ep"}, []string{"a"}, commandSource{EntrypointSet: true, Entrypoint: []string{"/new"}}},
		{[]string{"/ep"}, []string{"a"}, commandSource{EntrypointSet: true}},
		{[]string{"/ep"}, []string{"a"}, commandSource{EntrypointSet: true, Cmd: []string{"c"}}},
		{[]string{"/ep"}, []string{"a"}, commandSource{Cmd: []string{"c", "d"}}},
		{nil, nil, commandSource{}},
		{nil, []string{"sh"}, commandSource{}},
		{nil, nil, commandSource{Argv: []string{}}},
	} {
		argv, err := composeCommand(oci.RuntimeConfig{Entrypoint: c.ImgEntry, Cmd: c.ImgCmd}, c.Src)
		o.rec("command", c, res(argv, err))
	}
	for _, c := range [][2][]string{
		{{"A=1", "B=2"}, {"B=3", "C=4"}},
		{{"A=1", "A=2", "noeq"}, {"A=9"}},
		{nil, {"X="}},
		{{"A=1"}, {"=x"}},
		{{"A=1"}, {"bad"}},
		{{"A=1"}, {"B=1", "B=2"}},
	} {
		env, err := mergeEnv(c[0], c[1])
		o.rec("mergeenv", c, res(env, err))
	}
	for _, c := range []struct {
		Env []string
		D   guestEnvDefaults
	}{
		{nil, guestEnvDefaults{Home: "/root", Hostname: "gvx"}},
		{[]string{"PATH=/x", "HOME=/h"}, guestEnvDefaults{Home: "/root", Hostname: "gvx", TTY: true}},
		{[]string{"TERM=dumb"}, guestEnvDefaults{TTY: true}},
		{[]string{"weird"}, guestEnvDefaults{Home: ""}},
	} {
		o.rec("finalizeenv", c, map[string]any{"ok": finalizeEnv(c.Env, c.D)})
	}
}

// elfFile builds a little-endian ELF64 (or ELF32) file with the given program
// and section headers.
func elfFile(class byte, data byte, typ, machine uint16, phdrs [][]uint64, sections [][]uint64, shstrndx uint16, tail []byte) []byte {
	b := make([]byte, 64)
	copy(b, "\x7fELF")
	b[4], b[5], b[6] = class, data, 1
	bo := binary.ByteOrder(binary.LittleEndian)
	if data == 2 {
		bo = binary.BigEndian
	}
	bo.PutUint16(b[16:], typ)
	bo.PutUint16(b[18:], machine)
	bo.PutUint32(b[20:], 1)
	bo.PutUint64(b[32:], 64)
	bo.PutUint16(b[54:], 56)
	bo.PutUint16(b[56:], uint16(len(phdrs)))
	for _, p := range phdrs {
		ph := make([]byte, 56)
		bo.PutUint32(ph[0:], uint32(p[0]))
		bo.PutUint32(ph[4:], uint32(p[1]))
		bo.PutUint64(ph[8:], p[2])
		bo.PutUint64(ph[16:], p[3])
		bo.PutUint64(ph[32:], p[4])
		bo.PutUint64(ph[40:], p[5])
		b = append(b, ph...)
	}
	if len(sections) > 0 {
		bo.PutUint64(b[40:], uint64(len(b)))
		bo.PutUint16(b[58:], 64)
		bo.PutUint16(b[60:], uint16(len(sections)))
		bo.PutUint16(b[62:], shstrndx)
		for _, s := range sections {
			sh := make([]byte, 64)
			bo.PutUint32(sh[0:], uint32(s[0]))
			bo.PutUint32(sh[4:], uint32(s[1]))
			bo.PutUint64(sh[8:], s[2])
			bo.PutUint64(sh[24:], s[3])
			bo.PutUint64(sh[32:], s[4])
			b = append(b, sh...)
		}
	}
	return append(b, tail...)
}

func elfs(o *out) {
	load := func(vaddr uint64) []uint64 { return []uint64{1, 5, 0, vaddr, 0x100, 0x100} }
	cases := map[string][]byte{}
	order := []string{}
	add := func(name string, b []byte) {
		cases[name] = b
		order = append(order, name)
	}
	add("exec-low", elfFile(2, 1, 2, 62, [][]uint64{load(0x400000), load(0x10000), {6, 4, 0, 0x40, 0, 0}, {1, 4, 0, 0x5, 0, 0}}, nil, 0, nil))
	add("exec-high", elfFile(2, 1, 2, 62, [][]uint64{load(0x7f0000000000)}, nil, 0, nil))
	add("dyn", elfFile(2, 1, 3, 62, [][]uint64{load(0)}, nil, 0, nil))
	add("exec-noload", elfFile(2, 1, 2, 62, [][]uint64{{6, 4, 0, 0x40, 0, 0}}, nil, 0, nil))
	add("arm64", elfFile(2, 1, 2, 183, [][]uint64{load(0x10000)}, nil, 0, nil))
	add("i386", elfFile(1, 1, 2, 3, nil, nil, 0, nil))
	add("bigendian", elfFile(2, 2, 2, 62, nil, nil, 0, nil))
	add("unknownmachine", elfFile(2, 1, 2, 0x3e00, nil, nil, 0, nil))
	add("machine-gap", elfFile(2, 1, 2, 66, nil, nil, 0, nil))
	trunc := elfFile(2, 1, 2, 62, [][]uint64{load(0x400000)}, nil, 0, nil)
	add("truncated-ph", trunc[:100])
	add("short", []byte("\x7fELF\x02\x01\x01"))
	add("badmagic", []byte("MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00"))
	bad := elfFile(2, 1, 2, 62, nil, nil, 0, nil)
	bad[4] = 7
	add("badclass", bad)
	bad = elfFile(2, 1, 2, 62, nil, nil, 0, nil)
	bad[5] = 9
	add("baddata", bad)
	bad = elfFile(2, 1, 2, 62, nil, nil, 0, nil)
	bad[6] = 2
	add("badversion", bad)
	bad = elfFile(2, 1, 2, 62, nil, nil, 0, nil)
	bad[20] = 5
	add("mismatchversion", bad)
	bad = elfFile(2, 1, 2, 62, nil, nil, 0, nil)
	bad[54] = 8
	bad[56] = 1
	add("phentsize", bad)
	shstr := []byte("\x00.shstrtab\x00.text\x00")
	base := 64 + 56 + 2*64
	add("sections-ok", elfFile(2, 1, 2, 62, [][]uint64{load(0x400000)}, [][]uint64{{0, 0, 0, 0, 0}, {1, 3, 0, uint64(base), uint64(len(shstr))}}, 1, shstr))
	add("sections-badname", elfFile(2, 1, 2, 62, [][]uint64{load(0x400000)}, [][]uint64{{99, 0, 0, 0, 0}, {1, 3, 0, uint64(base), uint64(len(shstr))}}, 1, shstr))
	add("sections-nottab", elfFile(2, 1, 2, 62, [][]uint64{load(0x400000)}, [][]uint64{{0, 0, 0, 0, 0}, {1, 1, 0, uint64(base), uint64(len(shstr))}}, 1, shstr))
	add("sections-strpast", elfFile(2, 1, 2, 62, [][]uint64{load(0x400000)}, [][]uint64{{0, 0, 0, 0, 0}, {1, 3, 0, uint64(base), 999}}, 1, shstr))
	add("sections-badndx", elfFile(2, 1, 2, 62, [][]uint64{load(0x400000)}, [][]uint64{{0, 0, 0, 0, 0}}, 3, nil))
	add("sections-cut", elfFile(2, 1, 2, 62, [][]uint64{load(0x400000)}, [][]uint64{{0, 0, 0, 0, 0}, {1, 3, 0, uint64(base), 4}}, 1, nil)[:base-10])
	add("sections-negoff", elfFile(2, 1, 2, 62, nil, [][]uint64{{0, 0, 0, 1 << 63, 0}}, 0, nil))
	add("sections-typetail", elfFile(2, 1, 2, 62, nil, [][]uint64{{0, 0x60000003, 0, 0, 0}, {1, 0x6ffffff4, 0, uint64(64 + 2*64), uint64(len(shstr))}}, 1, shstr))
	ph := elfFile(2, 1, 2, 62, [][]uint64{{1, 5, 1 << 63, 0, 0, 1}}, nil, 0, nil)
	add("ph-negoff", ph)
	// Extended numbering through the section header at index 0.
	ext := func(shnum, phnum, shstrndx uint16, typ uint32, size uint64, link, info uint32) []byte {
		b := elfFile(2, 1, 2, 62, nil, [][]uint64{{0, uint64(typ), 0, 0, size}}, 0, nil)
		shoff := binary.LittleEndian.Uint64(b[40:])
		binary.LittleEndian.PutUint16(b[56:], phnum)
		binary.LittleEndian.PutUint16(b[60:], shnum)
		binary.LittleEndian.PutUint16(b[62:], shstrndx)
		binary.LittleEndian.PutUint32(b[shoff+40:], link)
		binary.LittleEndian.PutUint32(b[shoff+44:], info)
		return b
	}
	add("ext-shnum-small", ext(0, 0, 0, 0, 5, 0, 0))
	add("ext-shnum-big", ext(0, 0, 0, 0, 0x10000, 0, 0))
	add("ext-type", ext(0, 0, 0, 1, 0x10000, 0, 0))
	add("ext-phnum-badinfo", ext(1, 0xffff, 0, 0, 0, 0, 5))
	add("ext-phnum-big", ext(1, 0xffff, 0, 0, 0, 0, 0x10000))
	add("ext-xindex-low", ext(0, 0, 0xffff, 0, 0xff00, 7, 0))
	add("ext-xindex-high", ext(0, 0, 0xffff, 0, 0xff00, 0xff01, 0))
	add("ext-xindex-past", ext(0, 0, 0xffff, 0, 0xff00, 0xff00, 0))
	add("ext-cut", ext(0, 0, 0, 0, 0x10000, 0, 0)[:64+20])
	for _, name := range order {
		b := cases[name]
		ft, segs, ok := parseLoadSegments(b)
		var sl [][]uint64
		for _, s := range segs {
			sl = append(sl, []uint64{uint64(s.index), uint64(s.flags), s.offset, s.vaddr, s.memsz})
		}
		o.rec("loadsegs", name, map[string]any{"ok": []any{ft, sl, ok}, "hex": fmt.Sprintf("%x", b)})
		o.rec("nonpie", name, map[string]any{"ok": []string{nonPIEHint(b, 0x100000, "linux"), nonPIEHint(b, 0x100000, "darwin"), nonPIEHint(b, 0x100000, "windows")}})
		for _, arch := range []string{"amd64", "arm64", "riscv64"} {
			o.rec("elfarch", []string{name, arch}, res(true, validateELF64Arch(b, arch)))
		}
	}
}

type fakePlat struct{ platform.Platform }

func platforms(o *out) {
	errPerm := &os.PathError{Op: "open", Path: "/proc/self/x", Err: syscall.EPERM}
	errs := map[string]error{
		"nil":      nil,
		"plain":    errors.New("stub failed"),
		"ptrace":   errors.New("systrap: PTRACE_SEIZE failed"),
		"died":     errors.New("Subprocess Died early"),
		"eperm":    fmt.Errorf("start: %w", errPerm),
		"opnotp":   errors.New("operation not permitted"),
		"kvm":      errors.New("gvx: kvm backend: permission denied"),
		"devkvm":   errors.New("open /dev/kvm: permission denied"),
		"whpx":     fmt.Errorf("%w: the host is not Windows", whpx.ErrUnsupported),
		"hvdenied": errors.New("hvf: hv_vm_create: HV_DENIED"),
		"hverror":  errors.New("hvf: HV_ERROR"),
		"hvunsup":  errors.New("hvf: HV_UNSUPPORTED"),
		"hvnodev":  errors.New("HV_NO_DEVICE"),
	}
	names := []string{"nil", "plain", "ptrace", "died", "eperm", "opnotp", "kvm", "devkvm", "whpx", "hvdenied", "hverror", "hvunsup", "hvnodev"}
	labels := []string{"", "unconfined", "docker-default (enforce)", "docker-default (complain)", "unconfined (enforce)", " (enforce)", "a//&b (enforce)",
		"a//&unconfined (enforce)", "a (enforce)//&b (complain)", "a (complain)//&unconfined", "a (complain)//&b (enforce)", "a//&b", "a (enforce)//&b",
		"system_u:object_r:x:s0", "cri-containerd.apparmor.d (enforce)\n\x00", "a (enforce)//&//&unconfined (kill)", "x (kill)"}
	for _, l := range labels {
		p, su, en := parseEnforcingAppArmorLabel(l)
		o.rec("apparmor", l, map[string]any{"ok": []any{p, su, en}})
	}
	for _, n := range names {
		for _, l := range []string{"", "docker-default (enforce)", "a//&unconfined (enforce)", "a//&b (enforce)"} {
			for _, sc := range []int{-1, 1, 2, 3} {
				o.rec("systraphint", []any{n, l, sc}, map[string]any{"ok": linuxSystrapFailureHint(errs[n], l, sc)})
			}
		}
		for _, goos := range []string{"windows", "darwin", "android"} {
			o.rec("platformhint", []any{goos, n}, map[string]any{"ok": platformFailureHint(goos, errs[n])})
		}
	}
	for _, goos := range []string{"linux", "windows", "darwin"} {
		for _, p := range []string{"whpx", "hvf", "kvm", "systrap", "other"} {
			o.rec("posture", []string{goos, p}, map[string]any{"ok": securityPostureFor(goos, p, hostlockdown.Status{})})
		}
	}
	hint := func(goos string, err error) string {
		if strings.Contains(err.Error(), "hinted") {
			return "fix " + goos
		}
		return ""
	}
	mk := func(name string, errName string) opener {
		return func() (platform.Platform, string, error) {
			if errName == "" {
				return fakePlat{}, name, nil
			}
			return nil, "", errors.New(errName)
		}
	}
	for _, goos := range []string{"windows", "darwin", "linux"} {
		for _, hw := range []string{"", "hw down", "hw hinted"} {
			for _, fb := range []string{"", "fb down", "fb hinted"} {
				for _, allow := range []bool{false, true} {
					op, err := openAutoForOSWithHint(goos, mk("whpx", hw), mk("systrap", fb), allow, hint)
					key := []any{goos, hw, fb, allow}
					if err != nil {
						o.rec("autoplatform", key, errOf(err))
						continue
					}
					fbe := ""
					if op.fallbackFrom != nil {
						fbe = op.fallbackFrom.Error()
					}
					o.rec("autoplatform", key, map[string]any{"ok": []any{op.name, fbe}})
				}
			}
		}
	}
	for _, c := range []struct {
		Goos, Req, Manifest string
		Allow               bool
	}{
		{"linux", "", "", false}, {"linux", "auto", "kvm", false}, {"linux", "systrap", "kvm", false}, {"windows", "", "systrap", false},
		{"windows", "", "systrap", true}, {"windows", "auto", "whpx", false}, {"darwin", "", "hvf", false},
	} {
		p, err := restorePlatform(c.Goos, gvx.PlatformType(c.Req), c.Manifest, c.Allow)
		o.rec("restoreplatform", c, res(p, err))
	}
}

// cfgCase describes one Config for normalization. The C# test builds the
// same Config from the JSON.
type cfgCase struct {
	Platform, NetworkMode, PullPolicy, Architecture, CPUProfile, User, Hostname, Name, ControlPolicy, ControlToken string
	AutoPublishAddr, WorkspacePath, WorkspaceMetaDir, WorkspaceSymlinkMode, WorkspacePermMode, RootVolume       string
	OCIImage, CheckpointDir, VolumeDir, OCICacheDir, WireGuardConfigPath, WorkDir                                string
	HostDNSServers, DynamicPortAddrs, ControlDisable                                                            []string
	Umask                                                                                                       *uint32
	LinkMTU                                                                                                     uint32
	Link, NetRaw, AllowPacketSocketWrite, PublishAll, AutoPublishPorts, DynamicPorts, HostIdentity              bool
	ReadOnlyRoot, IsolateLAN, DisableHostLockdown, Interceptor, Policy, WireGuard                              bool
	TxBPS, RxBPS                                                                                                uint64
	Memory, CPUMillis, Pids                                                                                     int64
	Layers                                                                                                      int
	Listener                                                                                                    string
	PortForwards                                                                                                []gvx.PortForward
	UnixForwards                                                                                                []ufCase
	Mounts                                                                                                      []gvx.Mount
	ServeMounts                                                                                                 []gvx.ServeMount
}

type ufCase struct {
	GuestPath, HostSocket string
	Mode                  uint32
	Dial                  bool
}

func (c cfgCase) config(tmp string) (gvx.Config, func()) {
	cfg := gvx.Config{
		Platform: gvx.PlatformType(c.Platform), NetworkMode: gvx.NetworkMode(c.NetworkMode), PullPolicy: gvx.PullPolicy(c.PullPolicy),
		Architecture: c.Architecture, CPUProfile: gvx.CPUProfile(c.CPUProfile), User: c.User, Hostname: c.Hostname, Name: c.Name,
		ControlPolicy: "", ControlToken: c.ControlToken, AutoPublishAddr: c.AutoPublishAddr, WorkspacePath: c.WorkspacePath,
		WorkspaceMetaDir: c.WorkspaceMetaDir, WorkspaceSymlinkMode: gvx.SymlinkMode(c.WorkspaceSymlinkMode), WorkspacePermMode: gvx.HostPermMode(c.WorkspacePermMode),
		RootVolume: c.RootVolume, OCIImage: c.OCIImage, CheckpointDir: c.CheckpointDir, VolumeDir: c.VolumeDir, OCICacheDir: c.OCICacheDir,
		WireGuardConfigPath: c.WireGuardConfigPath, WorkDir: c.WorkDir, HostDNSServers: c.HostDNSServers, DynamicPortAddrs: c.DynamicPortAddrs,
		ControlDisable: c.ControlDisable, Umask: c.Umask, LinkMTU: c.LinkMTU, NetRaw: c.NetRaw, AllowPacketSocketWrite: c.AllowPacketSocketWrite,
		PublishAll: c.PublishAll, AutoPublishPorts: c.AutoPublishPorts, DynamicPorts: c.DynamicPorts, HostIdentity: c.HostIdentity,
		ReadOnlyRoot: c.ReadOnlyRoot, IsolateLAN: c.IsolateLAN, DisableHostLockdown: c.DisableHostLockdown,
		NetworkBandwidth: netbackend.BandwidthRates{TXBPS: c.TxBPS, RXBPS: c.RxBPS},
		Resources:        gvx.Resources{MemoryBytes: c.Memory, CPUMillis: c.CPUMillis, PidsLimit: c.Pids},
		PortForwards:     c.PortForwards, Mounts: c.Mounts, ServeMounts: c.ServeMounts,
	}
	cfg.ControlPolicy = control.Policy(c.ControlPolicy)
	cleanup := func() {}
	if c.Link {
		a, b := net.Pipe()
		cfg.LinkConn = a
		cleanup = func() { a.Close(); b.Close() }
	}
	if c.Interceptor {
		cfg.StreamInterceptor = func(context.Context, string, net.Conn, net.Conn) error { return nil }
	}
	if c.Policy {
		cfg.NetworkPolicy = &netbackend.NATPolicyConfig{}
	}
	if c.WireGuard {
		cfg.WireGuardConfig = &netbackend.WireGuardConfig{}
	}
	for i := 0; i < c.Layers; i++ {
		cfg.OCILayerTars = append(cfg.OCILayerTars, []byte{})
	}
	for _, u := range c.UnixForwards {
		uf := gvx.UnixForward{GuestPath: u.GuestPath, HostSocket: u.HostSocket, Mode: u.Mode}
		if u.Dial {
			uf.Dial = dialNothing
		}
		cfg.UnixForwards = append(cfg.UnixForwards, uf)
	}
	switch c.Listener {
	case "tcp":
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			panic(err)
		}
		cfg.ControlListener = ln
		prev := cleanup
		cleanup = func() { ln.Close(); prev() }
	case "unix":
		ln, err := net.Listen("unix", filepath.Join(tmp, "ctl.sock"))
		if err != nil {
			panic(err)
		}
		cfg.ControlListener = ln
		prev := cleanup
		cleanup = func() { ln.Close(); prev() }
	}
	return cfg, cleanup
}

func configs(o *out, tmp string) {
	u := func(v uint32) *uint32 { return &v }
	var cases []cfgCase
	add := func(c cfgCase) { cases = append(cases, c) }
	add(cfgCase{})
	add(cfgCase{Platform: "bogus"})
	add(cfgCase{Platform: "kvm", NetworkMode: "none", PullPolicy: " Always ", HostDNSServers: []string{"8.8.8.8", "", "::1"}, Hostname: "box", Name: "c1"})
	add(cfgCase{PullPolicy: "sometimes"})
	add(cfgCase{HostDNSServers: []string{"nope"}})
	add(cfgCase{Architecture: "arm64"})
	add(cfgCase{Architecture: "mips"})
	add(cfgCase{CPUProfile: "bogus"})
	add(cfgCase{CPUProfile: " HOST "})
	add(cfgCase{NetworkMode: "carrier-pigeon"})
	add(cfgCase{NetworkMode: "link"})
	add(cfgCase{NetworkMode: "link", Link: true})
	add(cfgCase{NetworkMode: "link", Link: true, LinkMTU: 67})
	add(cfgCase{NetworkMode: "link", Link: true, LinkMTU: 1400, IsolateLAN: true})
	add(cfgCase{NetworkMode: "link", Link: true, Interceptor: true})
	add(cfgCase{NetworkMode: "link", Link: true, WireGuardConfigPath: "/wg.conf"})
	add(cfgCase{Link: true})
	add(cfgCase{LinkMTU: 1500})
	add(cfgCase{NetworkMode: "none", TxBPS: 1000})
	add(cfgCase{TxBPS: 1000, Interceptor: true})
	add(cfgCase{TxBPS: 1, RxBPS: 1})
	add(cfgCase{NetworkMode: "none", Policy: true})
	add(cfgCase{Policy: true})
	add(cfgCase{NetworkMode: "none", PortForwards: []gvx.PortForward{{HostPort: 1, GuestPort: 2, Protocol: "tcp"}}})
	add(cfgCase{NetworkMode: "none", PortForwards: []gvx.PortForward{{HostSocket: "/h.sock", GuestSocket: "/run/g.sock"}}})
	add(cfgCase{PortForwards: []gvx.PortForward{{GuestSocket: "/run/g.sock", GuestPort: 5}}})
	add(cfgCase{PortForwards: []gvx.PortForward{{GuestSocket: "/run/g.sock", Protocol: "tcp"}}})
	add(cfgCase{PortForwards: []gvx.PortForward{{GuestSocket: "run/g.sock"}}})
	add(cfgCase{PortForwards: []gvx.PortForward{{HostSocket: "/h.sock", GuestPort: 80, Protocol: "udp"}}})
	add(cfgCase{UnixForwards: []ufCase{{GuestPath: "/run/a.sock", Dial: true}, {GuestPath: "/run/a.sock", Dial: true}}})
	add(cfgCase{UnixForwards: []ufCase{{GuestPath: "run/a.sock", Dial: true}}})
	add(cfgCase{UnixForwards: []ufCase{{GuestPath: "/run/a.sock", Mode: 0o1000, Dial: true}}})
	add(cfgCase{UnixForwards: []ufCase{{GuestPath: "/run/a.sock"}}})
	add(cfgCase{UnixForwards: []ufCase{{GuestPath: "/run/a.sock", HostSocket: "/h"}}})
	add(cfgCase{UnixForwards: []ufCase{{GuestPath: "/run/a.sock", HostSocket: "/h"}}, DisableHostLockdown: true})
	add(cfgCase{NetworkMode: "wg"})
	add(cfgCase{NetworkMode: "wg", WireGuardConfigPath: "/wg.conf"})
	add(cfgCase{NetworkMode: "wg", WireGuard: true})
	add(cfgCase{User: "a:b:c"})
	add(cfgCase{User: "1000:100"})
	add(cfgCase{Umask: u(0o1000)})
	add(cfgCase{Umask: u(0o27)})
	add(cfgCase{Name: "-bad"})
	add(cfgCase{Name: "a"})
	add(cfgCase{Hostname: "bad_host"})
	add(cfgCase{Hostname: strings.Repeat("h", 65)})
	add(cfgCase{Memory: -1})
	add(cfgCase{Memory: 1 << 20})
	add(cfgCase{Memory: 6 << 20, CPUMillis: 500, Pids: 100})
	add(cfgCase{Pids: 4*1024*1024 + 1})
	add(cfgCase{ControlPolicy: "readonly"})
	add(cfgCase{ControlPolicy: "weird"})
	add(cfgCase{ControlDisable: []string{"exec", "nonsense"}})
	add(cfgCase{ControlDisable: []string{"exec", "fs.import", " NET "}})
	add(cfgCase{Listener: "tcp"})
	add(cfgCase{Listener: "tcp", ControlToken: "s3cret"})
	add(cfgCase{Listener: "unix"})
	add(cfgCase{AllowPacketSocketWrite: true})
	add(cfgCase{AllowPacketSocketWrite: true, NetRaw: true})
	add(cfgCase{NetworkMode: "none", PublishAll: true})
	add(cfgCase{NetworkMode: "none", AutoPublishPorts: true})
	add(cfgCase{AutoPublishAddr: "127.0.0.2"})
	add(cfgCase{AutoPublishPorts: true, AutoPublishAddr: " ::ffff:10.0.0.1 "})
	add(cfgCase{AutoPublishPorts: true, AutoPublishAddr: "1.2.3.4:80"})
	add(cfgCase{AutoPublishPorts: true, AutoPublishAddr: "fe80::1%eth0"})
	add(cfgCase{NetworkMode: "none", DynamicPorts: true})
	add(cfgCase{NetworkMode: "none", DynamicPortAddrs: []string{"0.0.0.0"}})
	add(cfgCase{DynamicPortAddrs: []string{"0.0.0.0", " 0.0.0.0", "::"}})
	add(cfgCase{DynamicPortAddrs: []string{"x"}})
	add(cfgCase{HostIdentity: true, User: "root"})
	add(cfgCase{HostIdentity: true})
	add(cfgCase{WorkspacePath: tmp + "/dir"})
	add(cfgCase{WorkspaceMetaDir: tmp + "/meta"})
	add(cfgCase{WorkspaceSymlinkMode: "virtual"})
	add(cfgCase{WorkspacePath: tmp + "/dir", WorkspaceSymlinkMode: "weird"})
	add(cfgCase{WorkspacePath: tmp + "/dir", WorkspaceSymlinkMode: "host"})
	add(cfgCase{WorkspacePermMode: "host"})
	add(cfgCase{WorkspacePath: tmp + "/dir", WorkspacePermMode: "x"})
	add(cfgCase{WorkspacePath: tmp + "/dir", WorkspacePermMode: "host", WorkspaceMetaDir: tmp + "/meta"})
	add(cfgCase{WorkspacePath: tmp + "/dir", WorkspacePermMode: "host", WorkspaceSymlinkMode: "virtual"})
	add(cfgCase{WorkspacePath: tmp + "/dir", WorkspacePermMode: "host"})
	add(cfgCase{WorkspacePath: tmp + "/dir", WorkspaceMetaDir: tmp + "/meta"})
	add(cfgCase{WorkspacePath: tmp + "/dir", WorkspaceMetaDir: tmp + "/nope"})
	add(cfgCase{WorkspacePath: tmp + "/dir", WorkspaceMetaDir: tmp + "/file"})
	add(cfgCase{WorkspacePath: tmp + "/dir", WorkspaceMetaDir: "/"})
	add(cfgCase{WorkspacePath: tmp + "/dir", Mounts: []gvx.Mount{{Kind: "tmpfs", GuestPath: "/workspace"}}})
	vols := tmp + "/vols"
	mc := func(ms ...gvx.Mount) cfgCase { return cfgCase{VolumeDir: vols, Mounts: ms} }
	add(mc(gvx.Mount{Kind: "tmpfs", GuestPath: "/t"}, gvx.Mount{Kind: "tmpfs", GuestPath: "/t"}))
	add(mc(gvx.Mount{Kind: "tmpfs", GuestPath: "t"}))
	add(mc(gvx.Mount{Kind: "tmpfs", GuestPath: "/t", TmpfsSizeBytes: -1}))
	add(mc(gvx.Mount{Kind: "bind", HostPath: tmp + "/dir", GuestPath: "/b", TmpfsSizeBytes: 5}))
	add(mc(gvx.Mount{Kind: "overlay", VolumeName: "base", GuestPath: "/o", TmpfsSizeBytes: 5}))
	add(mc(gvx.Mount{Kind: "overlay", VolumeName: "base", UpperVolumeName: "up", GuestPath: "/o", TmpfsSizeBytes: 5}))
	add(mc(gvx.Mount{Kind: "tmpfs", GuestPath: "/t", Scratch: true}))
	add(mc(gvx.Mount{Kind: "overlay", VolumeName: "b", GuestPath: "/o", Scratch: true, ReadOnly: true}))
	add(mc(gvx.Mount{Kind: "volume", VolumeName: "v", GuestPath: "/v", SizeBytes: -1}))
	add(mc(gvx.Mount{Kind: "tmpfs", GuestPath: "/t", SizeBytes: 16 << 20}))
	add(mc(gvx.Mount{Kind: "volume", VolumeName: "v", Driver: "hostfs", GuestPath: "/v", SizeBytes: 16 << 20}))
	add(mc(gvx.Mount{Kind: "volume", VolumeName: "v", GuestPath: "/v", SizeBytes: 17 << 20}))
	add(mc(gvx.Mount{Kind: "volume", VolumeName: "v", GuestPath: "/v", SizeBytes: 32 << 20}))
	add(mc(gvx.Mount{Kind: "tmpfs", GuestPath: "/t", Ephemeral: true}))
	add(mc(gvx.Mount{Kind: "volume", Driver: "hostfs", GuestPath: "/t", Ephemeral: true}))
	add(mc(gvx.Mount{Kind: "volume", VolumeName: "v", GuestPath: "/t", Ephemeral: true}))
	add(mc(gvx.Mount{Kind: "volume", GuestPath: "/t", Ephemeral: true, ReadOnly: true}))
	add(mc(gvx.Mount{Kind: "volume", GuestPath: "/t", Ephemeral: true}))
	add(cfgCase{VolumeDir: vols, CheckpointDir: "/ck", Mounts: []gvx.Mount{{Kind: "volume", GuestPath: "/t", Ephemeral: true}}})
	add(mc(gvx.Mount{Kind: "tmpfs", GuestPath: "/t", CreateHostPathIfMissing: true}))
	add(mc(gvx.Mount{Kind: "tmpfs", GuestPath: "/t", MetaDir: tmp + "/meta"}))
	add(mc(gvx.Mount{Kind: "volume", ImagePath: "/x.ext4", GuestPath: "/t", MetaDir: tmp + "/meta"}))
	add(mc(gvx.Mount{Kind: "volume", VolumeName: "hv", Driver: "hostfs", GuestPath: "/t", MetaDir: tmp + "/meta"}))
	add(mc(gvx.Mount{Kind: "bind", HostPath: tmp + "/dir", GuestPath: "/b", MetaDir: tmp + "/nometa"}))
	add(mc(gvx.Mount{Kind: "bind", HostPath: tmp + "/dir", GuestPath: "/b", SymlinkMode: "weird"}))
	add(mc(gvx.Mount{Kind: "tmpfs", GuestPath: "/t", SymlinkMode: "contained"}))
	add(mc(gvx.Mount{Kind: "overlay", VolumeName: "b", GuestPath: "/t", SymlinkMode: "contained"}))
	add(mc(gvx.Mount{Kind: "volume", VolumeName: "b", Driver: "ext4lite", GuestPath: "/t", SymlinkMode: "contained"}))
	add(mc(gvx.Mount{Kind: "tmpfs", GuestPath: "/t", PermMode: "host"}))
	add(mc(gvx.Mount{Kind: "bind", HostPath: tmp + "/dir", GuestPath: "/b", PermMode: "x"}))
	add(mc(gvx.Mount{Kind: "overlay", VolumeName: "b", GuestPath: "/t", PermMode: "host"}))
	add(mc(gvx.Mount{Kind: "bind", HostPath: tmp + "/dir", GuestPath: "/b", PermMode: "host", MetaDir: tmp + "/meta"}))
	add(mc(gvx.Mount{Kind: "bind", HostPath: tmp + "/dir", GuestPath: "/b", PermMode: "host", SymlinkMode: "virtual"}))
	add(mc(gvx.Mount{Kind: "bind", HostPath: tmp + "/dir", GuestPath: "/b", PermMode: "host"}))
	add(mc(gvx.Mount{Kind: "tmpfs", GuestPath: "/t", UpperVolumeName: "u"}))
	add(mc(gvx.Mount{Kind: "tmpfs", GuestPath: "/t", Driver: "ext4lite"}))
	add(mc(gvx.Mount{Kind: "bind", GuestPath: "/b"}))
	add(mc(gvx.Mount{Kind: "bind", HostPath: tmp + "/dir", VolumeName: "v", GuestPath: "/b"}))
	add(mc(gvx.Mount{Kind: "bind", HostPath: tmp + "/missing", GuestPath: "/b"}))
	add(mc(gvx.Mount{Kind: "bind", HostPath: tmp + "/missing", GuestPath: "/b", CreateHostPathIfMissing: true}))
	add(mc(gvx.Mount{Kind: "bind", HostPath: tmp + "/fifo", GuestPath: "/b"}))
	add(mc(gvx.Mount{Kind: "bind", HostPath: tmp + "/file", GuestPath: "/b"}))
	add(mc(gvx.Mount{Kind: "bind", HostPath: tmp + "/file", GuestPath: "/b", MetaDir: tmp + "/meta"}))
	add(mc(gvx.Mount{Kind: "bind", HostPath: tmp + "/file", GuestPath: "/b", SymlinkMode: "contained"}))
	add(mc(gvx.Mount{Kind: "bind", HostPath: tmp + "/file", GuestPath: "/b", PermMode: "virtual"}))
	add(mc(gvx.Mount{Kind: "bind", HostPath: tmp + "/link", GuestPath: "/b"}))
	add(mc(gvx.Mount{Kind: "bind", HostPath: tmp + "/dangling", GuestPath: "/b"}))
	add(mc(gvx.Mount{Kind: "bind", HostPath: tmp + "/file/x", GuestPath: "/b"}))
	add(mc(gvx.Mount{Kind: "volume", HostPath: "/x", VolumeName: "v", GuestPath: "/v"}))
	add(mc(gvx.Mount{Kind: "volume", ImagePath: "/x.ext4", VolumeName: "v", GuestPath: "/v"}))
	add(mc(gvx.Mount{Kind: "volume", ImagePath: "/x.ext4", Driver: "hostfs", GuestPath: "/v"}))
	add(mc(gvx.Mount{Kind: "volume", VolumeName: "bad name", GuestPath: "/v"}))
	add(mc(gvx.Mount{Kind: "volume", VolumeName: "v", Driver: "zfs", GuestPath: "/v"}))
	add(mc(gvx.Mount{Kind: "overlay", HostPath: tmp + "/dir", VolumeName: "v", GuestPath: "/o"}))
	add(mc(gvx.Mount{Kind: "overlay", HostPath: tmp + "/dir", Driver: "ext4lite", GuestPath: "/o"}))
	add(mc(gvx.Mount{Kind: "overlay", HostPath: tmp + "/missing", GuestPath: "/o"}))
	add(mc(gvx.Mount{Kind: "overlay", HostPath: tmp + "/file", GuestPath: "/o"}))
	add(mc(gvx.Mount{Kind: "overlay", HostPath: tmp + "/fifo", GuestPath: "/o"}))
	add(mc(gvx.Mount{Kind: "overlay", Driver: "hostfs", VolumeName: "v", GuestPath: "/o"}))
	add(mc(gvx.Mount{Kind: "overlay", Driver: "zfs", VolumeName: "v", GuestPath: "/o"}))
	add(mc(gvx.Mount{Kind: "overlay", ImagePath: "/a.ext4", VolumeName: "v", GuestPath: "/o"}))
	add(mc(gvx.Mount{Kind: "overlay", ImagePath: "/a/", GuestPath: "/o"}))
	add(mc(gvx.Mount{Kind: "overlay", VolumeName: "-bad", GuestPath: "/o"}))
	add(mc(gvx.Mount{Kind: "overlay", VolumeName: "v", UpperImagePath: "/u.ext4", UpperVolumeName: "u", GuestPath: "/o"}))
	add(mc(gvx.Mount{Kind: "overlay", VolumeName: "v", UpperVolumeName: "u", ReadOnly: true, GuestPath: "/o"}))
	add(mc(gvx.Mount{Kind: "overlay", VolumeName: "v", UpperImagePath: "/u/", GuestPath: "/o"}))
	add(mc(gvx.Mount{Kind: "overlay", VolumeName: "v", UpperVolumeName: "-u", GuestPath: "/o"}))
	add(mc(gvx.Mount{Kind: "overlay", VolumeName: "v", UpperVolumeName: "v", GuestPath: "/o"}))
	add(mc(gvx.Mount{Kind: "overlay", ImagePath: "/a/../x.ext4", UpperImagePath: "/x.ext4", GuestPath: "/o"}))
	add(mc(gvx.Mount{Kind: "tmpfs", HostPath: "/x", GuestPath: "/t"}))
	add(mc(gvx.Mount{Kind: "weird", GuestPath: "/t"}))
	add(mc(gvx.Mount{Kind: "volume", VolumeName: "v", GuestPath: "/a"}, gvx.Mount{Kind: "volume", VolumeName: "v", GuestPath: "/b"}))
	add(mc(gvx.Mount{Kind: "volume", VolumeName: "v", GuestPath: "/a", ReadOnly: true}, gvx.Mount{Kind: "volume", VolumeName: "v", GuestPath: "/b", ReadOnly: true}))
	add(mc(gvx.Mount{Kind: "volume", VolumeName: "v", GuestPath: "/a", ReadOnly: true}, gvx.Mount{Kind: "volume", VolumeName: "v", GuestPath: "/b"}))
	add(mc(gvx.Mount{Kind: "volume", VolumeName: "v", GuestPath: "/a", ReadOnly: true, SizeBytes: 16 << 20}, gvx.Mount{Kind: "volume", VolumeName: "v", GuestPath: "/b", ReadOnly: true, SizeBytes: 32 << 20}))
	add(mc(gvx.Mount{Kind: "volume", VolumeName: "legacy", GuestPath: "/a", SizeBytes: 16 << 20}))
	add(mc(gvx.Mount{Kind: "volume", VolumeName: "legacy", GuestPath: "/a"}))
	add(mc(gvx.Mount{Kind: "volume", VolumeName: "img", GuestPath: "/a", MetaDir: tmp + "/meta"}))
	add(mc(gvx.Mount{Kind: "volume", VolumeName: "img", GuestPath: "/a", SymlinkMode: "contained"}))
	add(mc(gvx.Mount{Kind: "volume", VolumeName: "img", GuestPath: "/a", PermMode: "virtual"}))
	add(mc(gvx.Mount{Kind: "volume", ImagePath: vols + "/img.ext4", GuestPath: "/a"}, gvx.Mount{Kind: "volume", VolumeName: "img", GuestPath: "/b"}))
	add(mc(gvx.Mount{Kind: "overlay", VolumeName: "img", UpperVolumeName: "up", GuestPath: "/o"}, gvx.Mount{Kind: "volume", VolumeName: "up", GuestPath: "/b"}))
	add(mc(gvx.Mount{Kind: "overlay", VolumeName: "img", GuestPath: "/o"}, gvx.Mount{Kind: "volume", VolumeName: "img", GuestPath: "/b"}))
	add(mc(gvx.Mount{Kind: "overlay", VolumeName: "img", GuestPath: "/o"}, gvx.Mount{Kind: "volume", VolumeName: "img", GuestPath: "/b", ReadOnly: true}))
	add(mc(gvx.Mount{Kind: "overlay", ImagePath: vols + "/x.ext4", UpperImagePath: vols + "/./x.ext4", GuestPath: "/o"}))
	add(mc(gvx.Mount{Kind: "overlay", HostPath: tmp + "/dir", UpperImagePath: tmp + "/dir/up.ext4", GuestPath: "/o"}))
	add(mc(gvx.Mount{Kind: "overlay", HostPath: tmp + "/dir", UpperImagePath: tmp + "/dir", GuestPath: "/o"}))
	add(mc(gvx.Mount{Kind: "overlay", HostPath: tmp + "/link", UpperImagePath: tmp + "/dir/sub/up.ext4", GuestPath: "/o"}))
	add(mc(gvx.Mount{Kind: "overlay", HostPath: tmp + "/dir", UpperImagePath: tmp + "/up.ext4", GuestPath: "/o"}))
	add(mc(gvx.Mount{Kind: "volume", VolumeName: "v", Driver: "hostfs", GuestPath: "/a", SizeBytes: 16 << 20}))
	add(cfgCase{VolumeDir: vols, ServeMounts: []gvx.ServeMount{{GuestPath: "s", HostPath: "/h"}}})
	add(cfgCase{VolumeDir: vols, ServeMounts: []gvx.ServeMount{{GuestPath: "/s"}}})
	add(cfgCase{VolumeDir: vols, ServeMounts: []gvx.ServeMount{{GuestPath: "/s", HostPath: "/h"}}, Mounts: []gvx.Mount{{Kind: "tmpfs", GuestPath: "/s"}}})
	add(cfgCase{VolumeDir: vols, RootVolume: " "})
	add(cfgCase{VolumeDir: vols, RootVolume: "/a/"})
	add(cfgCase{VolumeDir: vols, RootVolume: "bad name"})
	add(cfgCase{VolumeDir: vols, RootVolume: tmp + "/dir"})
	add(cfgCase{VolumeDir: vols, RootVolume: "root", ReadOnlyRoot: true})
	add(cfgCase{VolumeDir: vols, RootVolume: "root"})
	add(cfgCase{VolumeDir: vols, RootVolume: "root", Layers: 1})
	add(cfgCase{VolumeDir: vols, RootVolume: "root", OCIImage: "alpine"})
	add(cfgCase{VolumeDir: vols, RootVolume: "img", Layers: 1, Mounts: []gvx.Mount{{Kind: "volume", VolumeName: "img", GuestPath: "/b", ReadOnly: true}}})
	add(cfgCase{OCICacheDir: tmp + "/cache", RootVolume: "r", Layers: 1, Mounts: []gvx.Mount{{Kind: "volume", ImagePath: tmp + "/cache/volumes/r.ext4", GuestPath: "/b"}}})
	add(cfgCase{WorkDir: "/w"})
	for i, c := range cases {
		cfg, cleanup := c.config(tmp)
		err := normalizeWithMode(&cfg, false)
		cleanup()
		if err != nil {
			o.rec("normalize", c, errOf(err))
			continue
		}
		var umask *uint32
		if cfg.Umask != nil {
			umask = cfg.Umask
		}
		o.rec("normalize", c, map[string]any{"ok": map[string]any{
			"Platform": cfg.Platform, "NetworkMode": cfg.NetworkMode, "PullPolicy": cfg.PullPolicy, "HostDNSServers": cfg.HostDNSServers,
			"Architecture": cfg.Architecture, "CPUProfile": cfg.CPUProfile, "Hostname": cfg.Hostname, "ControlPolicy": cfg.ControlPolicy,
			"AutoPublishAddr": cfg.AutoPublishAddr, "DynamicPortAddrs": cfg.DynamicPortAddrs, "WorkDir": cfg.WorkDir, "Umask": umask,
		}})
		_ = i
	}
	// hasManifestLayers lets RootVolume pass without layers.
	cfg := gvx.Config{VolumeDir: vols, RootVolume: "root"}
	o.rec("normalize-manifest", "root", res(true, normalizeWithMode(&cfg, true)))
}

func dialNothing(context.Context) (net.Conn, error) { return nil, errors.New("no") }
