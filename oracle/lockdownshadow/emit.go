//go:build ignore

// This file is not part of the oracle build. oracle/golden_lockdown.go
// copies it next to the portable sources of .references/pkg/hostlockdown and
// the pure declarations of its OS files into a temporary main package, so it
// reaches the unexported helpers.

package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode"
)

var lockdownOut *json.Encoder

func lockdownEmit(v map[string]any) {
	if err := lockdownOut.Encode(v); err != nil {
		panic(err)
	}
}

func lockdownErr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// lockdownErrno returns the Windows error code that a broker check returned,
// or 0 for nil.
func lockdownErrno(err error) uint64 {
	if err == nil {
		return 0
	}
	var e syscall.Errno
	if !errors.As(err, &e) {
		panic(err)
	}
	return uint64(e)
}

// lockdownState sets the package state that isBindAddrAllowed and the Listen
// functions read, as a successful Apply would.
func lockdownState(locked, loopback bool, addrs []string) {
	lockedDownFlag.Store(locked)
	loopbackBindAllowed.Store(loopback)
	if addrs == nil {
		allowedBindAddrs.Store(nil)
		return
	}
	parsed := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		parsed = append(parsed, netip.MustParseAddr(a))
	}
	allowedBindAddrs.Store(&parsed)
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer f.Close()
	lockdownOut = json.NewEncoder(f)
	lockdownOut.SetEscapeHTML(false)

	lockdownCommon()
	lockdownFiles()
	lockdownLinux()
	lockdownDarwin()
	lockdownWindows()
	lockdownFold()
}

// lockdownFold writes every unicode.SimpleFold orbit with more than one
// rune, once, starting at its smallest rune. foldPrefixBoundary compares
// runes with strings.EqualFold, which matches runes of the same orbit.
func lockdownFold() {
	for r := rune(0); r <= unicode.MaxRune; r++ {
		f := unicode.SimpleFold(r)
		if f <= r {
			continue
		}
		orbit := []rune{r}
		for g := f; g != r; g = unicode.SimpleFold(g) {
			if g < r {
				orbit = nil
				break
			}
			orbit = append(orbit, g)
		}
		if orbit != nil {
			lockdownEmit(map[string]any{"op": "fold", "orbit": orbit})
		}
	}
}

var lockdownAddrInputs = []string{
	"", " ", "127.0.0.1", " ::1 ", "\t10.1.1.1\n", "0.0.0.0", "::", "::ffff:10.0.0.1",
	"::FFFF:127.0.0.1", "fe80::1%eth0", "fe80::1", "localhost", "1.2.3", "01.2.3.4",
	"1.2.3.4.5", "256.1.1.1", "2001:db8::1", "2001:DB8:0:0:0:0:0:1", "::1.2.3.4",
	"1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8:9", "1::2::3", "0.0.0.0:80", "unix:/tmp/a.sock",
	"[::1]", "127.1", "::ffff:0:0", "64:ff9b::1.2.3.4", "1:0:0:2:0:0:0:3", "0:0:0:0:0:0:0:1",
	"fe80::1%", "::ffff:1.2.3.4%x", "ff02::1", "1.2.3.4 ", "10.0.0.1 10.0.0.2",
}

func lockdownCommon() {
	lists := [][]string{nil, {}, {"0.0.0.0", "127.0.0.1", "0.0.0.0"}, {"::", "0.0.0.0", "::ffff:0.0.0.0"}, {"127.0.0.1", "bad"}}
	for _, a := range lockdownAddrInputs {
		lists = append(lists, []string{a})
	}
	for _, in := range lists {
		got, err := parseAllowedBindAddrs(in)
		var out []string
		if got != nil {
			out = []string{}
			for _, a := range got {
				out = append(out, a.String())
			}
		}
		lockdownEmit(map[string]any{"op": "parsebind", "in": in, "out": out, "err": lockdownErr(err)})
	}

	states := []struct {
		locked, loopback bool
		addrs            []string
	}{
		{false, false, nil},
		{true, false, nil},
		{true, true, nil},
		{true, false, []string{"0.0.0.0", "10.0.0.5"}},
		{true, true, []string{"::", "192.168.1.2"}},
		{true, false, []string{}},
	}
	queries := []string{"127.0.0.1", "127.255.0.1", "::1", "::ffff:127.0.0.1", "0.0.0.0", "::", "::ffff:0.0.0.0", "10.0.0.5", "::ffff:10.0.0.5", "192.168.1.2", "8.8.8.8", "fe80::1"}
	for _, s := range states {
		lockdownState(s.locked, s.loopback, s.addrs)
		for _, q := range queries {
			lockdownEmit(map[string]any{"op": "bindallowed", "locked": s.locked, "loopback": s.loopback, "addrs": s.addrs, "addr": q, "out": isBindAddrAllowed(netip.MustParseAddr(q))})
		}
	}
	lockdownState(false, false, nil)

	for _, q := range []int64{-5, 0, 1, 9, 10, 100, 250, 999, 1000, 1500, 2000, 4000, 8000, 64000, 1 << 40, -1 << 62} {
		for _, cpus := range []int{-1, 0, 1, 2, 3, 4, 8, 64, 1024} {
			lockdownEmit(map[string]any{"op": "cpurate", "quota": q, "cpus": cpus, "out": jobCPURate(q, cpus)})
		}
	}

	networks := []string{"tcp", "tcp4", "tcp6", "udp", "udp4", "udp6", "unix", "unixgram", "", "TCP", "ip"}
	addresses := []string{
		"127.0.0.1:0", "[::1]:0", "0.0.0.0:80", "[::]:8080", "[::ffff:127.0.0.1]:5", "10.0.0.1:65535",
		":0", "localhost:0", "example.com:80", "[fe80::1%en0]:0", "[fe80::1]:0", "127.0.0.1", "[::1]",
		"::1:80", "1.2.3.4:http", "1.2.3.4:", "[1.2.3.4]:9", "[127.0.0.1:0", "127.0.0.1]:0", "[::1]x:0",
		"[::1]:0:0", "1.2.3.4:5:6", "", ":", "[]:0", "[::1%25en0]:1", "01.2.3.4:1", "1.2.3:4",
	}
	for _, base := range []string{"tcp", "udp"} {
		for _, n := range networks {
			for _, a := range addresses {
				nn, ca, addr, err := parseAndNarrowBind(base, n, a)
				as := ""
				if addr.IsValid() {
					as = addr.String()
				}
				lockdownEmit(map[string]any{"op": "narrow", "base": base, "network": n, "address": a, "net": nn, "canon": ca, "addr": as, "err": lockdownErr(err)})
			}
		}
	}
	for _, a := range addresses {
		addr, err := parseBindHostAddr(a)
		as := ""
		if addr.IsValid() {
			as = addr.String()
		}
		lockdownEmit(map[string]any{"op": "bindhost", "address": a, "addr": as, "err": lockdownErr(err)})
		lockdownEmit(map[string]any{"op": "loopbackvalid", "address": a, "err": lockdownErr(validateLoopbackBind(a))})
	}

	// The Listen functions in every lockdown state. Successful binds use
	// port 0 on loopback and close at once.
	listenStates := []struct {
		locked, loopback bool
		addrs            []string
	}{
		{false, false, nil},
		{true, false, nil},
		{true, true, nil},
		{true, false, []string{"127.0.0.1"}},
	}
	listenCases := []struct{ network, address string }{
		{"unix", "/tmp/test.sock"}, {"unixgram", "/tmp/test.sock"}, {"tcp", "0.0.0.0:0"}, {"tcp", ":0"},
		{"tcp", "localhost:0"}, {"tcp", "192.0.2.1:0"}, {"tcp6", "[::]:0"}, {"tcp", "127.0.0.1:0"},
		{"tcp4", "127.0.0.1:0"}, {"udp", "127.0.0.1:0"}, {"udp4", "127.0.0.1:0"}, {"udp", "0.0.0.0:0"},
		{"udp", ":0"}, {"udp", "192.0.2.1:0"}, {"tcp6", "127.0.0.1:0"}, {"tcp4", "[::1]:0"},
		{"udp6", "[fe80::1%en0]:0"}, {"tcp", "example.com:80"}, {"tcp", "127.0.0.1"},
	}
	for _, s := range listenStates {
		lockdownState(s.locked, s.loopback, s.addrs)
		for _, c := range listenCases {
			for _, fn := range []string{"ListenLoopback", "ListenPacketLoopback", "ListenAllowed", "ListenPacketAllowed"} {
				var err error
				switch fn {
				case "ListenLoopback":
					var ln interface{ Close() error }
					ln, err = ListenLoopback(c.network, c.address)
					if err == nil {
						ln.Close()
					}
				case "ListenPacketLoopback":
					var pc interface{ Close() error }
					pc, err = ListenPacketLoopback(c.network, c.address)
					if err == nil {
						pc.Close()
					}
				case "ListenAllowed":
					var ln interface{ Close() error }
					ln, err = ListenAllowed(c.network, c.address)
					if err == nil {
						ln.Close()
					}
				case "ListenPacketAllowed":
					var pc interface{ Close() error }
					pc, err = ListenPacketAllowed(c.network, c.address)
					if err == nil {
						pc.Close()
					}
				}
				// A call that passes validation reaches the host socket
				// layer, whose result depends on the host (IPv6 support,
				// local addresses) and whose errors carry Go net text. The
				// record keeps only that the call got there.
				msg, os := lockdownErr(err), true
				if err != nil && strings.HasPrefix(msg, "hostlockdown:") {
					os = false
				} else {
					msg = ""
				}
				lockdownEmit(map[string]any{"op": "listen", "fn": fn, "locked": s.locked, "loopback": s.loopback, "addrs": s.addrs, "network": c.network, "address": c.address, "err": msg, "os": os})
			}
		}
	}
	lockdownState(false, false, nil)

	for _, w := range [][2]string{
		{"/a/data", "/a/data"}, {"/a/data", "/a/data/child"}, {"/a/data", "/a/data/x/y"}, {"/a/data", "/a/data-other"},
		{"/a/data", "/a"}, {"/a/data", "/a/elsewhere/data"}, {"/a/data", "/a/data/../data2"}, {"/", "/x"},
		{"/a/data", "/a/data/..x"}, {"/a/data", "/a/..data"}, {"/a/data/", "/a/data/b"}, {"/a", "/A/b"},
		{"/a/b", "a/b"}, {"a", "a/b"}, {"/a/b/../c", "/a/c/d"}, {"/a/data", "/a/data/."},
	} {
		lockdownEmit(map[string]any{"op": "within", "root": w[0], "path": w[1], "out": within(w[0], w[1])})
	}
	rootSets := [][]string{nil, {"/b/a", "/b/a/b", "/b/c"}, {"/b/dir/target.txt"}, {"/b/dir", "/b/dir/target.txt"}}
	for _, roots := range rootSets {
		for _, p := range []string{"/b", "/b/a/b/file", "/b/c", "/b/d", "/b/dir", "/b/dir/target.txt", "/b/dir/sibling.txt", "/b/dir/target.txt.bak"} {
			lockdownEmit(map[string]any{"op": "outside", "path": p, "roots": roots, "out": outsideAll(p, roots)})
		}
	}
}

// lockdownFiles runs the checks that touch the file system on a fixture in a
// temporary directory. Paths in the output replace the directory with $TMP.
func lockdownFiles() {
	raw, err := os.MkdirTemp("", "lockdown_golden_")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(raw)
	tmp, err := filepath.EvalSymlinks(raw)
	if err != nil {
		panic(err)
	}
	must := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	must(os.MkdirAll(filepath.Join(tmp, "dir", "sub"), 0o755))
	must(os.WriteFile(filepath.Join(tmp, "dir", "file"), []byte("x"), 0o644))
	must(os.Symlink("file", filepath.Join(tmp, "dir", "filelink")))
	must(os.Symlink("sub", filepath.Join(tmp, "dir", "sublink")))
	must(os.Symlink("/", filepath.Join(tmp, "rootlink")))
	must(os.Symlink("missing", filepath.Join(tmp, "dangling")))
	must(os.Symlink("loop2", filepath.Join(tmp, "loop1")))
	must(os.Symlink("loop1", filepath.Join(tmp, "loop2")))
	must(os.Symlink("../dir/./sub/", filepath.Join(tmp, "dir", "rel")))
	must(os.Symlink(filepath.Join(tmp, "dir", "file"), filepath.Join(tmp, "abslink")))
	must(syscall.Mkfifo(filepath.Join(tmp, "dir", "fifo"), 0o644))

	sub := func(s string) string { return strings.ReplaceAll(s, tmp, "$TMP") }
	paths := []string{
		"$TMP/dir", "$TMP/dir/", "$TMP/dir/file", "$TMP/dir/filelink", "$TMP/dir/sublink", "$TMP/rootlink",
		"$TMP/dangling", "$TMP/loop1", "$TMP/dir/rel", "$TMP/abslink", "$TMP/dir/fifo", "$TMP/missing",
		"$TMP/missing/deeper", "$TMP/dir/file/x", "$TMP/dir/../dir/sub", "$TMP/dir/./sub/..", "$TMP/dir/sublink/../file",
		"$TMP//dir///sub", "$TMP/rootlink/..", "/", "/.", "//", "/..",
	}
	expand := func(s string) string { return strings.ReplaceAll(s, "$TMP", tmp) }
	for _, p := range paths {
		abs, real, err := resolveMountPath(expand(p))
		lockdownEmit(map[string]any{"op": "resolve", "path": p, "abs": sub(abs), "real": sub(real), "err": sub(lockdownErr(err))})
	}

	type m = HostMount
	mountSets := [][]m{
		nil,
		{{Path: ""}},
		{{Path: "/"}},
		{{Path: "/."}},
		{{Path: "//"}},
		{{Path: "$TMP/dir"}, {Path: ""}},
		{{Path: "$TMP/dir"}, {Path: "/"}},
		{{Path: "$TMP/dir"}, {Path: "$TMP/dir"}, {Path: "$TMP/dir/sub", ReadOnly: true}},
		{{Path: "$TMP/dir/file", File: true}},
		{{Path: "$TMP/dir/filelink", File: true, ReadOnly: true}},
		{{Path: "$TMP/dir", File: true}},
		{{Path: "$TMP/dir/fifo", File: true}},
		{{Path: "$TMP/dir/missing", File: true}},
		{{Path: "$TMP/dangling", File: true}},
		{{Path: "$TMP/dir/missing"}},
		{{Path: "$TMP/rootlink"}},
		{{Path: "$TMP/rootlink", File: true}},
		{{Path: "rel/dir"}},
		{{Path: "$TMP/loop1", File: true}},
		{{Path: "$TMP/dir/file/x", File: true}},
	}
	for _, set := range mountSets {
		var in []map[string]any
		var mounts []HostMount
		for _, mt := range set {
			in = append(in, map[string]any{"Path": mt.Path, "ReadOnly": mt.ReadOnly, "File": mt.File})
			mt.Path = expand(mt.Path)
			mounts = append(mounts, mt)
		}
		lockdownEmit(map[string]any{"op": "mounts", "mounts": in, "err": sub(lockdownErr(validateMounts(mounts)))})
	}

	// Apply checks its options before it touches the host. Each case here
	// fails in that validation, so the C# replay never locks the process.
	applyCases := []struct {
		mounts []HostMount
		ports  []uint16
		addrs  []string
	}{
		{ports: []uint16{51820, 0}},
		{ports: []uint16{0}, mounts: []HostMount{{Path: ""}}},
		{mounts: []HostMount{{Path: "/"}}},
		{mounts: []HostMount{{Path: "$TMP/dir", File: true}}, addrs: []string{"bad"}},
		{addrs: []string{"0.0.0.0", "fe80::1%eth0"}},
		{addrs: []string{"localhost"}, ports: []uint16{1}},
	}
	for _, c := range applyCases {
		var in []map[string]any
		var mounts []HostMount
		for _, mt := range c.mounts {
			in = append(in, map[string]any{"Path": mt.Path, "ReadOnly": mt.ReadOnly, "File": mt.File})
			mt.Path = expand(mt.Path)
			mounts = append(mounts, mt)
		}
		st, err := Apply(Options{Mounts: mounts, OutboundUDPPorts: c.ports, AllowedBindAddrs: c.addrs})
		if err == nil || errors.Is(err, ErrUnsupported) || st.Applied {
			panic(fmt.Sprintf("apply case %+v reached the OS step: %v", c, err))
		}
		lockdownEmit(map[string]any{"op": "applyerr", "mounts": in, "ports": c.ports, "addrs": c.addrs, "err": sub(err.Error())})
	}
}

func lockdownLinux() {
	for _, abi := range []int{-1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 100} {
		h := landlockHandledAccessFS(abi)
		lockdownEmit(map[string]any{"op": "landlockhandled", "abi": abi, "out": h})
		for _, ro := range []bool{false, true} {
			for _, file := range []bool{false, true} {
				lockdownEmit(map[string]any{"op": "landlockmount", "handled": h, "ro": ro, "file": file, "out": landlockMountAccessFS(h, ro, file)})
			}
		}
	}
	for _, c := range []struct {
		name string
		v    uint64
	}{
		{"landlockABIV1AccessFS", landlockABIV1AccessFS},
		{"landlockDirReadAccessFS", landlockDirReadAccessFS},
		{"landlockDirWriteAccessFS", landlockDirWriteAccessFS},
		{"landlockFileReadAccessFS", landlockFileReadAccessFS},
		{"landlockFileWriteAccessFS", landlockFileWriteAccessFS},
	} {
		lockdownEmit(map[string]any{"op": "const", "name": c.name, "value": c.v})
	}
}

func lockdownDarwin() {
	type o = Options
	cases := []Options{
		{},
		{Mounts: []HostMount{{Path: "/Users/u/work"}}},
		{Mounts: []HostMount{{Path: "/Users/u/work", ReadOnly: true}, {Path: "/tmp/f.txt", File: true}, {Path: "/tmp/g", File: true, ReadOnly: true}}},
		{AllowBindAttach: true},
		{TTYPath: "/dev/ttys001"},
		{AllowOutboundNet: true},
		{AllowOutboundNet: true, AllowLoopbackBind: true},
		{AllowOutboundNet: true, AllowedBindAddrs: []string{"127.0.0.1"}},
		{AllowOutboundNet: true, AllowedBindAddrs: []string{" ::1 ", "::ffff:127.0.0.1"}},
		{AllowOutboundNet: true, AllowedBindAddrs: []string{"0.0.0.0"}},
		{AllowOutboundNet: true, AllowedBindAddrs: []string{"bad"}},
		{AllowOutboundNet: true, AllowLoopbackBind: true, AllowedBindAddrs: []string{"10.0.0.1"}, OutboundUDPPorts: []uint16{51820}},
		{OutboundUDPPorts: []uint16{51820}},
		{OutboundUDPPorts: []uint16{51820, 53}, PreboundListeners: 2},
		{PreboundListeners: 1},
		{PreboundListeners: 1, AllowLoopbackBind: true, AllowedBindAddrs: []string{"0.0.0.0"}},
		{AllowLoopbackBind: true},
		{PrewarmNetwork: true, DynamicListeners: 3, CPUQuotaMillis: 500},
		{Mounts: []HostMount{{Path: "/a \"quoted\"\\path"}}, TTYPath: "/dev/x", AllowBindAttach: true, AllowOutboundNet: true, AllowLoopbackBind: true},
	}
	_ = o{}
	for _, c := range cases {
		var mounts []map[string]any
		for _, mt := range c.Mounts {
			mounts = append(mounts, map[string]any{"Path": mt.Path, "ReadOnly": mt.ReadOnly, "File": mt.File})
		}
		lockdownEmit(map[string]any{
			"op": "seatbelt", "mounts": mounts, "AllowOutboundNet": c.AllowOutboundNet, "PrewarmNetwork": c.PrewarmNetwork,
			"PreboundListeners": c.PreboundListeners, "AllowLoopbackBind": c.AllowLoopbackBind, "AllowedBindAddrs": c.AllowedBindAddrs,
			"DynamicListeners": c.DynamicListeners, "AllowBindAttach": c.AllowBindAttach, "OutboundUDPPorts": c.OutboundUDPPorts,
			"CPUQuotaMillis": c.CPUQuotaMillis, "TTYPath": c.TTYPath, "out": BuildSeatbeltProfile(c),
		})
	}
	for _, in := range [][]string{nil, {"127.0.0.1"}, {"::1", "127.9.9.9"}, {"bad", "::ffff:127.0.0.1"}, {" 0.0.0.0 "}, {"bad", "10.0.0.1"}, {"::ffff:10.0.0.1"}, {"fe80::1%en0"}} {
		lockdownEmit(map[string]any{"op": "nonloopback", "in": in, "out": hasNonLoopbackBindAddr(in)})
	}
	for _, i := range []int{0, 1, 12} {
		g, r := mountParam(i)
		lockdownEmit(map[string]any{"op": "mountparam", "i": i, "given": g, "real": r})
	}
}

func lockdownWindows() {
	names := []string{
		"", ".", "..", "...", "a", "a.txt", "a b", "a ", "a.", " a", ".a", "a..b", "a/b", "a\\b", "a:b", "a*", "a?", "a\"",
		"a<", "a>", "a|", "a\x00", "a\x1f", "a\x7f", "\xff", "a\xc3", "\xc3\xa9", "CON", "con", "Con.txt", "con .txt", "CON  ",
		"CONIN$", "conout$.x", "conin", "PRN", "AUX.c", "NUL", "nul.tar.gz", "COM0", "COM1", "com9.x", "COM10", "LPT1",
		"lpt\xc2\xb9", "LPT\xc2\xb2.txt", "COM\xc2\xb3", "COM\xc2\xb4", "COM\xc2", "LPT", "LPTX", "COMA", "CONSOLE", "CO",
		"AUXILIARY", ".con", "con.", "x.con", "COM1 ", "COM1 .txt", "\xe2\x80\x8b", "\u00e9t\u00e9", "dir name.d",
		"a\tb", strings.Repeat("x", 300),
	}
	for _, n := range names {
		lockdownEmit(map[string]any{"op": "brokername", "name": hex.EncodeToString([]byte(n)), "err": lockdownErrno(validateBrokerName(n)), "reserved": isReservedWindowsDevice(n)})
	}

	ntPairs := [][2]string{
		{`\Device\HarddiskVolume3\work`, `\Device\HarddiskVolume3\work`},
		{`\Device\HarddiskVolume3\work\a`, `\Device\HarddiskVolume3\work`},
		{`\Device\HarddiskVolume3\work\`, `\Device\HarddiskVolume3\work\\`},
		{`\Device\HarddiskVolume3\workx`, `\Device\HarddiskVolume3\work`},
		{`\Device\HarddiskVolume3\WORK\a`, `\device\harddiskvolume3\work`},
		{`\Device\HarddiskVolume3`, `\Device\HarddiskVolume3\work`},
		{`\Device\HarddiskVolume4\work`, `\Device\HarddiskVolume3\work`},
		{``, `\Device\X`},
		{`\Device\X`, ``},
		{`\`, `\`},
		{`\Device\X\\`, `\Device\X`},
		{`\Device\X\\y`, `\Device\X\`},
		{"\\D\\\u00c9t\u00e9\\x", "\\D\\\u00e9T\u00c9"},
		{"\\D\\\u212a", "\\D\\k"},
		{"\\D\\k", "\\D\\\u212a"},
		{"\\D\\\u017f", "\\D\\S"},
		{"\\D\\\u0130", "\\D\\i"},
		{"\\D\\\u0131", "\\D\\I"},
		{"\\D\\\u03c2", "\\D\\\u03a3"},
		{"\\D\\\u1e9e", "\\D\\\u00df"},
		{"\\D\\\u00df", "\\D\\ss"},
		{"\\D\\\U00010400", "\\D\\\U00010428"},
		{"\\D\\\u01c5", "\\D\\\u01c4"},
		{"\\D\\\u01c5", "\\D\\\u01c6"},
		{"\\D\\\u2126", "\\D\\\u03c9"},
		{"\\D\\\xff", "\\D\\\xff"},
		{"\\D\\\xff", "\\D\\\xfe"},
		{"\\D\\\xffx", "\\D\\\xef\xbf\xbd"},
		{"\\D\\a\\b", "\\D\\A"},
	}
	for _, p := range ntPairs {
		lockdownEmit(map[string]any{"op": "ntbelow", "path": hex.EncodeToString([]byte(p[0])), "root": hex.EncodeToString([]byte(p[1])), "out": ntPathAtOrBelow(p[0], p[1])})
	}

	bits := []uint32{0}
	for i := 0; i < 32; i++ {
		bits = append(bits, 1<<i)
	}
	bits = append(bits, 0x120089, 0x12019f, 0x10080, 0x100081, 0xffffffff, 0x80000000|0x1, 0x40000000|0x80)
	for _, a := range bits {
		for _, d := range []uint32{0, 1, 2, 3, 4, 5, 6} {
			w, err := classifyBrokerAccess(a, d)
			lockdownEmit(map[string]any{"op": "classify", "access": a, "disp": d, "write": w, "err": lockdownErrno(err)})
		}
	}
	attrs := []uint32{0, 0x1, 0x2, 0x4, 0x10, 0x20, 0x80, 0x100, 0x400, 0x27, 0xa3}
	opts := []uint32{0, 0x1, 0x40, 0x41, 0x2, 0x20, 0x4000, 0x200000, 0x21}
	for _, a := range []uint32{0, 0x1, 0x2, 0x80, 0x10000, 0x40000, 0x2000000, 0x120089, 0x40000000, 0x10000000} {
		for _, at := range attrs {
			for _, d := range []uint32{0, 1, 2, 3, 5} {
				for _, op := range opts {
					w, err := validateBrokerOpenParams(a, at, d, op)
					lockdownEmit(map[string]any{"op": "openparams", "access": a, "attrs": at, "disp": d, "opts": op, "write": w, "err": lockdownErrno(err)})
				}
			}
		}
	}
	for _, a := range append(bits, 0x10000|0x80, 0x10000|0x100000, 0x110180) {
		for _, fl := range []uint32{0, 1, 2, 3, 4, 0x40} {
			for _, cl := range []uint32{0, 10, 11, 65, 72} {
				lockdownEmit(map[string]any{"op": "targetparams", "access": a, "flags": fl, "class": cl, "err": lockdownErrno(validateBrokerTargetParams(a, fl, cl))})
			}
		}
	}
	for _, n := range []string{"tcp", "tcp4", "tcp6", "udp", "udp4", "udp6", "unix", "ip", "", "TCP"} {
		lockdownEmit(map[string]any{"op": "netbrokernet", "network": n, "out": isAllowedNetBrokerNetwork(n)})
	}
	k1 := fileIDKey{dev: 1, id: [16]byte{1}}
	k2 := fileIDKey{dev: 2, id: [16]byte{1}}
	for _, okA := range []bool{false, true} {
		for _, okB := range []bool{false, true} {
			for _, kb := range []fileIDKey{k1, k2} {
				for _, nt := range [][2]string{{"", ""}, {`\D\a`, ""}, {"", `\D\a`}, {`\D\a`, `\D\A`}, {`\D\a`, `\D\a\b`}} {
					lockdownEmit(map[string]any{"op": "samedir", "okA": okA, "okB": okB, "sameKey": kb == k1, "ntA": nt[0], "ntB": nt[1], "out": sameDirIdentity(k1, okA, nt[0], kb, okB, nt[1])})
				}
			}
		}
	}
	for _, c := range []struct {
		name string
		v    any
	}{
		{"brokerShareAll", brokerShareAll},
		{"finalPathVolumeNT", finalPathVolumeNT},
		{"fileDeleteChild", fileDeleteChild},
		{"fileLinkInformationClass", fileLinkInformationClass},
		{"fileRenameInformationExClass", fileRenameInformationExClass},
		{"brokerDispositionInfoExSize", brokerDispositionInfoExSize},
		{"extendedFileIDType", extendedFileIDType},
		{"forbiddenBrokerAccess", forbiddenBrokerAccess},
		{"writeBrokerAccess", writeBrokerAccess},
		{"allowedBrokerOpenOptions", allowedBrokerOpenOptions},
		{"allowedBrokerFileAttrs", allowedBrokerFileAttrs},
		{"allowedBrokerTargetAccess", allowedBrokerTargetAccess},
		{"allowedBrokerRenameFlags", allowedBrokerRenameFlags},
		{"defaultNetDialWorkers", defaultNetDialWorkers},
		{"minNetAcceptWorkers", minNetAcceptWorkers},
		{"jobLimitFlags", jobLimitFlags},
		{"jobUILimits", jobUILimits},
		{"processSystemCallDisablePolicy", processSystemCallDisablePolicy},
		{"jobObjectCPURateControlInformation", jobObjectCPURateControlInformation},
		{"jobCPURateControlEnable", jobCPURateControlEnable},
		{"jobCPURateControlHardCap", jobCPURateControlHardCap},
		{"disallowWin32kSystemCalls", disallowWin32kSystemCalls},
		{"tlsOutOfIndexes", tlsOutOfIndexes},
		{"minPrewarmedThreads", minPrewarmedThreads},
		{"prewarmThreadsPerCPU", prewarmThreadsPerCPU},
		{"untrustedIntegritySID", untrustedIntegritySID},
		{"untrustedIntegrityRID", untrustedIntegrityRID},
		{"lowIntegritySID", lowIntegritySID},
		{"lowIntegrityRID", lowIntegrityRID},
		{"nullSIDString", nullSIDString},
		{"everyoneSIDString", everyoneSIDString},
		{"localSystemSIDString", localSystemSIDString},
		{"disableMaxPrivilege", disableMaxPrivilege},
	} {
		lockdownEmit(map[string]any{"op": "const", "name": c.name, "value": fmt.Sprint(c.v)})
	}
}
