// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package rungvxgolden

// Host-side goldens of pkg/rungvx: NAT policy files, cp path rules, host tar
// packing and extraction, the rpcfs server of mount serve, and its polling
// watcher. Each line is one step of a script that the C# test replays in a
// fresh directory; fixture steps carry no output.

import (
	"archive/tar"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/gvx/control"
)

type hostExtractOptions struct {
	renameSingleTo string
	stripTopDir    bool
}

type cpEndpoint struct {
	isGuest     bool
	isPipe      bool
	sandboxName string
	path        string
}

type rpcfsHostWatcher struct{ _ [0]byte }

type rpcfsServeConfig struct {
	root          *os.Root
	singleFile    bool
	leafName      string
	readOnly      bool
	maxReadBytes  int64
	maxEventBytes int
	watcher       *rpcfsHostWatcher
}

type hostWatchTarget struct{ _ [0]byte }

//go:linkname parseYAMLNATPolicy z.gfire.dev/gvx/pkg/rungvx.parseYAMLNATPolicy
func parseYAMLNATPolicy(r io.Reader) (gvx.NATPolicyConfig, error)

//go:linkname readNATPolicyFile z.gfire.dev/gvx/pkg/rungvx.readNATPolicyFile
func readNATPolicyFile(path string) (gvx.NATPolicyConfig, error)

//go:linkname parseCPEndpoint z.gfire.dev/gvx/pkg/rungvx.parseCPEndpoint
func parseCPEndpoint(raw string) cpEndpoint

//go:linkname sanitizeHostTarPath z.gfire.dev/gvx/pkg/rungvx.sanitizeHostTarPath
func sanitizeHostTarPath(raw string, opts hostExtractOptions) (string, bool, error)

//go:linkname validateSafeSymlinkTarget z.gfire.dev/gvx/pkg/rungvx.validateSafeSymlinkTarget
func validateSafeSymlinkTarget(rel, linkTarget string) error

//go:linkname validateRenameSingleSegment z.gfire.dev/gvx/pkg/rungvx.validateRenameSingleSegment
func validateRenameSingleSegment(name string) error

//go:linkname extractTarToHostDir z.gfire.dev/gvx/pkg/rungvx.extractTarToHostDir
func extractTarToHostDir(r io.Reader, destDir string, opts hostExtractOptions) error

//go:linkname packHostToTar z.gfire.dev/gvx/pkg/rungvx.packHostToTar
func packHostToTar(w io.Writer, srcPath, renameTop string, followLink bool) error

//go:linkname cleanRPCFSRelPath z.gfire.dev/gvx/pkg/rungvx.cleanRPCFSRelPath
func cleanRPCFSRelPath(raw string) (string, bool)

//go:linkname parseServeMountSpec z.gfire.dev/gvx/pkg/rungvx.parseServeMountSpec
func parseServeMountSpec(raw string) (string, string, error)

//go:linkname stablePathIno z.gfire.dev/gvx/pkg/rungvx.stablePathIno
func stablePathIno(rel string) uint64

//go:linkname osModeToLinuxModeForOS z.gfire.dev/gvx/pkg/rungvx.osModeToLinuxModeForOS
func osModeToLinuxModeForOS(goos string, m os.FileMode) uint32

//go:linkname affectedWatchPaths z.gfire.dev/gvx/pkg/rungvx.affectedWatchPaths
func affectedWatchPaths(singleFile bool, rels []string) []string

//go:linkname serveRPCFSRequestWithConfig z.gfire.dev/gvx/pkg/rungvx.serveRPCFSRequestWithConfig
func serveRPCFSRequestWithConfig(cfg rpcfsServeConfig, req control.RPCFSRequest) control.RPCFSResponse

//go:linkname newRPCFSHostWatcher z.gfire.dev/gvx/pkg/rungvx.newRPCFSHostWatcher
func newRPCFSHostWatcher(root *os.Root, singleFile bool, leafName string, interval time.Duration, maxWatches int, onNotify func(control.RPCFSNotifyEvent)) *rpcfsHostWatcher

//go:linkname watcherAdd z.gfire.dev/gvx/pkg/rungvx.(*rpcfsHostWatcher).Add
func watcherAdd(w *rpcfsHostWatcher, rel string) int

//go:linkname watcherRemove z.gfire.dev/gvx/pkg/rungvx.(*rpcfsHostWatcher).Remove
func watcherRemove(w *rpcfsHostWatcher, rel string)

//go:linkname watcherClose z.gfire.dev/gvx/pkg/rungvx.(*rpcfsHostWatcher).Close
func watcherClose(w *rpcfsHostWatcher)

//go:linkname watcherScanAll z.gfire.dev/gvx/pkg/rungvx.(*rpcfsHostWatcher).scanAll
func watcherScanAll(w *rpcfsHostWatcher, stop <-chan struct{})

// pinnedNS is the base of every fixture timestamp; values past nowNS came
// from the clock and print as 0.
const (
	pinnedNS = int64(1_600_000_000_123_456_789)
	nowNS    = int64(1_700_000_000_000_000_000)
)

// hstep is one script step. Out is omitted for fixture steps.
type hstep struct {
	Step string         `json:"step"`
	Args map[string]any `json:"args,omitempty"`
	Out  any            `json:"out,omitempty"`
}

type hostScript struct {
	t       *testing.T
	dir     string
	lines   []string
	roots   map[string]*os.Root
	watcher *rpcfsHostWatcher
	events  []control.RPCFSNotifyEvent
	cfg     rpcfsServeConfig
}

func (s *hostScript) norm(v string) string { return strings.ReplaceAll(v, s.dir, "$DIR") }

func (s *hostScript) emit(step string, args map[string]any, out any) {
	s.lines = append(s.lines, jsonLine(hstep{Step: step, Args: args, Out: out}))
}

func (s *hostScript) p(rel string) string { return filepath.Join(s.dir, rel) }

func (s *hostScript) must(err error) {
	if err != nil {
		s.t.Fatal(err)
	}
}

// Fixture steps.
func (s *hostScript) mkdir(rel string, mode os.FileMode) {
	s.must(os.Mkdir(s.p(rel), mode))
	s.must(os.Chmod(s.p(rel), mode))
	s.emit("mkdir", map[string]any{"path": rel, "mode": linuxPerm(mode)}, nil)
}

func (s *hostScript) write(rel, data string, mode os.FileMode, mtimeOff int64) {
	s.must(os.WriteFile(s.p(rel), []byte(data), mode))
	s.must(os.Chmod(s.p(rel), mode))
	ns := pinnedNS + mtimeOff
	s.must(os.Chtimes(s.p(rel), time.Unix(0, ns), time.Unix(0, ns)))
	s.emit("write", map[string]any{"path": rel, "data": data, "mode": linuxPerm(mode), "ns": ns}, nil)
}

func (s *hostScript) chtimes(rel string, off int64) {
	ns := pinnedNS + off
	s.must(os.Chtimes(s.p(rel), time.Unix(0, ns), time.Unix(0, ns)))
	s.emit("chtimes", map[string]any{"path": rel, "ns": ns}, nil)
}

func (s *hostScript) symlink(target, rel string) {
	s.must(os.Symlink(target, s.p(rel)))
	s.emit("symlink", map[string]any{"target": target, "path": rel}, nil)
}

func (s *hostScript) chmod(rel string, mode os.FileMode) {
	s.must(os.Chmod(s.p(rel), mode))
	s.emit("chmod", map[string]any{"path": rel, "mode": linuxPerm(mode)}, nil)
}

func (s *hostScript) rename(from, to string) {
	s.must(os.Rename(s.p(from), s.p(to)))
	s.emit("rename", map[string]any{"from": from, "to": to}, nil)
}

func (s *hostScript) remove(rel string) {
	s.must(os.Remove(s.p(rel)))
	s.emit("remove", map[string]any{"path": rel}, nil)
}

// tree lists every entry under rel, sorted, with type, permissions, size,
// link target, and file contents.
func (s *hostScript) tree(rel string) []string {
	var out []string
	base := s.p(rel)
	_ = filepath.Walk(base, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			out = append(out, "error "+s.norm(err.Error()))
			return nil
		}
		r, _ := filepath.Rel(base, p)
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			t, _ := os.Readlink(p)
			out = append(out, "l "+r+" -> "+t)
		case fi.IsDir():
			out = append(out, "d "+r+" "+modeOct(os.FileMode(linuxPerm(fi.Mode()))))
		default:
			b, _ := os.ReadFile(p)
			st := fi.Sys().(*syscall.Stat_t)
			out = append(out, "f "+r+" "+modeOct(os.FileMode(linuxPerm(fi.Mode())))+" nlink="+itoa(int64(st.Nlink))+" mtime="+itoa(normNS(fi.ModTime().UnixNano()))+" "+string(b))
		}
		return nil
	})
	sort.Strings(out)
	return out
}

// linuxPerm gives the chmod bits of a Go file mode.
func linuxPerm(m os.FileMode) uint32 {
	v := uint32(m.Perm())
	if m&os.ModeSetuid != 0 {
		v |= 0o4000
	}
	if m&os.ModeSetgid != 0 {
		v |= 0o2000
	}
	if m&os.ModeSticky != 0 {
		v |= 0o1000
	}
	return v
}

func modeOct(m os.FileMode) string { return "0" + strconvFormat(uint64(m), 8) }

func strconvFormat(v uint64, base int) string {
	if v == 0 {
		return "0"
	}
	var b []byte
	for v > 0 {
		b = append([]byte{"0123456789abcdef"[v%uint64(base)]}, b...)
		v /= uint64(base)
	}
	return string(b)
}

func itoa(v int64) string {
	if v < 0 {
		return "-" + strconvFormat(uint64(-v), 10)
	}
	return strconvFormat(uint64(v), 10)
}

func normNS(v int64) int64 {
	if v > nowNS {
		return 0
	}
	return v
}

func (s *hostScript) treeStep(rel string) {
	s.emit("tree", map[string]any{"path": rel}, s.tree(rel))
}

// rpcfs steps.
func (s *hostScript) serveConfig(rootRel string, single bool, leaf string, ro bool, maxRead int64, maxEvent int, watch bool) {
	root, err := os.OpenRoot(s.p(rootRel))
	s.must(err)
	s.cfg = rpcfsServeConfig{root: root, singleFile: single, leafName: leaf, readOnly: ro, maxReadBytes: maxRead, maxEventBytes: maxEvent}
	if s.watcher != nil {
		watcherClose(s.watcher)
		s.watcher = nil
	}
	if watch {
		s.watcher = newRPCFSHostWatcher(root, single, leaf, time.Hour, 3, func(ev control.RPCFSNotifyEvent) {
			s.events = append(s.events, ev)
		})
		s.cfg.watcher = s.watcher
	}
	s.emit("serve", map[string]any{"root": rootRel, "single": single, "leaf": leaf, "ro": ro, "maxRead": maxRead, "maxEvent": maxEvent, "watch": watch}, nil)
}

func normEntry(e *control.RPCFSEntry) {
	e.AtimeNS, e.MtimeNS, e.CtimeNS = normNS(e.AtimeNS), normNS(e.MtimeNS), normNS(e.CtimeNS)
	if e.Mode&0o170000 == 0o040000 {
		e.Size = 0
	}
}

func (s *hostScript) rpc(req control.RPCFSRequest) {
	resp := serveRPCFSRequestWithConfig(s.cfg, req)
	if resp.Entry != nil {
		normEntry(resp.Entry)
	}
	for i := range resp.Entries {
		normEntry(&resp.Entries[i])
	}
	raw, err := json.Marshal(resp)
	s.must(err)
	reqRaw, err := json.Marshal(req)
	s.must(err)
	var args map[string]any
	dec := json.NewDecoder(bytes.NewReader(reqRaw))
	dec.UseNumber()
	s.must(dec.Decode(&args))
	s.emit("rpcfs", args, string(raw))
}

func (s *hostScript) watchAdd(rel string) {
	s.emit("watchAdd", map[string]any{"path": rel}, watcherAdd(s.watcher, rel))
}

func (s *hostScript) watchRemove(rel string) {
	watcherRemove(s.watcher, rel)
	s.emit("watchRemove", map[string]any{"path": rel}, nil)
}

func (s *hostScript) scan() {
	s.events = nil
	watcherScanAll(s.watcher, nil)
	// One watch target per scan keeps map order out of the output; sort
	// stably by path for scans of several targets.
	sort.SliceStable(s.events, func(i, j int) bool { return s.events[i].Path < s.events[j].Path })
	out := make([]string, 0, len(s.events))
	for _, ev := range s.events {
		raw, _ := json.Marshal(ev)
		out = append(out, string(raw))
	}
	s.emit("scan", nil, out)
}

// tar steps.
type tarEntry struct {
	name, link, data string
	typ              byte
	mode             int64
}

func buildHostTar(entries []tarEntry) []byte {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		hdr := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: e.mode, Linkname: e.link, ModTime: time.Unix(0, pinnedNS).Truncate(time.Second)}
		if e.typ == tar.TypeReg {
			hdr.Size = int64(len(e.data))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			panic(err)
		}
		if e.typ == tar.TypeReg {
			_, _ = tw.Write([]byte(e.data))
		}
	}
	_ = tw.Close()
	return buf.Bytes()
}

func (s *hostScript) extract(dest string, entries []tarEntry, rename string, strip bool) {
	raw := buildHostTar(entries)
	err := extractTarToHostDir(bytes.NewReader(raw), s.p(dest), hostExtractOptions{renameSingleTo: rename, stripTopDir: strip})
	s.emit("extract", map[string]any{"dest": dest, "tar": base64.StdEncoding.EncodeToString(raw), "rename": rename, "strip": strip},
		map[string]any{"err": s.norm(errText(err)), "tree": s.tree(dest)})
}

func (s *hostScript) pack(src, rename string, follow bool) {
	var buf bytes.Buffer
	err := packHostToTar(&buf, s.dir+"/"+src, rename, follow)
	var entries []string
	tr := tar.NewReader(bytes.NewReader(buf.Bytes()))
	for {
		hdr, terr := tr.Next()
		if terr != nil {
			if terr != io.EOF {
				entries = append(entries, "error "+terr.Error())
			}
			break
		}
		data, _ := io.ReadAll(tr)
		self := hdr.Uid == os.Getuid() && hdr.Gid == os.Getgid()
		entries = append(entries, string(hdr.Typeflag)+" "+hdr.Name+" mode="+modeOct(os.FileMode(hdr.Mode))+" size="+itoa(hdr.Size)+
			" mtime="+itoa(normNS(hdr.ModTime.UnixNano()))+" link="+hdr.Linkname+" self="+boolText(self)+" named="+boolText(hdr.Uname != "" && hdr.Gname != "")+
			" format="+hdr.Format.String()+" data="+string(data))
	}
	s.emit("pack", map[string]any{"src": src, "rename": rename, "follow": follow},
		map[string]any{"err": s.norm(errText(err)), "len": buf.Len(), "entries": entries})
}

func boolText(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func newHostScript(t *testing.T) *hostScript {
	return &hostScript{t: t, dir: t.TempDir()}
}

func (s *hostScript) close() {
	if s.watcher != nil {
		watcherClose(s.watcher)
	}
}

const testPolicyYAML = `egress:
  default: deny
  rules:
    - action: allow
      cidr: 203.0.113.0/24
      protocol: tcp
      ports: "443"
ingress:
  default: allow
`

func policyOut(p gvx.NATPolicyConfig, err error) map[string]any {
	if err != nil {
		return map[string]any{"policy": nil, "err": err.Error()}
	}
	raw, _ := json.Marshal(p)
	return map[string]any{"policy": string(raw), "err": ""}
}

func TestGoldenRungvxHost(t *testing.T) {
	dir := goldenDir(t)
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)
	var lines []string
	pure := func(kind string, in, out any) {
		lines = append(lines, jsonLine(hstep{Step: kind, Args: map[string]any{"in": in}, Out: out}))
	}

	// NAT policy files.
	for _, y := range []string{
		testPolicyYAML,
		"# comment\n---\n" + testPolicyYAML + "...\n",
		"egress: {default: deny, rules: [{action: allow, cidr: '10.0.0.0/8', ports: \"80,443\"}]}\ningress: {default: allow}\n",
		"egress:\n  default: deny\n  rules:\n  - action: allow\n    protocol: udp\n    ports: '53'\ningress:\n  default: \"allow\"  # trailing\n",
		testPolicyYAML + "extra: deny\n",
		strings.Replace(testPolicyYAML, "ingress:\n", "ingress:\n  extra: deny\n", 1),
		testPolicyYAML + "ingress:\n  default: allow\n",
		strings.Replace(testPolicyYAML, "default: deny", "default: deny\n  default: deny", 1),
		testPolicyYAML + "---\n" + testPolicyYAML,
		strings.Replace(testPolicyYAML, `ports: "443"`, "ports: null", 1),
		strings.Replace(testPolicyYAML, `ports: "443"`, "ports: 443", 1),
		strings.Replace(testPolicyYAML, `ports: "443"`, "ports: true", 1),
		strings.Replace(testPolicyYAML, `ports: "443"`, "ports: 2001-12-14", 1),
		strings.Replace(testPolicyYAML, `ports: "443"`, "ports: 0x1BB", 1),
		strings.Replace(testPolicyYAML, `ports: "443"`, "ports: 1.5", 1),
		strings.Replace(testPolicyYAML, `ports: "443"`, "ports: 443-445", 1),
		strings.Replace(testPolicyYAML, `ports: "443"`, "ports: !!str 443", 1),
		"egress: &direction {default: deny}\ningress: *direction\n",
		"egress: {<<: {default: deny}}\ningress: {default: allow}\n",
		"egress:\n  default:\n    deeper:\n      deepest:\n        x: y\n",
		"\"egress\": {'default': 'deny'}\n'ingress': {\"default\": \"all\\x6fw\"}\n",
		"",
		"# only a comment\n",
		"- a\n- b\n",
		"egress: [deny]\ningress: {default: allow}\n",
		"egress:\n  default: deny\n  rules: []\ningress:\n  default: allow\n",
	} {
		p, err := parseYAMLNATPolicy(strings.NewReader(y))
		pure("yaml", y, policyOut(p, err))
	}
	{
		s := newHostScript(t)
		for _, c := range []struct{ name, data string }{
			{"p.json", `{"egress":{"default":"deny"},"ingress":{"default":"allow"}}`},
			{"p.JSON", `{"egress":{"default":"deny"},"ingress":{"default":"allow"}}`},
			{"p.yml", testPolicyYAML},
			{"p.txt", testPolicyYAML},
			{"noext", testPolicyYAML},
			{"bad.json", testPolicyYAML},
		} {
			s.must(os.WriteFile(s.p(c.name), []byte(c.data), 0o644))
			p, err := readNATPolicyFile(s.p(c.name))
			out := policyOut(p, err)
			out["err"] = s.norm(out["err"].(string))
			pure("policyFile", map[string]any{"name": c.name, "data": c.data}, out)
		}
		p, err := readNATPolicyFile(s.p("missing.json"))
		out := policyOut(p, err)
		out["err"] = s.norm(out["err"].(string))
		pure("policyFile", map[string]any{"name": "missing.json"}, out)
	}

	// Pure path rules.
	for _, raw := range []string{"-", ":/a", "box:/a/b", "C:\\x", "c:/y", "./a:b", "a/b:c", "name:", "plain", ":"} {
		e := parseCPEndpoint(raw)
		pure("cpEndpoint", raw, map[string]any{"guest": e.isGuest, "pipe": e.isPipe, "name": e.sandboxName, "path": e.path})
	}
	for _, c := range []struct {
		raw    string
		rename string
		strip  bool
	}{
		{"a/b", "", false}, {"/a/b", "", false}, {"./", "", false}, {"a/../b", "", false}, {"C:/x", "", false}, {"a\\b", "", false},
		{"x\x00y", "", false}, {"top", "", true}, {"top/sub/f", "", true}, {"top/", "", true}, {"one", "renamed", false}, {".", "", false},
	} {
		rel, skip, err := sanitizeHostTarPath(c.raw, hostExtractOptions{renameSingleTo: c.rename, stripTopDir: c.strip})
		pure("sanitize", map[string]any{"raw": c.raw, "rename": c.rename, "strip": c.strip}, map[string]any{"rel": rel, "skip": skip, "err": errText(err)})
	}
	for _, c := range [][2]string{
		{"a", "b"}, {"a", "../b"}, {"d/a", "../b"}, {"d/a", "../../b"}, {"a", "/etc"}, {"a", "C:x"}, {"a", "x\\y"}, {"a", ""},
		{"d/e/a", "../x/../y"}, {"d/a", "./../b"}, {"a", "x\x00"},
	} {
		pure("symlinkTarget", c, errText(validateSafeSymlinkTarget(c[0], c[1])))
	}
	for _, n := range []string{"ok", "", ".", "..", "a/b", "a\\b", "c:", "x\x00"} {
		pure("renameSegment", n, errText(validateRenameSingleSegment(n)))
	}
	for _, raw := range []string{"", ".", "/", "a/b/", "/a//b/./c", "a/../b", "..", "C:/x", "a\\b", "x\x00"} {
		rel, ok := cleanRPCFSRelPath(raw)
		pure("cleanRel", raw, map[string]any{"rel": rel, "ok": ok})
	}
	for _, raw := range []string{"/h:/g", " /h : /g ", "C:\\h:/g", "nocolon", ":/g", "/h:", ""} {
		h, g, err := parseServeMountSpec(raw)
		pure("serveSpec", raw, map[string]any{"host": h, "guest": g, "err": errText(err)})
	}
	for _, rel := range []string{".", "", "a", "a/b", "long/path/name.txt"} {
		pure("ino", rel, strconvFormat(stablePathIno(rel), 10))
	}
	for _, m := range []os.FileMode{0o644, 0o444, os.ModeDir | 0o755, os.ModeDir | 0o555, os.ModeSymlink | 0o777, os.ModeSetuid | os.ModeSetgid | os.ModeSticky | 0o700} {
		pure("modeWin", uint32(m), map[string]any{"windows": osModeToLinuxModeForOS("windows", m), "linux": osModeToLinuxModeForOS("linux", m)})
	}
	for _, c := range []struct {
		single bool
		rels   []string
	}{{true, []string{"a"}}, {false, []string{"a/b", "a"}}, {false, []string{".", ""}}, {false, []string{"x", "y/z"}}} {
		pure("affected", map[string]any{"single": c.single, "rels": c.rels}, affectedWatchPaths(c.single, c.rels))
	}
	writeLines(t, filepath.Join(dir, "host_pure.txt"), lines)

	// Packing.
	{
		s := newHostScript(t)
		s.mkdir("src", 0o755)
		s.mkdir("src/sub", 0o750)
		s.write("src/a.txt", "alpha", 0o644, 700_000_000)
		s.write("src/sub/b.txt", "beta", 0o600, 0)
		s.write("src/sub/x.sh", "#!/bin/sh\n", os.ModeSetuid|0o755, 400_000_000)
		s.symlink("a.txt", "src/link")
		s.symlink("sub", "src/dirlink")
		s.chtimes("src/sub", 0)
		s.chtimes("src", 0)
		s.pack("src", "", false)
		s.pack("src/.", "", false)
		s.pack("src", "renamed", false)
		s.pack("src/a.txt", "", false)
		s.pack("src/a.txt", "other", false)
		s.pack("src/link", "", false)
		s.pack("src/link", "", true)
		s.pack("src", "", true)
		s.pack("missing", "", false)
		lines = s.lines
		s.close()
	}
	writeLines(t, filepath.Join(dir, "host_pack.txt"), lines)

	// Extraction.
	{
		s := newHostScript(t)
		s.extract("out1", []tarEntry{
			{name: "top/", typ: tar.TypeDir, mode: 0o755},
			{name: "top/f.txt", typ: tar.TypeReg, mode: 0o640, data: "hello"},
			{name: "top/empty", typ: tar.TypeReg, mode: 0, data: ""},
			{name: "top/l", typ: tar.TypeSymlink, link: "f.txt"},
			{name: "top/h", typ: tar.TypeLink, link: "top/f.txt"},
			{name: "top/deep/er/g", typ: tar.TypeReg, mode: 0o600, data: "g"},
			{name: "./", typ: tar.TypeDir, mode: 0o755},
		}, "", false)
		s.extract("out2", []tarEntry{{name: "top/", typ: tar.TypeDir, mode: 0o755}, {name: "top/f", typ: tar.TypeReg, mode: 0o644, data: "x"}}, "", true)
		s.extract("out3", []tarEntry{{name: "f", typ: tar.TypeReg, mode: 0o644, data: "one"}}, "renamed.txt", false)
		s.extract("out4", []tarEntry{{name: "f", typ: tar.TypeReg, mode: 0o644, data: "one"}, {name: "g", typ: tar.TypeReg, mode: 0o644, data: "two"}}, "single", false)
		s.extract("out5", []tarEntry{{name: "../evil", typ: tar.TypeReg, mode: 0o644, data: "x"}}, "", false)
		s.extract("out6", []tarEntry{{name: "l", typ: tar.TypeSymlink, link: "/etc/passwd"}}, "", false)
		s.extract("out7", []tarEntry{{name: "l", typ: tar.TypeSymlink, link: "../up"}}, "", false)
		s.extract("out8", []tarEntry{{name: "d/l", typ: tar.TypeSymlink, link: "../ok"}, {name: "d/l/f", typ: tar.TypeReg, mode: 0o644, data: "x"}}, "", false)
		s.extract("out9", []tarEntry{{name: "h", typ: tar.TypeLink, link: "missing"}}, "", false)
		s.extract("out10", []tarEntry{{name: "d", typ: tar.TypeDir, mode: 0o755}, {name: "h", typ: tar.TypeLink, link: "d"}}, "", false)
		s.extract("out11", []tarEntry{{name: "d", typ: tar.TypeDir, mode: 0o755}}, "single", false)
		s.extract("out12", []tarEntry{{name: "f", typ: tar.TypeReg, mode: 0o644, data: "x"}, {name: "f/g", typ: tar.TypeReg, mode: 0o644, data: "y"}}, "", false)
		s.extract("out13", []tarEntry{{name: "l", typ: tar.TypeSymlink, link: "t"}, {name: "l", typ: tar.TypeReg, mode: 0o644, data: "replaced"}}, "", false)
		s.extract("out14", []tarEntry{{name: "f", typ: tar.TypeReg, mode: 0o644, data: "x"}}, "bad/name", false)
		s.extract("out15", []tarEntry{{name: "f", typ: tar.TypeReg, mode: 0o644, data: "first"}, {name: "f", typ: tar.TypeReg, mode: 0o600, data: "2nd"}}, "", false)
		s.extract("out16", []tarEntry{{name: "d/", typ: tar.TypeDir, mode: 0o755}, {name: "d", typ: tar.TypeSymlink, link: "x"}}, "", false)
		lines = s.lines
		s.close()
	}
	writeLines(t, filepath.Join(dir, "host_extract.txt"), lines)

	// The rpcfs server.
	{
		s := newHostScript(t)
		s.mkdir("root", 0o755)
		s.mkdir("root/d", 0o755)
		s.write("root/f.txt", "0123456789", 0o644, 0)
		s.write("root/d/g", "gee", 0o600, 1)
		s.symlink("f.txt", "root/lnk")
		s.symlink("../../outside", "root/d/esc")
		s.symlink("/etc", "root/abs")
		s.chtimes("root/d", 2)
		s.chtimes("root", 3)
		s.serveConfig("root", false, "", false, 4, 1024, false)
		rq := func(r control.RPCFSRequest) { s.rpc(r) }
		id := uint64(0)
		next := func(op, p string) control.RPCFSRequest { id++; return control.RPCFSRequest{ID: id, Op: op, Path: p} }
		rq(next("stat", ""))
		rq(next("stat", "f.txt"))
		rq(next("stat", "/d/g"))
		rq(next("stat", "lnk"))
		rq(next("stat", "nope"))
		rq(next("stat", "../x"))
		rq(next("stat", "d/esc/x"))
		rq(next("stat", "abs/passwd"))
		rq(next("readdir", "."))
		r := next("readdir", ".")
		r.Offset = 2
		rq(r)
		r = next("readdir", ".")
		r.Offset = 99
		rq(r)
		r = next("readdir", ".")
		r.Offset = -1
		rq(r)
		rq(next("readdir", "f.txt"))
		r = next("read", "f.txt")
		r.Length = 100
		rq(r)
		r = next("read", "f.txt")
		r.Offset, r.Length = 8, 3
		rq(r)
		r = next("read", "f.txt")
		r.Offset, r.Length = 2, 3
		rq(r)
		r = next("read", "lnk")
		r.Length = 3
		rq(r)
		r = next("read", "d")
		r.Length = 3
		rq(r)
		r = next("write", "f.txt")
		r.Offset, r.Data = 2, []byte("AB")
		rq(r)
		r = next("read", "f.txt")
		r.Length = 4
		rq(r)
		r = next("create", "new.txt")
		r.Mode = 0o640
		rq(r)
		r = next("create", "new.txt")
		r.Mode, r.Flags = 0o640, control.LinuxOExcl
		rq(r)
		r = next("mkdir", "nd")
		r.Mode = 0o750
		rq(r)
		r = next("mkdir", "nd")
		r.Mode = 0o750
		rq(r)
		r = next("truncate", "new.txt")
		r.Size = 5
		rq(r)
		rq(next("stat", "new.txt"))
		r = next("chmod", "new.txt")
		r.Mode = 0o600
		rq(r)
		r = next("utimens", "new.txt")
		r.SetMtime, r.MtimeNS = true, pinnedNS+5
		rq(r)
		rq(next("stat", "new.txt"))
		r = next("symlink", "sl")
		r.Target = "f.txt"
		rq(r)
		r = next("symlink", "sl2")
		r.Target = "../f.txt"
		rq(r)
		r = next("symlink", "d/sl3")
		r.Target = "../f.txt"
		rq(r)
		rq(next("readlink", "sl"))
		rq(next("readlink", "f.txt"))
		r = next("rename", "new.txt")
		r.NewPath = "d/moved.txt"
		rq(r)
		r = next("rename", "d/esc")
		r.NewPath = "esc2"
		rq(r)
		r = next("rename", "nd")
		r.NewPath = "../out"
		rq(r)
		rq(next("unlink", "d"))
		rq(next("rmdir", "f.txt"))
		rq(next("rmdir", "d"))
		rq(next("unlink", "d/moved.txt"))
		rq(next("rmdir", "nd"))
		rq(next("bogus", "."))
		rq(next("watch", "."))
		s.serveConfig("root", false, "", true, 0, 0, false)
		r = next("write", "f.txt")
		r.Data = []byte("x")
		rq(r)
		rq(next("unlink", "f.txt"))
		rq(next("readdir", "d"))
		s.serveConfig("root", true, "f.txt", false, 0, 0, false)
		rq(next("stat", "."))
		rq(next("stat", "x"))
		rq(next("readdir", "."))
		rq(next("unlink", "."))
		rq(next("readlink", "."))
		r = next("read", ".")
		r.Length = 5
		rq(r)
		r = next("chmod", ".")
		r.Mode = 0o640
		rq(r)
		rq(next("stat", "."))
		s.treeStep("root")
		lines = s.lines
		s.close()
	}
	writeLines(t, filepath.Join(dir, "host_rpcfs.txt"), lines)

	// The watcher.
	{
		s := newHostScript(t)
		s.mkdir("w", 0o755)
		s.mkdir("w/sub", 0o755)
		s.write("w/a", "aaa", 0o644, 0)
		s.write("w/b", "bbb", 0o644, 1)
		s.write("w/sub/c", "c", 0o644, 2)
		s.serveConfig("w", false, "", false, 0, 0, true)
		s.watchAdd(".")
		s.watchAdd(".")
		s.watchAdd("nope")
		s.scan()
		s.write("w/n", "new", 0o644, 3)
		s.scan()
		s.write("w/a", "aaaa", 0o644, 0)
		s.scan()
		s.chmod("w/b", 0o600)
		s.scan()
		s.rename("w/b", "w/b2")
		s.scan()
		s.rename("w/n", "w/a")
		s.scan()
		s.remove("w/b2")
		s.mkdir("w/nd", 0o755)
		s.scan()
		s.chmod("w/sub", 0o700)
		s.scan()
		s.rename("w/sub", "w/sub2")
		s.scan()
		id := uint64(100)
		r := control.RPCFSRequest{ID: id, Op: "create", Path: "byguest", Mode: 0o644}
		s.rpc(r)
		s.scan()
		r = control.RPCFSRequest{ID: id + 1, Op: "watch", Path: "sub2"}
		s.rpc(r)
		s.watchRemove(".")
		s.write("w/sub2/c", "changed", 0o644, 2)
		s.scan()
		s.remove("w/sub2/c")
		s.scan()
		s.watchAdd("a")
		s.watchAdd("sub2")
		s.watchAdd("byguest")
		s.watchRemove("sub2")
		s.write("w/a", "z", 0o644, 9)
		s.scan()
		s.remove("w/a")
		s.scan()
		s.serveConfig("w", true, "byguest", false, 0, 0, true)
		s.watchAdd("x")
		s.watchAdd(".")
		s.write("w/byguest", "data", 0o644, 4)
		s.scan()
		s.chmod("w/byguest", 0o600)
		s.scan()
		lines = s.lines
		s.close()
	}
	writeLines(t, filepath.Join(dir, "host_watch.txt"), lines)
	_ = unsafe.Pointer(nil)
}
