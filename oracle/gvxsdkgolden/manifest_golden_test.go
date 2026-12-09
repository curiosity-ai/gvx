package gvxsdkgolden

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
	"unsafe"

	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/netbackend"
)

// sandboxMount mirrors gvx.sandboxMount. The golden code sets only the
// fields that the manifest functions read; the handle fields are tested for
// nil only, so any non-nil pointer stands for an open handle.
type sandboxMount struct {
	gvx.Mount
	hostPath         string
	hostFile         bool
	backingReadOnly  bool
	dynamic          bool
	workspace        unsafe.Pointer
	volume           unsafe.Pointer
	upperVolume      unsafe.Pointer
	hasSandboxExt    bool
	sandboxExtHandle int64
}

// sandboxServeMount mirrors gvx.sandboxServeMount.
type sandboxServeMount struct {
	gvx.ServeMount
	hostPath    string
	localClient any
}

//go:linkname readAndParseManifest z.gfire.dev/gvx/pkg/gvx.readAndParseManifest
func readAndParseManifest(dir string) (gvx.CheckpointManifest, error)

//go:linkname validateManifestNATPolicy z.gfire.dev/gvx/pkg/gvx.validateManifestNATPolicy
func validateManifestNATPolicy(m gvx.CheckpointManifest, supplied bool) error

//go:linkname validateManifestMountsPreflight z.gfire.dev/gvx/pkg/gvx.validateManifestMountsPreflight
func validateManifestMountsPreflight(m gvx.CheckpointManifest) error

//go:linkname inheritRestoreMountLimits z.gfire.dev/gvx/pkg/gvx.inheritRestoreMountLimits
func inheritRestoreMountLimits(cfg *gvx.Config, m gvx.CheckpointManifest) error

//go:linkname prepareRestoreConfigMounts z.gfire.dev/gvx/pkg/gvx.prepareRestoreConfigMounts
func prepareRestoreConfigMounts(cfg *gvx.Config, m gvx.CheckpointManifest) (map[string]bool, error)

//go:linkname sandboxManifestMounts z.gfire.dev/gvx/pkg/gvx.sandboxManifestMounts
func sandboxManifestMounts(mounts []sandboxMount) []gvx.ManifestMount

//go:linkname validateManifestMounts z.gfire.dev/gvx/pkg/gvx.(*Sandbox).validateManifestMounts
func validateManifestMounts(s *gvx.Sandbox, bundleMounts []gvx.ManifestMount) error

// addrRE matches heap addresses in %+v text.
var addrRE = regexp.MustCompile(`0x[0-9a-f]+`)

// handle is a non-nil stand-in for an open workspace or volume.
var handle = unsafe.Pointer(new([64]byte))

// pm describes one prepared mount in a case.
type pm struct {
	Mount                                         gvx.Mount
	HostPath                                      string
	BackingReadOnly, Dynamic, Workspace, Volume, Upper bool
}

func (p pm) mirror() sandboxMount {
	sm := sandboxMount{Mount: p.Mount, hostPath: p.HostPath, backingReadOnly: p.BackingReadOnly, dynamic: p.Dynamic}
	if p.Workspace {
		sm.workspace = handle
	}
	if p.Volume {
		sm.volume = handle
	}
	if p.Upper {
		sm.upperVolume = handle
	}
	return sm
}

func sandboxField[T any](s *gvx.Sandbox, name string) *T {
	f := reflect.ValueOf(s).Elem().FieldByName(name)
	return (*T)(unsafe.Pointer(f.UnsafeAddr()))
}

func bp(b bool) *bool { return &b }

func TestGoldenGvxManifest(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_GVXSDK")
	if dir == "" {
		t.Skip("GVX_GOLDEN_GVXSDK is not set")
	}
	tmp, err := os.MkdirTemp("", "gvx2-golden-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmp)
	tmp, _ = filepath.EvalSymlinks(tmp)
	if err := os.MkdirAll(filepath.Join(tmp, "vols"), 0o755); err != nil {
		t.Fatal(err)
	}
	o := &out{repl: func(s string) string { return strings.ReplaceAll(s, tmp, "$T") }}

	created := time.Date(2026, 3, 4, 5, 6, 7, 890123000, time.UTC)
	marshal := []gvx.CheckpointManifest{
		{Version: 1, GOOS: "linux", GOARCH: "amd64", Platform: "systrap", Arch: "amd64", NetMode: "nat", CreatedAt: created},
		{Version: 1, GOOS: "linux", GOARCH: "amd64", Platform: "systrap", Arch: "amd64", NetMode: "nat", NATPolicyRequired: true, CreatedAt: created.Add(-890123000)},
		{Version: 2, GOOS: "darwin", GOARCH: "arm64", Platform: "hvf", Arch: "arm64", NetMode: "nat", NATPolicyRequired: true,
			UserAddressHoles: []gvx.AddrHoleEntry{{Start: 0x1000, End: 0x2000}}, LayerDigests: []string{"sha256:aa", "sha256:bb"}, RootVolume: true,
			Eth0: &netbackend.Eth0Config{Addresses: []string{"10.0.2.15/24"}, MTU: 1400, Routes: []netbackend.Eth0Route{{Destination: "0.0.0.0/0", Gateway: "10.0.2.2"}, {Destination: "10.9.0.0/16", MTU: 9000}}},
			MemoryLimitBytes: 1 << 30, CreatedAt: time.Date(2025, 1, 2, 3, 4, 5, 0, time.FixedZone("x", 3600))},
		{Version: 3, GOOS: "windows", GOARCH: "amd64", Platform: "whpx", Arch: "amd64", NetMode: "none", CreatedAt: created,
			Mounts: []gvx.ManifestMount{{Type: "volume", GuestPath: "/v", Kind: "ext4lite", Label: "vol<&>", BackingReadOnly: bp(false), VolumeLimit: &gvx.ManifestVolumeLimit{MaxBytes: 16 << 20}},
				{Type: "bind", GuestPath: "/b", ReadOnly: true, Kind: "hostfs", Label: "/hé", PermMode: "host", SymlinkMode: "host", Dynamic: true, Scratch: true, SingleFile: true}}},
		{Version: 3, NetMode: "nat", NATPolicyRequired: true},
	}
	for _, m := range marshal {
		b, err := json.Marshal(m)
		o.rec("marshal", m, res(string(b), err))
	}

	parse := []string{
		`{"version":1,"goos":"linux","goarch":"amd64","platform":"systrap","arch":"amd64","net_mode":"nat","created_at":"2026-03-04T05:06:07.89012Z"}`,
		`{"version":3,"mounts":[{"type":"volume","guest_path":"/v","read_only":true,"backing_read_only":true,"kind":"ext4lite","volume_limit":{"max_bytes":16777216}}],"net_mode":"nat","nat_policy_required":true,"created_at":"0001-01-01T00:00:00Z","eth0":{"addresses":["10.0.2.15/24"],"routes":[{"destination":"0.0.0.0/0","gateway":"10.0.2.2"}]}}`,
		`{"version":"1"}`, `{"version":1.5}`, `not json`, `{"created_at":"yesterday"}`, `{"mounts":{}}`, `{"unknown":1,"version":2}`, ``, `{"user_address_holes":[{"start":-1}]}`,
		`{"version":1}trailing`, `{"memory_limit_bytes":18446744073709551615,"version":1}`, `[]`, `null`, `{"VERSION":2,"GoOs":"x"}`,
		`{"mounts":[{"type":5}]}`, `{"eth0":{"mtu":-1}}`, `{"root_volume":"yes"}`,
	}
	for i, text := range parse {
		d := filepath.Join(tmp, "m", string(rune('a'+i)))
		_ = os.MkdirAll(d, 0o755)
		if err := os.WriteFile(filepath.Join(d, "manifest.json"), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		m, err := readAndParseManifest(d)
		if err != nil {
			o.rec("parse", []string{text, d}, errOf(err))
			continue
		}
		b, _ := json.Marshal(m)
		o.rec("parse", []string{text, d}, map[string]any{"ok": string(b)})
	}
	big := filepath.Join(tmp, "m", "big")
	_ = os.MkdirAll(big, 0o755)
	_ = os.WriteFile(filepath.Join(big, "manifest.json"), []byte(`{"version":1,"layer_digests":["`+strings.Repeat("a", 1<<20)+`"]}`), 0o644)
	_, err = readAndParseManifest(big)
	o.rec("parse-big", big, errOf(err))
	_, err = readAndParseManifest(filepath.Join(tmp, "m", "missing"))
	o.rec("parse-missing", filepath.Join(tmp, "m", "missing"), errOf(err))
	odd := filepath.Join(tmp, "m", "odd")
	_ = os.MkdirAll(filepath.Join(odd, "dir", "manifest.json"), 0o750)
	_ = os.MkdirAll(filepath.Join(odd, "nofile"), 0o755)
	_ = os.MkdirAll(filepath.Join(odd, "link"), 0o755)
	_ = os.WriteFile(filepath.Join(odd, "target.json"), []byte(`{"version":1}`), 0o600)
	_ = os.Symlink("../target.json", filepath.Join(odd, "link", "manifest.json"))
	_ = os.WriteFile(filepath.Join(odd, "file"), nil, 0o600)
	for _, sub := range []string{"dir", "nofile", "link", "file"} {
		_, err = readAndParseManifest(filepath.Join(odd, sub))
		o.rec("parse-odd", filepath.Join(odd, sub), errOf(err))
	}

	type nc struct {
		Version  int
		NetMode  string
		Required bool
		Supplied bool
	}
	for _, v := range []int{0, 1, 2, 3, 4} {
		for _, nm := range []string{"nat", "none"} {
			for _, req := range []bool{false, true} {
				for _, sup := range []bool{false, true} {
					c := nc{v, nm, req, sup}
					err := validateManifestNATPolicy(gvx.CheckpointManifest{Version: v, NetMode: gvx.NetMode(nm), NATPolicyRequired: req}, sup)
					o.rec("natpolicy", c, res(true, err))
				}
			}
		}
	}
	lim := func(n int64) *gvx.ManifestVolumeLimit { return &gvx.ManifestVolumeLimit{MaxBytes: n} }
	type mc struct {
		Version int
		Mounts  []gvx.ManifestMount
	}
	for _, c := range []mc{
		{1, nil},
		{3, nil},
		{1, []gvx.ManifestMount{{GuestPath: "rel"}}},
		{1, []gvx.ManifestMount{{GuestPath: "/a"}, {GuestPath: "/a"}}},
		{1, []gvx.ManifestMount{{GuestPath: "/a", Ephemeral: true}}},
		{1, []gvx.ManifestMount{{GuestPath: "/a", BackingReadOnly: bp(true)}}},
		{1, []gvx.ManifestMount{{GuestPath: "/a", BackingReadOnly: bp(true), ReadOnly: true}}},
		{2, []gvx.ManifestMount{{GuestPath: "/a", VolumeLimit: lim(16 << 20)}}},
		{3, []gvx.ManifestMount{{GuestPath: "/a", Type: "bind", Kind: "ext4lite", VolumeLimit: lim(16 << 20)}}},
		{3, []gvx.ManifestMount{{GuestPath: "/a", Type: "volume", Kind: "ext4lite", VolumeLimit: lim(0)}}},
		{3, []gvx.ManifestMount{{GuestPath: "/a", Type: "volume", Kind: "ext4lite", VolumeLimit: lim(17 << 20)}}},
		{3, []gvx.ManifestMount{{GuestPath: "/a", Type: "volume", Kind: "ext4lite", VolumeLimit: lim(16 << 20)}}},
		{3, []gvx.ManifestMount{{GuestPath: "/proc/x", Type: "volume"}}},
	} {
		o.rec("preflight", c, res(true, validateManifestMountsPreflight(gvx.CheckpointManifest{Version: c.Version, Mounts: c.Mounts})))
	}

	vols := filepath.Join(tmp, "vols")
	type rc struct {
		Mounts     []gvx.Mount
		Bundle     []gvx.ManifestMount
		RootVolume string
	}
	vm := func(name, path string, ro bool, size int64) gvx.Mount {
		return gvx.Mount{Kind: "volume", VolumeName: name, GuestPath: path, ReadOnly: ro, SizeBytes: size}
	}
	capped := func(path string, ro bool, backing *bool, n int64) gvx.ManifestMount {
		return gvx.ManifestMount{Type: "volume", GuestPath: path, ReadOnly: ro, BackingReadOnly: backing, Kind: "ext4lite", VolumeLimit: lim(n)}
	}
	for _, c := range []rc{
		{nil, nil, ""},
		{[]gvx.Mount{{Kind: "volume", GuestPath: "/e", Ephemeral: true}}, nil, ""},
		{[]gvx.Mount{vm("a", "/a", false, 32 << 20)}, nil, ""},
		{[]gvx.Mount{vm("a", "/a", false, 0)}, []gvx.ManifestMount{capped("/a", false, nil, 16 << 20)}, ""},
		{[]gvx.Mount{vm("a", "/a", false, 32 << 20)}, []gvx.ManifestMount{capped("/a", false, nil, 16 << 20)}, ""},
		{[]gvx.Mount{vm("a", "/a", false, 16 << 20)}, []gvx.ManifestMount{capped("/a", false, nil, 16 << 20)}, ""},
		{[]gvx.Mount{{Kind: "tmpfs", GuestPath: "/a"}}, []gvx.ManifestMount{capped("/a", false, nil, 16 << 20)}, ""},
		{[]gvx.Mount{{Kind: "volume", VolumeName: "a", Driver: "hostfs", GuestPath: "/a"}}, []gvx.ManifestMount{capped("/a", false, nil, 16 << 20)}, ""},
		{[]gvx.Mount{vm("a", "/a", true, 0)}, []gvx.ManifestMount{capped("/a", false, nil, 16 << 20)}, ""},
		{[]gvx.Mount{vm("a", "/a", false, 0)}, []gvx.ManifestMount{capped("/a", true, nil, 16 << 20)}, ""},
		{[]gvx.Mount{vm("a", "/a", true, 0)}, []gvx.ManifestMount{capped("/a", true, bp(true), 16 << 20)}, ""},
		{[]gvx.Mount{vm("a", "/a", false, 0)}, []gvx.ManifestMount{capped("/a", true, bp(false), 16 << 20)}, ""},
		{[]gvx.Mount{vm("a", "/a", false, 8)}, []gvx.ManifestMount{{Type: "volume", GuestPath: "/a"}}, ""},
		{[]gvx.Mount{{Kind: "overlay", VolumeName: "o", GuestPath: "/o"}}, []gvx.ManifestMount{{Type: "overlay", GuestPath: "/o", ReadOnly: true, BackingReadOnly: bp(false)}}, ""},
		{[]gvx.Mount{{Kind: "overlay", VolumeName: "o", GuestPath: "/o", ReadOnly: true}}, []gvx.ManifestMount{{Type: "overlay", GuestPath: "/o", ReadOnly: true, BackingReadOnly: bp(false)}}, ""},
		{[]gvx.Mount{vm("a", "/a", false, 0)}, []gvx.ManifestMount{{Type: "rpcfs", GuestPath: "/a", VolumeLimit: lim(16 << 20)}}, ""},
		{[]gvx.Mount{vm("a", "/a", false, 0), vm("a", "/b", false, 0)}, []gvx.ManifestMount{capped("/a", false, nil, 16 << 20)}, ""},
		{[]gvx.Mount{vm("r", "/a", false, 0)}, []gvx.ManifestMount{capped("/a", false, nil, 16 << 20)}, "r"},
		{[]gvx.Mount{vm("r", "/a", false, 0)}, []gvx.ManifestMount{capped("/a", false, nil, 16 << 20)}, "bad name"},
	} {
		m := gvx.CheckpointManifest{Version: 3, Mounts: c.Bundle}
		cfg := gvx.Config{VolumeDir: vols, Mounts: append([]gvx.Mount(nil), c.Mounts...), RootVolume: c.RootVolume}
		err := inheritRestoreMountLimits(&cfg, m)
		o.rec("inheritlimits", c, res(cfg.Mounts, err))
		cfg = gvx.Config{VolumeDir: vols, Mounts: append([]gvx.Mount(nil), c.Mounts...), RootVolume: c.RootVolume}
		ro, err := prepareRestoreConfigMounts(&cfg, m)
		if err != nil {
			o.rec("prepare", c, errOf(err))
			continue
		}
		keys := make([]string, 0, len(ro))
		for k := range ro {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var pairs [][]any
		for _, k := range keys {
			pairs = append(pairs, []any{k, ro[k]})
		}
		o.rec("prepare", c, map[string]any{"ok": []any{cfg.Mounts, pairs}})
	}

	type smc struct{ Mounts []pm }
	smCases := []smc{
		{nil},
		{[]pm{{Mount: gvx.Mount{Kind: "bind", HostPath: "rel", GuestPath: "/b", PermMode: "host", SymlinkMode: "contained"}, HostPath: "/abs/rel", Workspace: true}}},
		{[]pm{{Mount: gvx.Mount{Kind: "bind", HostPath: "/h", GuestPath: "/b", SymlinkMode: "host", PermMode: "virtual"}, Workspace: true, Dynamic: true}}},
		{[]pm{{Mount: gvx.Mount{Kind: "volume", VolumeName: "v", GuestPath: "/v", SizeBytes: 16 << 20}, Volume: true, BackingReadOnly: true}}},
		{[]pm{{Mount: gvx.Mount{Kind: "volume", ImagePath: "/i.ext4", GuestPath: "/v"}, Volume: true}}},
		{[]pm{{Mount: gvx.Mount{Kind: "volume", GuestPath: "/v", Ephemeral: true, SizeBytes: 16 << 20}, Volume: true}}},
		{[]pm{{Mount: gvx.Mount{Kind: "volume", VolumeName: "h", Driver: "hostfs", GuestPath: "/v"}, HostPath: "/vols/h", Workspace: true}}},
		{[]pm{{Mount: gvx.Mount{Kind: "volume", GuestPath: "/v"}, HostPath: "/vols/x", Workspace: true}}},
		{[]pm{{Mount: gvx.Mount{Kind: "overlay", HostPath: "/l", GuestPath: "/o", ReadOnly: true}, Workspace: true, Upper: true}}},
		{[]pm{{Mount: gvx.Mount{Kind: "overlay", HostPath: "/l", GuestPath: "/o"}, HostPath: "/abs/l", Workspace: true}}},
		{[]pm{{Mount: gvx.Mount{Kind: "overlay", VolumeName: "b", GuestPath: "/o", ReadOnly: true}, BackingReadOnly: true, Volume: true, Upper: true}}},
		{[]pm{{Mount: gvx.Mount{Kind: "overlay", ImagePath: "/b.ext4", GuestPath: "/o", Scratch: true}, Volume: true}}},
		{[]pm{{Mount: gvx.Mount{Kind: "tmpfs", GuestPath: "/t", ReadOnly: true}}, {Mount: gvx.Mount{Kind: "weird", GuestPath: "/w"}}}},
	}
	for _, c := range smCases {
		var ms []sandboxMount
		for _, p := range c.Mounts {
			ms = append(ms, p.mirror())
		}
		o.rec("manifestmounts", c, map[string]any{"ok": sandboxManifestMounts(ms)})
	}

	type vc struct {
		Bundle   []gvx.ManifestMount
		Prepared []pm
		Serve    []gvx.ServeMount
	}
	tm := func(path string, ro bool) pm { return pm{Mount: gvx.Mount{Kind: "tmpfs", GuestPath: path, ReadOnly: ro}} }
	for _, c := range []vc{
		{nil, nil, nil},
		{[]gvx.ManifestMount{{Type: "tmpfs", GuestPath: "/t", Kind: "tmpfs"}}, []pm{tm("/t", false)}, nil},
		{[]gvx.ManifestMount{{Type: "tmpfs", GuestPath: "/t", Kind: "tmpfs", Dynamic: true}}, []pm{tm("/t", false)}, nil},
		{[]gvx.ManifestMount{{Type: "tmpfs", GuestPath: "/t", Kind: "tmpfs", ReadOnly: true}}, []pm{tm("/t", false)}, nil},
		{[]gvx.ManifestMount{{Type: "tmpfs", GuestPath: "/t", Kind: "tmpfs"}}, []pm{tm("/u", false)}, nil},
		{nil, []pm{tm("/u", false)}, nil},
		{[]gvx.ManifestMount{{Type: "tmpfs", GuestPath: "/x/y/z", Dynamic: true, ReadOnly: true}, {Type: "tmpfs", GuestPath: "/a", Dynamic: true}, {Type: "tmpfs", GuestPath: "/t", Kind: "tmpfs"}},
			[]pm{tm("/t", false)}, nil},
		{[]gvx.ManifestMount{{Type: "bind", GuestPath: "/b", Label: "/h"}}, nil, nil},
		{[]gvx.ManifestMount{{Type: "tmpfs", GuestPath: "/t", Kind: "tmpfs", Scratch: true}}, []pm{tm("/t", false)}, nil},
		{[]gvx.ManifestMount{{Type: "bind", GuestPath: "/b", Kind: "hostfs", PermMode: "virtual", SymlinkMode: "contained"}},
			[]pm{{Mount: gvx.Mount{Kind: "bind", HostPath: "/h", GuestPath: "/b", SymlinkMode: "virtual"}, Workspace: true}}, nil},
		{[]gvx.ManifestMount{{Type: "bind", GuestPath: "/b", Kind: "hostfs", PermMode: "host"}},
			[]pm{{Mount: gvx.Mount{Kind: "bind", HostPath: "/h", GuestPath: "/b"}, Workspace: true}}, nil},
		{[]gvx.ManifestMount{{Type: "bind", GuestPath: "/b", Kind: "hostfs", SymlinkMode: "bogus"}},
			[]pm{{Mount: gvx.Mount{Kind: "bind", HostPath: "/h", GuestPath: "/b"}, Workspace: true}}, nil},
		{[]gvx.ManifestMount{{Type: "volume", GuestPath: "/v", Kind: "ext4lite", VolumeLimit: lim(16 << 20), BackingReadOnly: bp(false)}},
			[]pm{{Mount: gvx.Mount{Kind: "volume", VolumeName: "v", GuestPath: "/v", SizeBytes: 32 << 20}, Volume: true}}, nil},
		{[]gvx.ManifestMount{{Type: "rpcfs", GuestPath: "/r", ReadOnly: true, SingleFile: true}}, nil, []gvx.ServeMount{{GuestPath: "/r", SingleFile: true, ReadOnly: true}}},
		{[]gvx.ManifestMount{{Type: "rpcfs", GuestPath: "/r", ReadOnly: true}}, nil, []gvx.ServeMount{{GuestPath: "/r"}}},
		{[]gvx.ManifestMount{{Type: "rpcfs", GuestPath: "/r"}}, nil, []gvx.ServeMount{{GuestPath: "/r", SingleFile: true}}},
		{nil, nil, []gvx.ServeMount{{GuestPath: "/r"}}},
		{[]gvx.ManifestMount{{GuestPath: "r"}}, nil, nil},
		{[]gvx.ManifestMount{{GuestPath: "/r"}, {GuestPath: "/r"}}, nil, nil},
		{[]gvx.ManifestMount{{GuestPath: "/r", Ephemeral: true}}, nil, nil},
	} {
		s := &gvx.Sandbox{}
		var ms []sandboxMount
		for _, p := range c.Prepared {
			ms = append(ms, p.mirror())
		}
		*sandboxField[[]sandboxMount](s, "mounts") = ms
		var ss []sandboxServeMount
		for _, sm := range c.Serve {
			ss = append(ss, sandboxServeMount{ServeMount: sm})
		}
		*sandboxField[[]sandboxServeMount](s, "serveMounts") = ss
		err := validateManifestMounts(s, c.Bundle)
		if err != nil {
			o.rec("validatemounts", c, errOf(err))
			continue
		}
		var got [][]any
		for _, sm := range *sandboxField[[]sandboxMount](s, "mounts") {
			got = append(got, []any{sm.Kind, sm.GuestPath, sm.ReadOnly, sm.dynamic})
		}
		o.rec("validatemounts", c, map[string]any{"ok": got})
	}

	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	text := addrRE.ReplaceAllString(o.b.String(), "0xADDR")
	if err := os.WriteFile(filepath.Join(dir, "manifest.txt"), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}
