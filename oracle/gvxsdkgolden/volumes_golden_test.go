package gvxsdkgolden

// The named volume store of pkg/gvx (volumes.go), the ephemeral volume
// directory and image files (ephemeral_volume*.go), the lockdown profile
// names of system_info.go, and the seccomp rules that volumes add.
// tests/Gvx.Tests/GvxSdkVolumeGoldenTests.cs replays the same script.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	_ "unsafe"

	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/ext4lite"
)

//go:linkname ephemeralVolumeRoot z.gfire.dev/gvx/pkg/gvx.Config.ephemeralVolumeRoot
func ephemeralVolumeRoot(c gvx.Config) (string, error)

//go:linkname isEphemeralStagingName z.gfire.dev/gvx/pkg/gvx.isEphemeralStagingName
func isEphemeralStagingName(name string) bool

//go:linkname openEphemeralVolumeFile z.gfire.dev/gvx/pkg/gvx.openEphemeralVolumeFile
func openEphemeralVolumeFile(dir string) (*os.File, error)

//go:linkname forceEphemeralStagingFallback z.gfire.dev/gvx/pkg/gvx.forceEphemeralStagingFallback
var forceEphemeralStagingFallback atomic.Bool

//go:linkname hostLockdownProfileName z.gfire.dev/gvx/pkg/gvx.hostLockdownProfileName
func hostLockdownProfileName(goos string) string

func TestGoldenGvxVolumes(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_GVXSDK")
	if dir == "" {
		t.Skip("GVX_GOLDEN_GVXSDK is not set")
	}
	tmp := t.TempDir()
	var b strings.Builder
	norm := func(s string) string { return strings.ReplaceAll(s, tmp, "$T") }
	errText := func(err error) string {
		if err == nil {
			return "ok"
		}
		return fmt.Sprintf("%s notfound=%v inuse=%v invalid=%v", norm(err.Error()),
			errors.Is(err, gvx.ErrVolumeNotFound), errors.Is(err, gvx.ErrVolumeInUse), errors.Is(err, gvx.ErrInvalidConfig))
	}
	info := func(v gvx.VolumeInfo) string {
		alloc := "zero"
		if v.AllocatedBytes > 0 {
			alloc = "positive"
		}
		return fmt.Sprintf("name=%s driver=%s mountpoint=%s size=%d alloc=%s inuse=%v lock=%q", v.Name, v.Driver, norm(v.Mountpoint), v.SizeBytes, alloc, v.InUse, v.LockMode)
	}
	line := func(op string, v gvx.VolumeInfo, err error) {
		if err != nil {
			fmt.Fprintf(&b, "%s: %s\n", op, errText(err))
			return
		}
		fmt.Fprintf(&b, "%s: %s\n", op, info(v))
	}
	list := func(op string, s gvx.VolumeStore) {
		vols, err := s.List()
		if err != nil {
			fmt.Fprintf(&b, "%s: %s\n", op, errText(err))
			return
		}
		fmt.Fprintf(&b, "%s: nil=%v count=%d\n", op, vols == nil, len(vols))
		for _, v := range vols {
			fmt.Fprintf(&b, "  %s\n", info(v))
		}
	}
	usage := func(op string, s gvx.VolumeStore) {
		du, err := s.DiskUsage()
		if err != nil {
			fmt.Fprintf(&b, "%s: %s\n", op, errText(err))
			return
		}
		fmt.Fprintf(&b, "%s: total=%d active=%d bytes-positive=%v reclaimable-positive=%v\n", op, du.Total, du.Active, du.TotalBytes > 0, du.ReclaimableBytes > 0)
	}

	// Seccomp rules of an embedder with volumes.
	for _, hostDirs := range []bool{false, true} {
		fmt.Fprintf(&b, "embedder volumes hostdirs=%v\n%s\n", hostDirs, embedderRules(gvx.Config{NetworkMode: gvx.NetModeNone}, hostDirs, true))
	}

	// Store directories.
	for _, s := range []gvx.VolumeStore{
		{VolumeDir: filepath.Join(tmp, "vols")},
		{VolumeDir: "  " + filepath.Join(tmp, "vols") + " "},
		{OCICacheDir: filepath.Join(tmp, "cache")},
		{OCICacheDir: filepath.Join(tmp, "cache"), VolumeDir: filepath.Join(tmp, "explicit")},
	} {
		d, err := s.Dir()
		fmt.Fprintf(&b, "dir %q %q: %s %s\n", norm(s.OCICacheDir), norm(s.VolumeDir), norm(d), errText(err))
	}

	s := gvx.VolumeStore{VolumeDir: filepath.Join(tmp, "vols")}
	list("list missing", s)
	usage("usage missing", s)
	v, err := s.Create("alpha", "")
	line("create alpha", v, err)
	v, err = s.Create(" alpha ", gvx.DriverExt4lite)
	line("create alpha again", v, err)
	v, err = s.Create("beta", gvx.DriverHostfs)
	line("create beta", v, err)
	if err := os.WriteFile(filepath.Join(tmp, "vols", "beta", "a.bin"), make([]byte, 100), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tmp, "vols", "beta", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "vols", "beta", "sub", "b.bin"), make([]byte, 50), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a.bin", filepath.Join(tmp, "vols", "beta", "link")); err != nil {
		t.Fatal(err)
	}
	v, err = s.Inspect("beta")
	line("inspect beta", v, err)
	v, err = s.Create("alpha", gvx.DriverHostfs)
	line("create alpha hostfs", v, err)
	v, err = s.Create("beta", gvx.DriverExt4lite)
	line("create beta ext4lite", v, err)
	v, err = s.Create("bad name!", "")
	line("create bad name", v, err)
	v, err = s.Create("delta", "bogus")
	line("create bogus driver", v, err)
	if err := os.Mkdir(filepath.Join(tmp, "vols", "gamma.ext4"), 0o755); err != nil {
		t.Fatal(err)
	}
	v, err = s.Create("gamma", "")
	line("create gamma over a directory", v, err)
	v, err = s.Create("", "")
	if err != nil {
		fmt.Fprintf(&b, "create random: %s\n", errText(err))
	} else {
		fmt.Fprintf(&b, "create random: len=%d hex=%v driver=%s\n", len(v.Name), strings.Trim(v.Name, "0123456789abcdef") == "", v.Driver)
		if err := s.Remove(v.Name); err != nil {
			fmt.Fprintf(&b, "remove random: %s\n", errText(err))
		}
	}
	if err := os.WriteFile(filepath.Join(tmp, "vols", "skip me.ext4"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	list("list", s)
	v, err = s.Inspect("missing")
	line("inspect missing", v, err)
	v, err = s.Inspect("bad/name")
	line("inspect bad name", v, err)
	usage("usage", s)

	// Hold alpha the way a running sandbox does.
	for _, ro := range []bool{false, true} {
		flags := os.O_RDWR
		if ro {
			flags = os.O_RDONLY
		}
		f, err := os.OpenFile(filepath.Join(tmp, "vols", "alpha.ext4"), flags, 0)
		if err != nil {
			t.Fatal(err)
		}
		vol, err := ext4lite.OpenVolume(f, ext4lite.VolumeOptions{ReadOnly: ro})
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "held read-only=%v\n", ro)
		v, err = s.Inspect("alpha")
		line("  inspect alpha", v, err)
		fmt.Fprintf(&b, "  remove alpha: %s\n", errText(s.Remove("alpha")))
		v, err = s.Compact("alpha")
		line("  compact alpha", v, err)
		usage("  usage", s)
		rep, err := s.Prune()
		fmt.Fprintf(&b, "  prune: deleted=%v reclaimed-positive=%v %s\n", rep.Deleted, rep.SpaceReclaimed > 0, errText(err))
		if err := vol.Close(); err != nil {
			t.Fatal(err)
		}
	}
	list("list after prune", s)
	v, err = s.Create("alpha", "")
	line("create alpha after prune", v, err)
	v, err = s.Compact("alpha")
	line("compact alpha", v, err)
	if _, err := s.Create("beta", gvx.DriverHostfs); err != nil {
		t.Fatal(err)
	}
	v, err = s.Compact("beta")
	line("compact beta", v, err)
	v, err = s.Compact("missing")
	line("compact missing", v, err)
	fmt.Fprintf(&b, "remove alpha: %s\n", errText(s.Remove("alpha")))
	v, err = s.Inspect("alpha")
	line("inspect alpha", v, err)
	fmt.Fprintf(&b, "remove alpha again: %s\n", errText(s.Remove("alpha")))
	fmt.Fprintf(&b, "remove beta: %s\n", errText(s.Remove("beta")))
	list("list end", s)

	// Package-level wrappers on a cache directory.
	cache := filepath.Join(tmp, "cache")
	v, err = gvx.CreateVolume(cache, "omega", "")
	line("CreateVolume", v, err)
	vd, err := gvx.VolumeDir(cache)
	fmt.Fprintf(&b, "VolumeDir: %s %s\n", norm(vd), errText(err))
	vols, err := gvx.ListVolumes(cache)
	fmt.Fprintf(&b, "ListVolumes: %d %s\n", len(vols), errText(err))
	v, err = gvx.InspectVolume(cache, "omega")
	line("InspectVolume", v, err)
	v, err = gvx.CompactVolume(cache, "omega")
	line("CompactVolume", v, err)
	du, err := gvx.ComputeVolumeDiskUsage(cache)
	fmt.Fprintf(&b, "ComputeVolumeDiskUsage: total=%d active=%d %s\n", du.Total, du.Active, errText(err))
	rep, err := gvx.PruneVolumes(cache)
	fmt.Fprintf(&b, "PruneVolumes: %v %s\n", rep.Deleted, errText(err))
	fmt.Fprintf(&b, "RemoveVolume: %s\n", errText(gvx.RemoveVolume(cache, "omega")))

	// Ephemeral volume directories and image files.
	for _, c := range []gvx.Config{
		{VolumeDir: filepath.Join(tmp, "vols")},
		{OCICacheDir: filepath.Join(tmp, "cache")},
		{OCICacheDir: filepath.Join(tmp, "cache"), VolumeDir: " " + filepath.Join(tmp, "v2")},
	} {
		d, err := ephemeralVolumeRoot(c)
		fmt.Fprintf(&b, "ephemeral root %q %q: %s %s\n", norm(c.OCICacheDir), norm(c.VolumeDir), norm(d), errText(err))
	}
	t.Setenv(gvx.VolumeDirEnv, filepath.Join(tmp, "envdir"))
	d, err := ephemeralVolumeRoot(gvx.Config{})
	fmt.Fprintf(&b, "ephemeral root env: %s %s\n", norm(d), errText(err))
	for _, n := range []string{"ephemeral-", "ephemeral-.ext4.staging", "ephemeral-x.ext4.staging", "ephemeral-x.ext4", "x-ephemeral-y.ext4.staging"} {
		fmt.Fprintf(&b, "staging name %q: %v\n", n, isEphemeralStagingName(n))
	}
	entries := func(d string) string {
		es, err := os.ReadDir(d)
		if err != nil {
			return errText(err)
		}
		var names []string
		for _, e := range es {
			names = append(names, e.Name())
		}
		sort.Strings(names)
		return strings.Join(names, ",")
	}
	for _, fallback := range []bool{false, true} {
		ed := filepath.Join(tmp, fmt.Sprintf("eph-%v", fallback))
		if fallback {
			if err := os.MkdirAll(ed, 0o700); err != nil {
				t.Fatal(err)
			}
			stale := filepath.Join(ed, "ephemeral-00112233445566778899aabbccddeeff.ext4.staging")
			if err := os.WriteFile(stale, []byte("stale"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(ed, "ephemeral-keep.txt"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		forceEphemeralStagingFallback.Store(fallback)
		f, err := openEphemeralVolumeFile(ed)
		forceEphemeralStagingFallback.Store(false)
		if err != nil {
			fmt.Fprintf(&b, "ephemeral file fallback=%v: %s\n", fallback, errText(err))
			continue
		}
		st, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		vol, verr := ext4lite.OpenVolume(f, ext4lite.VolumeOptions{MaxBytes: 32 << 20})
		fmt.Fprintf(&b, "ephemeral file fallback=%v: size=%d entries=%s open=%s\n", fallback, st.Size(), entries(ed), errText(verr))
		if verr == nil {
			fmt.Fprintf(&b, "  max=%d close=%s entries=%s\n", vol.MaxBytes(), errText(vol.Close()), entries(ed))
		}
	}

	for _, goos := range []string{"windows", "darwin", "linux", "android", "freebsd"} {
		fmt.Fprintf(&b, "lockdown profile %s: %s\n", goos, hostLockdownProfileName(goos))
	}

	// System information with explicit stores.
	si, err := gvx.ProbeSystemInfoWithOptions(gvx.SystemInfoOptions{CacheDir: filepath.Join(tmp, "cache"), VolumeDir: filepath.Join(tmp, "vols")})
	if err != nil {
		fmt.Fprintf(&b, "system info: %s\n", errText(err))
	} else {
		fmt.Fprintf(&b, "system info: os=%s lockdown=%s cache=%s volumes-dir=%s images=%d volumes=%d default-set=%v\n", si.OS, si.HostLockdown, norm(si.LayerCacheDir), norm(si.VolumeDir), si.Images, si.Volumes, si.DefaultBackend != "")
	}

	if err := os.WriteFile(filepath.Join(dir, "volumes.txt"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}
