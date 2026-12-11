package gvxsdkgolden

// gvxsdk/ext.txt records the extension runner helpers of pkg/gvx
// (extension_runner.go): configuration validation, the host mapping
// alignment, and the process-wide lockdown grants. tests/Gvx.Tests/
// GvxSdkExtensionGoldenTests.cs replays it.
//
//	validate <case> err=<q> invalid=<bool> env=<fields>
//	align <platform> <value>
//	grant <step> <bool>

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	_ "unsafe"

	"z.gfire.dev/gvx/pkg/gvx"
)

//go:linkname validateConfigExtensions z.gfire.dev/gvx/pkg/gvx.validateConfigExtensions
func validateConfigExtensions(cfg gvx.Config, isRestore bool) error

//go:linkname hostMappingAlignForPlatform z.gfire.dev/gvx/pkg/gvx.hostMappingAlignForPlatform
func hostMappingAlignForPlatform(platName string) uint64

//go:linkname recordProcessExtensionLockdown z.gfire.dev/gvx/pkg/gvx.recordProcessExtensionLockdown
func recordProcessExtensionLockdown(recvMsgFDs []int)

//go:linkname extensionLockdownGrantSatisfied z.gfire.dev/gvx/pkg/gvx.extensionLockdownGrantSatisfied
func extensionLockdownGrantSatisfied(req gvx.ExtensionLockdown) bool

// goldenExt is an extension whose Validate records its environment.
type goldenExt struct {
	name    string
	fail    string
	envSeen *[]string
}

func (e *goldenExt) Name() string { return e.name }

func (e *goldenExt) Validate(env gvx.ValidationEnv) error {
	*e.envSeen = append(*e.envSeen, fmt.Sprintf("%s:%s/%s/%s/%s/%t/%t", e.name, env.GOOS, env.GOARCH, env.Platform, env.NetworkMode, env.HasCheckpoint, env.IsRestore))
	if e.fail != "" {
		return errors.New(e.fail)
	}
	return nil
}

func (e *goldenExt) OpenPreLockdown(context.Context, gvx.PreLockdownEnv) (gvx.BoundExtension, error) {
	return nil, errors.New("not opened")
}

func TestGoldenGvxExtensions(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_GVXSDK")
	if dir == "" {
		t.Skip("GVX_GOLDEN_GVXSDK is not set")
	}
	var b strings.Builder
	type extSpec struct{ name, fail string }
	cases := []struct {
		name          string
		exts          []*extSpec // nil entries are nil extensions
		platform      string
		network       string
		checkpointDir string
		restore       bool
	}{
		{name: "none"},
		{name: "one", exts: []*extSpec{{name: "gpu"}}, platform: "systrap", network: "none"},
		{name: "trimmed", exts: []*extSpec{{name: "  gpu  "}, {name: "tpu"}}, platform: "auto", network: "nat", checkpointDir: "/ckpt", restore: true},
		{name: "nil", exts: []*extSpec{{name: "a"}, nil}},
		{name: "empty", exts: []*extSpec{{name: "a"}, {name: " \t"}}},
		{name: "dup", exts: []*extSpec{{name: "a"}, {name: "b"}, {name: " a"}}},
		{name: "fails", exts: []*extSpec{{name: "a"}, {name: "b", fail: "boom"}, {name: "c"}}},
	}
	for _, c := range cases {
		var seen []string
		cfg := gvx.Config{Platform: gvx.PlatformType(c.platform), NetworkMode: gvx.NetworkMode(c.network), CheckpointDir: c.checkpointDir}
		for _, e := range c.exts {
			if e == nil {
				cfg.Extensions = append(cfg.Extensions, nil)
				continue
			}
			cfg.Extensions = append(cfg.Extensions, &goldenExt{name: e.name, fail: e.fail, envSeen: &seen})
		}
		err := validateConfigExtensions(cfg, c.restore)
		e := ""
		if err != nil {
			e = err.Error()
		}
		fmt.Fprintf(&b, "validate %s err=%q invalid=%t env=%s\n", c.name, e, errors.Is(err, gvx.ErrInvalidConfig), strings.Join(seen, ","))
	}
	for _, p := range []string{"hvf", "whpx", "systrap", "kvm", ""} {
		fmt.Fprintf(&b, "align %q %d\n", p, hostMappingAlignForPlatform(p))
	}
	grant := func(step string, fds ...int) {
		fmt.Fprintf(&b, "grant %s %t\n", step, extensionLockdownGrantSatisfied(gvx.ExtensionLockdown{RecvMsgFDs: fds}))
	}
	grant("empty-before")
	grant("fd3-before", 3)
	recordProcessExtensionLockdown([]int{3, -1, 5, 3})
	grant("empty")
	grant("fd3", 3)
	grant("fd3-5", 3, 5)
	grant("fd4", 4)
	grant("fd-1", -1)
	recordProcessExtensionLockdown([]int{4})
	grant("fd4-after-second-record", 4)
	if err := os.WriteFile(filepath.Join(dir, "ext.txt"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}
