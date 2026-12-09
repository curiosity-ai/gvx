package gvxsdkgolden

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	_ "unsafe" // for go:linkname

	"z.gfire.dev/gvx/pkg/fd"
	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/oci"
)

type registryRequest struct {
	baseURL          string
	explicitRegistry bool
	repo, tag, arch  string
	image            string
}

type pullOrder struct {
	policy             gvx.PullPolicy
	useCacheWhenDenied bool
	warnings           io.Writer
}

type registryPuller func(ctx context.Context, client *http.Client, baseURL, repo, tag, arch string, cache *oci.LayerCache) (*oci.ResolvedImage, error)

//go:linkname elfLayerTar z.gfire.dev/gvx/pkg/gvx.elfLayerTar
func elfLayerTar(elfData []byte) ([]byte, error)

//go:linkname initOCILayers z.gfire.dev/gvx/pkg/gvx.(*Sandbox).initOCILayers
func initOCILayers(s *gvx.Sandbox, ctx context.Context) error

//go:linkname resolveRegistryImage z.gfire.dev/gvx/pkg/gvx.resolveRegistryImage
func resolveRegistryImage(ctx context.Context, cache *oci.LayerCache, req registryRequest, order pullOrder, pull registryPuller) (*oci.ResolvedImage, error)

// layerTar builds a small layer: entries are name=content, a trailing
// slash makes a directory.
func layerTar(entries ...string) []byte {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		name, content, _ := strings.Cut(e, "=")
		if strings.HasSuffix(name, "/") {
			_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Typeflag: tar.TypeDir})
			continue
		}
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(content))
	}
	_ = tw.Close()
	return buf.Bytes()
}

type imgCase struct {
	Layers     [][]byte
	ELF        string
	ELFArch    uint16
	Binary     string
	Arch       string
	Argv, Cmd  []string
	EntrySet   bool
	Entrypoint []string
	Envv       []string
}

func TestGoldenGvxImage(t *testing.T) {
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
	// The default host cache must not exist, so a cache miss stays a miss.
	t.Setenv("XDG_CACHE_HOME", filepath.Join(tmp, "nocache"))
	t.Setenv("HOME", filepath.Join(tmp, "nohome"))
	o := &out{repl: func(s string) string { return strings.ReplaceAll(s, tmp, "$T") }}

	for _, n := range []int{0, 5, 511, 512, 600} {
		b, err := elfLayerTar(bytes.Repeat([]byte{0xab}, n))
		o.rec("elftar", n, res(fmt.Sprintf("%x", b), err))
	}

	exe := elfFile(2, 1, 2, 62, [][]uint64{{1, 5, 0, 0x400000, 0x100, 0x100}}, nil, 0, nil)
	armExe := elfFile(2, 1, 2, 183, [][]uint64{{1, 5, 0, 0x400000, 0x100, 0x100}}, nil, 0, nil)
	binPath := filepath.Join(tmp, "app.bin")
	if err := os.WriteFile(binPath, exe, 0o755); err != nil {
		t.Fatal(err)
	}
	l1 := layerTar("etc/", "etc/hosts=127.0.0.1 localhost\n", "bin/sh=#!")
	l2 := layerTar("etc/motd=hello\n")
	for _, c := range []imgCase{
		{},
		{Cmd: []string{"echo"}},
		{EntrySet: true},
		{EntrySet: true, Entrypoint: []string{"/e"}, Cmd: []string{"x"}, Envv: []string{"A=1"}},
		{Cmd: []string{"x"}, Envv: []string{"bad"}},
		{Layers: [][]byte{l1, l2}, Argv: []string{"/bin/sh"}},
		{Layers: [][]byte{l1}, Cmd: []string{"/bin/sh", "-c"}, Envv: []string{"X=1"}},
		{Layers: [][]byte{l1}},
		{Layers: [][]byte{[]byte("not a tar at all")}},
		{ELF: "amd64"},
		{ELF: "amd64", Argv: []string{"/bin/app", "x"}},
		{ELF: "amd64", Argv: []string{"x"}},
		{ELF: "arm64"},
		{ELF: "amd64", Arch: "arm64"},
		{Binary: binPath},
		{Binary: binPath, Argv: []string{"x", "y"}},
		{Binary: binPath, Argv: []string{"/bin/app"}},
		{Binary: filepath.Join(tmp, "missing.bin")},
		{Layers: [][]byte{l2}, ELF: "amd64"},
	} {
		cfg := gvx.Config{OCICacheDir: filepath.Join(tmp, "cache"), Architecture: c.Arch, Argv: c.Argv, Cmd: c.Cmd, EntrypointSet: c.EntrySet, Entrypoint: c.Entrypoint, Envv: c.Envv, OCILayerTars: c.Layers, BinaryPath: c.Binary}
		if cfg.Architecture == "" {
			cfg.Architecture = "amd64"
		}
		switch c.ELF {
		case "amd64":
			cfg.ELFBytes = exe
		case "arm64":
			cfg.ELFBytes = armExe
		}
		s := &gvx.Sandbox{}
		*sandboxField[gvx.Config](s, "cfg") = cfg
		err := initOCILayers(s, context.Background())
		handles := *sandboxField[[]*fd.HostHandle](s, "layerHandles")
		for _, h := range handles {
			_ = h.Close()
		}
		if err != nil {
			o.rec("layers", c, errOf(err))
			continue
		}
		got := *sandboxField[gvx.Config](s, "cfg")
		o.rec("layers", c, map[string]any{"ok": map[string]any{
			"digests": *sandboxField[[]string](s, "layerDigests"),
			"bytes":   *sandboxField[uint64](s, "layerBytes"),
			"handles": len(handles),
			"argv":    got.Argv,
			"envv":    got.Envv,
		}})
	}

	pullers := map[string]func(cancel context.CancelFunc) (*oci.ResolvedImage, error){
		"ok":     func(context.CancelFunc) (*oci.ResolvedImage, error) { return &oci.ResolvedImage{Architecture: "pulled"}, nil },
		"net":    func(context.CancelFunc) (*oci.ResolvedImage, error) { return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")} },
		"401":    func(context.CancelFunc) (*oci.ResolvedImage, error) { return nil, &oci.StatusError{URL: "https://r.example/v2/", StatusCode: 401} },
		"404":    func(context.CancelFunc) (*oci.ResolvedImage, error) { return nil, fmt.Errorf("fetch: %w", &oci.StatusError{URL: "https://r.example/v2/x", StatusCode: 404}) },
		"500":    func(context.CancelFunc) (*oci.ResolvedImage, error) { return nil, &oci.StatusError{URL: "https://r.example/v2/", StatusCode: 500} },
		"auth":   func(context.CancelFunc) (*oci.ResolvedImage, error) { return nil, fmt.Errorf("pull: %w", oci.ErrAuthRequired) },
		"other":  func(context.CancelFunc) (*oci.ResolvedImage, error) { return nil, errors.New("bad manifest") },
		"cancel": func(c context.CancelFunc) (*oci.ResolvedImage, error) { c(); return nil, errors.New("canceled pull") },
	}
	cache, err := gvx.NewLayerCache(filepath.Join(tmp, "rcache"))
	if err != nil {
		t.Fatal(err)
	}
	for _, pol := range []string{"always", "missing", "never"} {
		for _, deny := range []bool{false, true} {
			for _, expl := range []bool{false, true} {
				for _, p := range []string{"ok", "net", "401", "404", "500", "auth", "other", "cancel"} {
					ctx, cancel := context.WithCancel(context.Background())
					var warn bytes.Buffer
					called := false
					puller := func(context.Context, *http.Client, string, string, string, string, *oci.LayerCache) (*oci.ResolvedImage, error) {
						called = true
						return pullers[p](cancel)
					}
					req := registryRequest{baseURL: "https://r.example", explicitRegistry: expl, repo: "library/alpine", tag: "3.20", arch: "amd64", image: "alpine:3.20"}
					img, err := resolveRegistryImage(ctx, cache, req, pullOrder{policy: gvx.PullPolicy(pol), useCacheWhenDenied: deny, warnings: &warn}, puller)
					cancel()
					key := []any{pol, deny, expl, p}
					if err != nil {
						r := errOf(err)
						o.rec("resolve", key, map[string]any{"err": r.Err, "called": called, "warn": warn.String()})
						continue
					}
					o.rec("resolve", key, map[string]any{"ok": img.Architecture, "called": called, "warn": warn.String()})
				}
			}
		}
	}

	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "image.txt"), []byte(o.b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}
