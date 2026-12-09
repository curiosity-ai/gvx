package main

// Go side of the OCI layer cache benchmarks: blob verification and store
// lookups. The C# twin is bench/Gvx.Benchmarks/OciStoreBench.cs. Both pull
// the same fixed image (an uncompressed empty tar layer, so the bytes are
// identical) from an in-memory registry, then measure:
//
//	OciStore/HasBlobVerified  HasBlob of a 1 MiB blob that this cache verified before
//	OciStore/BlobVerify1M     HasBlob of a 1 MiB blob on a fresh cache, which hashes it
//	OciStore/CachedDigest     CachedDigest of a tag: two record reads and a manifest chain check
//	OciStore/ParseReference   ParseReference of a registry reference with a tag

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/oci"
)

const (
	benchOciConfig = `{"architecture":"amd64","os":"linux","config":{"Cmd":["/bin/true"]},"rootfs":{"type":"layers","diff_ids":["sha256:5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef"]}}`
)

func benchOciSha(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// benchOciImage returns the fixed image: layer, config, and manifest bodies.
func benchOciImage() (layer, config, manifest []byte) {
	layer = make([]byte, 1024)
	config = []byte(benchOciConfig)
	manifest = []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":%d},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":%q,"size":%d}]}`,
		benchOciSha(config), len(config), benchOciSha(layer), len(layer)))
	return
}

type benchOciRegistry map[string][]byte

func (r benchOciRegistry) RoundTrip(req *http.Request) (*http.Response, error) {
	body, ok := r[req.URL.Path]
	status := http.StatusOK
	h := http.Header{}
	if !ok {
		status = http.StatusNotFound
	} else if strings.Contains(req.URL.Path, "/manifests/") {
		h.Set("Docker-Content-Digest", benchOciSha(body))
	}
	if req.Method == http.MethodHead {
		body = nil
	}
	return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(bytes.NewReader(body)), Request: req}, nil
}

func benchOciCache(b *testing.B) (*oci.LayerCache, string) {
	dir := b.TempDir()
	c, err := oci.NewLayerCacheWithOptions(dir, oci.CacheOptions{BlockSize: 4096})
	if err != nil {
		b.Fatal(err)
	}
	layer, config, manifest := benchOciImage()
	reg := benchOciRegistry{
		"/v2/app/manifests/v1":                       manifest,
		"/v2/app/manifests/" + benchOciSha(manifest): manifest,
		"/v2/app/blobs/" + benchOciSha(config):       config,
		"/v2/app/blobs/" + benchOciSha(layer):        layer,
	}
	img, err := oci.PullRegistryImage(context.Background(), &http.Client{Transport: reg}, "http://localhost:5000", "app", "v1", "amd64", c)
	if err != nil {
		b.Fatal(err)
	}
	_ = img.Close()
	blob := make([]byte, 1<<20)
	benchFill(blob, 7)
	d := benchOciSha(blob)
	p, err := c.BlobPath(d)
	if err != nil {
		b.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(p, blob, 0o644); err != nil {
		b.Fatal(err)
	}
	return c, d
}

func BenchmarkOciStore(b *testing.B) {
	b.Run("HasBlobVerified", func(b *testing.B) {
		c, d := benchOciCache(b)
		if _, ok := c.HasBlob(d); !ok {
			b.Fatal("blob missing")
		}
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			if _, ok := c.HasBlob(d); !ok {
				b.Fatal("blob missing")
			}
		}
	})
	b.Run("BlobVerify1M", func(b *testing.B) {
		c, d := benchOciCache(b)
		b.ReportAllocs()
		b.SetBytes(1 << 20)
		b.ResetTimer()
		for range b.N {
			fresh, err := oci.NewLayerCacheWithOptions(c.Dir(), oci.CacheOptions{BlockSize: 4096})
			if err != nil {
				b.Fatal(err)
			}
			if _, ok := fresh.HasBlob(d); !ok {
				b.Fatal("blob missing")
			}
		}
	})
	b.Run("CachedDigest", func(b *testing.B) {
		c, _ := benchOciCache(b)
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			if _, ok := c.CachedDigest("http://localhost:5000", "app", "v1", "amd64"); !ok {
				b.Fatal("not cached")
			}
		}
	})
	b.Run("ParseReference", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			if _, err := oci.ParseReference("ghcr.io/org/team/image:v1.2.3"); err != nil {
				b.Fatal(err)
			}
		}
	})
}
