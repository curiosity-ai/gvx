package main

// Golden data for pkg/sentry/fscheckpoint: bundle parsing, manifest
// protobuf encodings, and the JSON of the Go structs.

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"path/filepath"

	"google.golang.org/protobuf/proto"

	"z.gfire.dev/gvx/pkg/sentry/checkpoint"
	"z.gfire.dev/gvx/pkg/sentry/fscheckpoint"
	fspb "z.gfire.dev/gvx/pkg/sentry/fscheckpoint/fscheckpoint_proto_go_proto"
)

func init() { registerGolden("fscheckpoint", goldenFscheckpoint) }

type fsckptBundleCase struct {
	Vals          []string `json:"vals"`
	DefaultPrefix string   `json:"default_prefix"`
	Error         string   `json:"error,omitempty"`
	JSON          string   `json:"json,omitempty"`
	HasPrefixes   bool     `json:"has_prefixes"`
}

type fsckptManifestCase struct {
	Proto string `json:"proto"`
	JSON  string `json:"json"`
}

func goldenFscheckpoint(dir string) error {
	cases := []struct {
		vals []string
		pfx  string
	}{
		{nil, ""},
		{[]string{"/a"}, ""},
		{[]string{" /a ", "", "  "}, ""},
		{[]string{"/a", "/b"}, ""},
		{[]string{"/a", "/a"}, ""},
		{[]string{"c1:/a", "c2:/a"}, ""},
		{[]string{"c1:/a", "/a"}, ""},
		{[]string{"all-tmpfs", "/x"}, ""},
		{[]string{"c:all-tmpfs", "d:/x"}, ""},
		{[]string{"/a,/b"}, ""},
		{[]string{"rel/path"}, ""},
		{[]string{"/a/../b"}, ""},
		{[]string{"/a/"}, ""},
		{[]string{""}, ""},
		{[]string{":/a"}, ""},
		{[]string{"c:"}, ""},
		{[]string{"fs=/a", "fs=/b", "img=c:/d"}, ""},
		{[]string{"fs/=/a", "fs=/b"}, ""},
		{[]string{"fs=/a", "fs/sub=/b"}, ""},
		{[]string{"a/./b=/x"}, ""},
		{[]string{"a//b/=/x"}, ""},
		{[]string{"../up=/x"}, ""},
		{[]string{"a:b=/x"}, ""},
		{[]string{"a b=/x"}, ""},
		{[]string{"a\tb=/x"}, ""},
		{[]string{"=/x"}, ""},
		{[]string{"/abs=/x"}, ""},
		{[]string{"/a", "p=/b"}, ""},
		{[]string{"/a", "/b"}, "fsckpt"},
		{[]string{"/a", "q=/b"}, "fsckpt/"},
		{[]string{"/a"}, "bad:prefix"},
		{[]string{"/a"}, "dir/../x"},
		{[]string{"/a"}, "/"},
		{[]string{"/a"}, "x\u00a0y"},
		{[]string{"x=c:/a", "y=c:/b", "x=/c"}, ""},
	}
	var bs []fsckptBundleCase
	for _, c := range cases {
		bc := fsckptBundleCase{Vals: c.vals, DefaultPrefix: c.pfx}
		b, err := fscheckpoint.ParseBundlesWithDefaultPrefix(c.vals, c.pfx)
		if err != nil {
			bc.Error = err.Error()
		} else {
			j, err := json.Marshal(b)
			if err != nil {
				return err
			}
			bc.JSON = string(j)
			bc.HasPrefixes = fscheckpoint.HasPrefixes(b)
		}
		bs = append(bs, bc)
	}
	if err := writeJSONLines(filepath.Join(dir, "bundles.txt"), bs); err != nil {
		return err
	}

	manifests := []*fspb.Manifest{
		{},
		{PageSize: 4096, Endian: "little"},
		{Version: 3, RunscVersion: "release-20250101.0", PageSize: 16384, Endian: "big",
			MemoryFiles: []*fspb.MemoryFile{
				{ResourceId: &fspb.ResourceID{ContainerName: "c", Path: "/dev/shm"}, PagesMetadataStart: 0, PagesMetadataEnd: 128, PagesStart: 4096},
				{PagesMetadataStart: 128, PagesMetadataEnd: 1 << 40, PagesStart: 1<<63 + 5},
			},
			Tmpfs: []*fspb.Tmpfs{
				{ResourceId: &fspb.ResourceID{Path: "/tmp"}, TarStart: 0, TarEnd: 512},
				{ResourceId: &fspb.ResourceID{ContainerName: "\"q\"<>&\u2028", Path: "/r\x7f"}, TarStart: 512, TarEnd: 1024},
			}},
		{Tmpfs: []*fspb.Tmpfs{{}}},
	}
	var ms []fsckptManifestCase
	for _, m := range manifests {
		b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
		if err != nil {
			return err
		}
		j, err := json.Marshal(fscheckpoint.FromProto(m))
		if err != nil {
			return err
		}
		ms = append(ms, fsckptManifestCase{Proto: hex.EncodeToString(b), JSON: string(j)})
	}
	// ResourceID strings.
	return createText(filepath.Join(dir, "manifests.txt"), func(w *bufio.Writer) {
		for _, m := range ms {
			j, _ := json.Marshal(m)
			w.Write(j)
			w.WriteByte('\n')
		}
		r := checkpoint.ResourceID{ContainerName: "c", Path: "/p"}
		j, _ := json.Marshal(r)
		w.Write(j)
		w.WriteByte('\n')
	})
}
