package main

// Image preparation for the container harness (scripts/container-e2e.sh,
// golden step containere2e). It fetches the images that
// tests/containers/images.txt pins by digest, verifies every blob against
// its digest, and flattens the layers into one directory per image, with
// OCI whiteouts applied. Only Go code prepares the images, so the
// preparation does not depend on the C# port under test.
//
//	go run . container-images CACHE [NAME...]     fetch and unpack the pinned images
//	go run . container-images-resolve LIST         pin the tags of LIST to today's digests
//
// CACHE holds blobs/sha256/<hex> (the compressed layers, configs, and
// manifests) and rootfs/<name> (the flattened root file system), with
// rootfs/<name>.json (the image config) and rootfs/<name>.done (the
// manifest digest of a finished unpack).

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// ctImage is one line of images.txt.
type ctImage struct {
	Name, Registry, Repo, Tag, Index, Manifest string
}

const ctAccept = "application/vnd.oci.image.index.v1+json,application/vnd.docker.distribution.manifest.list.v2+json," +
	"application/vnd.oci.image.manifest.v1+json,application/vnd.docker.distribution.manifest.v2+json"

// ctArch is the architecture of the images: GVX_CONTAINER_ARCH, or amd64.
// The arm64 VM (scripts/arm64-vm.sh) unpacks the arm64 images.
func ctArch() string {
	if a := os.Getenv("GVX_CONTAINER_ARCH"); a != "" {
		return a
	}
	return "amd64"
}

// ctImageList is the image list of ctArch: images.txt for amd64, and
// images-ARCH.txt, whose last field is the manifest of ARCH, otherwise.
func ctImageList() string {
	if a := ctArch(); a != "amd64" {
		return "images-" + a + ".txt"
	}
	return "images.txt"
}

// ctReadImages parses images.txt: name registry repository tag
// index-digest linux/amd64-manifest-digest, one image per line.
func ctReadImages(list string) ([]ctImage, error) {
	b, err := os.ReadFile(list)
	if err != nil {
		return nil, err
	}
	var imgs []ctImage
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 6 {
			return nil, fmt.Errorf("images.txt: want 6 fields: %q", line)
		}
		imgs = append(imgs, ctImage{f[0], f[1], f[2], f[3], f[4], f[5]})
	}
	return imgs, nil
}

// ctRegistry is an anonymous registry client with bearer tokens.
type ctRegistry struct {
	client *http.Client
	tokens map[string]string
}

func newCtRegistry() *ctRegistry {
	return &ctRegistry{client: &http.Client{Timeout: 30 * time.Minute}, tokens: map[string]string{}}
}

func (r *ctRegistry) get(registry, repo, kind, ref, accept string) (*http.Response, error) {
	u := "https://" + registry + "/v2/" + repo + "/" + kind + "/" + ref
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequest("GET", u, nil)
		if err != nil {
			return nil, err
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if t := r.tokens[registry+"/"+repo]; t != "" {
			req.Header.Set("Authorization", "Bearer "+t)
		}
		resp, err := r.client.Do(req)
		if err != nil {
			if attempt < 3 {
				time.Sleep(time.Second)
				continue
			}
			return nil, err
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			ch := resp.Header.Get("Www-Authenticate")
			resp.Body.Close()
			if err := r.token(registry, repo, ch); err != nil {
				return nil, err
			}
			continue
		}
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			resp.Body.Close()
			return nil, fmt.Errorf("GET %s: %s: %s", u, resp.Status, body)
		}
		return resp, nil
	}
}

// token fetches an anonymous pull token for a Bearer challenge.
func (r *ctRegistry) token(registry, repo, challenge string) error {
	if !strings.HasPrefix(challenge, "Bearer ") {
		return fmt.Errorf("%s: unsupported challenge %q", registry, challenge)
	}
	params := map[string]string{}
	for _, p := range strings.Split(challenge[len("Bearer "):], ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
		if ok {
			params[k] = strings.Trim(v, `"`)
		}
	}
	u := params["realm"] + "?service=" + params["service"] + "&scope=repository:" + repo + ":pull"
	resp, err := r.client.Get(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var t struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&t); err != nil {
		return fmt.Errorf("token from %s: %w", params["realm"], err)
	}
	if t.Token == "" {
		t.Token = t.AccessToken
	}
	r.tokens[registry+"/"+repo] = t.Token
	return nil
}

// blob returns the path of a verified blob in the cache, fetching it once.
func (r *ctRegistry) blob(cache string, img ctImage, kind, dgst string) (string, error) {
	hexd, ok := strings.CutPrefix(dgst, "sha256:")
	if !ok || len(hexd) != 64 {
		return "", fmt.Errorf("bad digest %q", dgst)
	}
	p := filepath.Join(cache, "blobs", "sha256", hexd)
	if _, err := os.Stat(p); err == nil {
		return p, nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return "", err
	}
	resp, err := r.get(img.Registry, img.Repo, kind, dgst, ctAccept)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	tmp, err := os.CreateTemp(filepath.Dir(p), "partial-")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), resp.Body); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != hexd {
		return "", fmt.Errorf("%s %s: digest mismatch: got sha256:%s", img.Name, dgst, got)
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return "", err
	}
	return p, os.Rename(tmp.Name(), p)
}

type ctManifest struct {
	MediaType string `json:"mediaType"`
	Manifests []struct {
		Digest   string `json:"digest"`
		Platform struct {
			Architecture string `json:"architecture"`
			OS           string `json:"os"`
			Variant      string `json:"variant"`
		} `json:"platform"`
	} `json:"manifests"`
	Config struct {
		Digest string `json:"digest"`
	} `json:"config"`
	Layers []struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
	} `json:"layers"`
}

// genContainerImages is `go run . container-images CACHE [NAME...]`.
func genContainerImages(cache string, names []string) error {
	cache, err := filepath.Abs(cache)
	if err != nil {
		return err
	}
	imgs, err := ctReadImages(filepath.Join("..", "tests", "containers", ctImageList()))
	if err != nil {
		return err
	}
	// Without directfs the sandbox runs as nobody and must reach the rootfs.
	for _, d := range []string{cache, filepath.Join(cache, "rootfs")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
		if err := os.Chmod(d, 0o755); err != nil {
			return err
		}
	}
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	r := newCtRegistry()
	for _, img := range imgs {
		if len(want) > 0 && !want[img.Name] {
			continue
		}
		if err := ctPrepare(r, cache, img); err != nil {
			return fmt.Errorf("%s: %w", img.Name, err)
		}
	}
	return nil
}

func ctPrepare(r *ctRegistry, cache string, img ctImage) error {
	root := filepath.Join(cache, "rootfs", img.Name)
	done := root + ".done"
	if b, err := os.ReadFile(done); err == nil && string(b) == img.Manifest+"\n" {
		fmt.Fprintf(os.Stderr, "container-images: %s is ready\n", img.Name)
		return nil
	}
	// The index must name the pinned manifest for linux/ctArch.
	ip, err := r.blob(cache, img, "manifests", img.Index)
	if err != nil {
		return err
	}
	var idx ctManifest
	if err := ctReadJSON(ip, &idx); err != nil {
		return err
	}
	found := false
	for _, m := range idx.Manifests {
		if m.Digest == img.Manifest && m.Platform.OS == "linux" && m.Platform.Architecture == ctArch() {
			found = true
		}
	}
	if !found {
		return fmt.Errorf("index %s does not name %s for linux/%s", img.Index, img.Manifest, ctArch())
	}
	mp, err := r.blob(cache, img, "manifests", img.Manifest)
	if err != nil {
		return err
	}
	var m ctManifest
	if err := ctReadJSON(mp, &m); err != nil {
		return err
	}
	cp, err := r.blob(cache, img, "blobs", m.Config.Digest)
	if err != nil {
		return err
	}
	var layers []string
	for _, l := range m.Layers {
		if !strings.Contains(l.MediaType, "tar") || strings.Contains(l.MediaType, "zstd") {
			return fmt.Errorf("layer %s: unsupported media type %s", l.Digest, l.MediaType)
		}
		p, err := r.blob(cache, img, "blobs", l.Digest)
		if err != nil {
			return err
		}
		layers = append(layers, p)
	}
	fmt.Fprintf(os.Stderr, "container-images: unpacking %s (%d layers)\n", img.Name, len(layers))
	os.Remove(done)
	if err := ctRemoveTree(root); err != nil {
		return err
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return err
	}
	for _, l := range layers {
		if err := ctApplyLayer(root, l); err != nil {
			return fmt.Errorf("layer %s: %w", filepath.Base(l), err)
		}
	}
	cfg, err := os.ReadFile(cp)
	if err != nil {
		return err
	}
	if err := os.WriteFile(root+".json", cfg, 0o644); err != nil {
		return err
	}
	return os.WriteFile(done, []byte(img.Manifest+"\n"), 0o644)
}

func ctReadJSON(p string, v any) error {
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// ctRemoveTree removes a tree whose directories may lack write permission.
func ctRemoveTree(dir string) error {
	if _, err := os.Lstat(dir); os.IsNotExist(err) {
		return nil
	}
	filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err == nil && fi.IsDir() {
			os.Chmod(p, 0o755)
		}
		return nil
	})
	return os.RemoveAll(dir)
}

// ctApplyLayer extracts one layer (gzip or plain tar) over root and applies
// its whiteouts: ".wh.NAME" deletes NAME of the lower layers, and
// ".wh..wh..opq" hides every lower entry of its directory.
func ctApplyLayer(root, layer string) error {
	f, err := os.Open(layer)
	if err != nil {
		return err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 1<<20)
	var rd io.Reader = br
	if magic, _ := br.Peek(2); bytes.Equal(magic, []byte{0x1f, 0x8b}) {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return err
		}
		defer gz.Close()
		rd = gz
	}
	tr := tar.NewReader(rd)
	// Entries this layer created; an opaque marker keeps them.
	mine := map[string]bool{}
	type dirMode struct {
		p     string
		h     *tar.Header
		mtime time.Time
	}
	var dirs []dirMode
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		name := path.Clean("/" + h.Name)
		if name == "/" {
			continue
		}
		rel := name[1:]
		dst := filepath.Join(root, rel)
		parent, base := path.Split(name)
		if base == ".wh..wh..opq" {
			ents, err := os.ReadDir(filepath.Join(root, parent))
			if err != nil && !os.IsNotExist(err) {
				return err
			}
			for _, e := range ents {
				p := path.Join(parent, e.Name())
				if !mine[p] {
					if err := ctRemoveTree(filepath.Join(root, p)); err != nil {
						return err
					}
				}
			}
			continue
		}
		if strings.HasPrefix(base, ".wh.") {
			if err := ctRemoveTree(filepath.Join(root, parent, base[len(".wh."):])); err != nil {
				return err
			}
			continue
		}
		if err := ctMkParents(root, parent); err != nil {
			return err
		}
		mine[name] = true
		if fi, err := os.Lstat(dst); err == nil {
			if !(fi.IsDir() && h.Typeflag == tar.TypeDir) {
				if err := ctRemoveTree(dst); err != nil {
					return err
				}
			}
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.Mkdir(dst, 0o755); err != nil && !os.IsExist(err) {
				return err
			}
			dirs = append(dirs, dirMode{dst, h, h.ModTime})
			continue
		case tar.TypeReg, tar.TypeRegA:
			out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err != nil {
				return err
			}
			if _, err := io.Copy(out, tr); err != nil {
				out.Close()
				return err
			}
			if err := out.Close(); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := os.Symlink(h.Linkname, dst); err != nil {
				return err
			}
		case tar.TypeLink:
			target := filepath.Join(root, path.Clean("/" + h.Linkname)[1:])
			if err := os.Link(target, dst); err != nil {
				return err
			}
			// A hard link shares its target's metadata.
			continue
		case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			mode := uint32(unix.S_IFIFO)
			switch h.Typeflag {
			case tar.TypeChar:
				mode = unix.S_IFCHR
			case tar.TypeBlock:
				mode = unix.S_IFBLK
			}
			if err := unix.Mknod(dst, mode|0o600, int(unix.Mkdev(uint32(h.Devmajor), uint32(h.Devminor)))); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%s: unsupported tar entry type %q", h.Name, h.Typeflag)
		}
		if err := ctSetMeta(dst, h); err != nil {
			return err
		}
	}
	// Directories last, deepest first, so their own times stick.
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := ctSetMeta(dirs[i].p, dirs[i].h); err != nil {
			return err
		}
	}
	return nil
}

// ctMkParents creates missing parent directories of an entry.
func ctMkParents(root, parent string) error {
	return os.MkdirAll(filepath.Join(root, parent), 0o755)
}

// ctSetMeta sets the owner, mode bits, extended attributes, and times of
// an extracted entry. The owner goes first: chown clears set-ID bits.
func ctSetMeta(p string, h *tar.Header) error {
	if err := os.Lchown(p, h.Uid, h.Gid); err != nil {
		return err
	}
	if h.Typeflag != tar.TypeSymlink {
		if err := unix.Chmod(p, uint32(h.Mode&0o7777)); err != nil {
			return err
		}
	}
	for k, v := range h.PAXRecords {
		if x, ok := strings.CutPrefix(k, "SCHILY.xattr."); ok {
			if err := unix.Lsetxattr(p, x, []byte(v), 0); err != nil && !errors.Is(err, unix.ENOTSUP) {
				return fmt.Errorf("%s: setxattr %s: %w", h.Name, x, err)
			}
		}
	}
	ts := []unix.Timespec{unix.NsecToTimespec(h.ModTime.UnixNano()), unix.NsecToTimespec(h.ModTime.UnixNano())}
	return unix.UtimesNanoAt(unix.AT_FDCWD, p, ts, unix.AT_SYMLINK_NOFOLLOW)
}

// genContainerImagesResolve is `go run . container-images-resolve LIST`:
// it pins every line's tag to the registry's current index digest and
// linux/amd64 manifest digest, and rewrites LIST.
func genContainerImagesResolve(list string) error {
	imgs, err := ctReadImages(list)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(list)
	if err != nil {
		return err
	}
	var header []string
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "#") {
			header = append(header, line)
		}
	}
	r := newCtRegistry()
	var out strings.Builder
	for _, l := range header {
		out.WriteString(l + "\n")
	}
	for _, img := range imgs {
		resp, err := r.get(img.Registry, img.Repo, "manifests", img.Tag, ctAccept)
		if err != nil {
			return err
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return err
		}
		sum := sha256.Sum256(body)
		img.Index = "sha256:" + hex.EncodeToString(sum[:])
		var idx ctManifest
		if err := json.Unmarshal(body, &idx); err != nil {
			return err
		}
		img.Manifest = ""
		for _, m := range idx.Manifests {
			if m.Platform.OS == "linux" && m.Platform.Architecture == "amd64" {
				img.Manifest = m.Digest
				break
			}
		}
		if img.Manifest == "" {
			return fmt.Errorf("%s: %s:%s is not a multi-platform index with linux/amd64", img.Name, img.Repo, img.Tag)
		}
		fmt.Fprintf(&out, "%s %s %s %s %s %s\n", img.Name, img.Registry, img.Repo, img.Tag, img.Index, img.Manifest)
	}
	return os.WriteFile(list, []byte(out.String()), 0o644)
}
