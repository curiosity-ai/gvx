//go:build ignore

// This file is not part of the oracle build. oracle/golden_ociregistry.go
// copies it next to the sources of .references/pkg/oci into a temporary main
// package, so it reaches the unexported helpers of the registry client, the
// credential store, and the layer cache.
//
// It writes two files into the output directory:
//
//	ref.jsonl        pure function vectors: {"fn", "in", "out"}
//	scenarios.jsonl  registry, cache, and store scenarios: {"op", ...args, "out": [lines]}
//
// and objects/<hex>, the registry objects (manifests, configs, layer blobs)
// that the scenarios serve. The fixture registry answers in memory through an
// http.RoundTripper, so no socket is opened and the exchange is exact. The
// C# twin (tests/Gvx.Tests/OciRegistryFixture.cs) must serve the same answers.

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

var outDir string

func nilCtx() context.Context { return context.Background() }

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func jsonLine(w io.Writer, v any) {
	b, err := json.Marshal(v)
	must(err)
	_, _ = w.Write(append(b, '\n'))
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return norm(err.Error())
}

// norm replaces the temporary directories of a run with fixed names.
var normPairs [][2]string

func norm(s string) string {
	for _, p := range normPairs {
		s = strings.ReplaceAll(s, p[0], p[1])
	}
	return s
}

func main() {
	outDir = os.Args[1]
	must(os.RemoveAll(outDir))
	must(os.MkdirAll(filepath.Join(outDir, "objects"), 0o755))
	emitRef()
	emitScenarios()
}

// ---------------------------------------------------------------- pure vectors

func emitRef() {
	f, err := os.Create(filepath.Join(outDir, "ref.jsonl"))
	must(err)
	defer f.Close()
	put := func(fn string, in any, out any) {
		jsonLine(f, map[string]any{"fn": fn, "in": in, "out": out})
	}
	refs := []string{
		"alpine", "alpine:3.20", "library/alpine", "docker.io/alpine", "docker.io/library/alpine:edge",
		"index.docker.io/me/app", "registry-1.docker.io/library/busybox:1", "Docker.IO/alpine",
		"ghcr.io/org/img:v1", "ghcr.io/org/sub/img", "localhost/app", "localhost:5000/app:dev",
		"127.0.0.1:5000/app", "[::1]:5000/app:x", "[::1]/app", "[fe80::1]:80/a", "[zz::1]:80/a",
		"host:0/app", "host:99999/app", "host:abc/app", "Host.Example.com/App", "example.com/App",
		"UPPER", "alpine@sha256:" + strings.Repeat("a", 64),
		"alpine:3@sha256:" + strings.Repeat("b", 64), "alpine@sha256:abc", "alpine@sha512:" + strings.Repeat("c", 128),
		"alpine@md5:" + strings.Repeat("d", 32), strings.Repeat("e", 64), "", "a/b/c/d:tag",
		"a__b/c", "a___b", "a--b/c-d", "a.-b", "-a", "a:" + strings.Repeat("t", 128), "a:" + strings.Repeat("t", 129),
		"a:.tag", "a:_tag", "ex.com:443/x/y:z", "foo/bar:baz@sha256:" + strings.Repeat("0", 64),
		strings.Repeat("a", 250) + "/" + strings.Repeat("b", 10), "a b", "a/", "/a", "a//b", "a@", "@sha256:" + strings.Repeat("1", 64),
		"localhost:5000/library/app", "docker.io/me/app:1", "me/app", "sub.docker.io/x",
	}
	type refOut struct {
		Registry, Repository, Tag, Digest, String, Familiar, FamiliarName, BaseURL, ManifestReference, Err string
	}
	mk := func(r Reference, err error) refOut {
		if err != nil {
			return refOut{Err: errText(err) + fmt.Sprintf(" [invalid=%v]", errors.Is(err, ErrInvalidReference))}
		}
		return refOut{r.Registry, r.Repository, r.Tag, r.Digest, r.String(), r.Familiar(), r.FamiliarName(), r.BaseURL(), r.ManifestReference(), ""}
	}
	for _, s := range refs {
		r, err := ParseReference(s)
		put("ParseReference", s, mk(r, err))
	}
	for _, base := range []string{"https://registry-1.docker.io", "http://localhost:5000/", " https://ghcr.io ", "https://Mirror.Example.com:8443", "mirror.example.com"} {
		for _, s := range []string{"alpine", "ghcr.io/org/img:v1", "me/app@sha256:" + strings.Repeat("a", 64), "host:bad/app", "UP"} {
			r, err := ParseReferenceAt(s, base)
			put("ParseReferenceAt", []string{s, base}, mk(r, err))
		}
	}
	// Records that the store reads back (referenceOf, FamiliarName fallback).
	for _, rr := range [][2]string{{"https://registry-1.docker.io", "library/alpine"}, {"https://registry-1.docker.io", "me/a/b"}, {"http://localhost:5000", "app"}, {"https://x.io", "UPPER/Case"}, {"https://registry-1.docker.io", "library/UP"}, {"weird", "r"}} {
		r := referenceOf(rr[0], rr[1])
		put("referenceOf", rr, mk(r, nil))
	}
	headers := [][]string{
		{`Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull"`},
		{`Basic realm="reg"`},
		{`Basic realm="a", Bearer realm="b",service="s"`},
		{`Negotiate abc123==`, `Basic realm="x"`},
		{`Bearer realm="a\"b,c", scope="x y"`},
		{`Bearer`, `bearer realm=r`},
		{`Bearer realm=unquoted , service = spaced , scope="q"`},
		{`, ,Basic, Bearer realm="z"`},
		{`Bearer realm="r",=bad`},
		{`Newauth realm="apps", type=1, title="Login to \"apps\"", Basic realm="simple"`},
		{`Custom token68==, Basic realm="x"`},
		{`Bearer realm="trailing`},
		{`Bearer realm="a"x`},
		{`B@d realm="x", Basic realm="y"`},
		{``},
	}
	type chOut struct {
		Scheme, Token68 string
		Params          map[string]string
	}
	for _, h := range headers {
		var out []chOut
		for _, c := range parseChallenges(h) {
			out = append(out, chOut{c.scheme, c.token68, c.params})
		}
		sel, ok := selectChallenge(parseChallenges(h))
		put("parseChallenges", h, map[string]any{"all": out, "select": sel.scheme, "ok": ok})
	}
	for _, a := range []string{"x86_64", "AMD64", " aarch64 ", "arm64", "riscv64", "", "ARM"} {
		put("normalizeArch", a, normalizeArch(a))
	}
	for _, rr := range [][2]string{{"https://registry-1.docker.io", "alpine"}, {"https://registry-1.docker.io", "/me/app/"}, {"http://localhost:5000", "app"}, {"https://mirror.DOCKER.io", "x"}} {
		put("NormalizeRegistryRepo", rr, NormalizeRegistryRepo(rr[0], rr[1]))
	}
	for _, rr := range [][4]string{{"", "", "", ""}, {" https://x.io/ ", "a", "v1", "x86_64"}, {"https://registry-1.docker.io", "busybox", "", "ARM64"}} {
		b, r, ref, a := normalizePullArgs(rr[0], rr[1], rr[2], rr[3])
		if rr[3] == "" {
			a = "$HOSTARCH"
		}
		put("normalizePullArgs", rr, []string{b, r, ref, a})
	}
	keys := []string{"https://index.docker.io/v1/", "docker.io", "registry-1.docker.io:443", "ghcr.io", "https://ghcr.io", "GHCR.IO/path", "http://localhost:5000", "localhost:5000", "localhost", "https://ghcr.io:443/v2/", " ghcr.io:443 ", "%zz://bad"}
	targets := []string{"https://registry-1.docker.io", "https://ghcr.io", "http://localhost:5000", "https://ghcr.io:443", "http://localhost"}
	for _, k := range keys {
		put("configKeyHost", k, configKeyHost(k))
		for _, t := range targets {
			u, err := url.Parse(t)
			must(err)
			put("configKeyMatches", []string{k, t}, configKeyMatches(k, u))
		}
	}
	for _, t := range targets {
		u, _ := url.Parse(t)
		put("configKeyFor", t, configKeyFor(u))
		table := map[string]int{}
		for _, k := range keys {
			table[k] = 1
		}
		put("matchingKeys", t, matchingKeys(table, u))
	}
	for _, pair := range [][2]string{{"https://registry-1.docker.io", "https://auth.docker.io/token"}, {"https://ghcr.io", "https://ghcr.io/token"}, {"https://ghcr.io", "http://ghcr.io/token"}, {"https://ghcr.io", "https://other.io/token"}, {"http://localhost:5000", "http://localhost:5000/t"}, {"http://localhost:5000", "http://localhost/t"}, {"https://ghcr.io:443", "https://GHCR.io/t"}} {
		a, _ := url.Parse(pair[0])
		b, _ := url.Parse(pair[1])
		put("realmMayReceiveCredentials", pair, realmMayReceiveCredentials(a, b))
		put("canonicalHost", pair[1], canonicalHost(b))
	}
	for _, s := range []string{"", "docker.io", "index.docker.io", "https://index.docker.io/v1/", "ghcr.io", "GHCR.IO/org", "localhost:5000", "http://localhost:5000/", "ftp://x", "https://", "bad host", "[::1]:5000", "host:0"} {
		b, err := RegistryBaseURL(s)
		k, kerr := RegistryConfigKey(s)
		put("RegistryBaseURL", s, []string{b, errText(err), k, errText(kerr)})
	}
	configs := []string{
		`{"architecture":"amd64","os":"linux","config":{"Env":["A=1"],"Cmd":["/bin/sh"],"Entrypoint":["/e"],"WorkingDir":"","User":"u","ExposedPorts":{"80/tcp":{},"53/udp":{},"8080":{},"0/tcp":{},"70000/tcp":{},"x/tcp":{},"22/sctp":{}},"Volumes":{"/data":{},"/data/":{},"/":{},"rel":{},"/a/b/../c":{}," /sp ":{}},"Labels":{"k":"v","a":"b"}},"rootfs":{"type":"layers","diff_ids":["sha256:` + strings.Repeat("a", 64) + `"]}}`,
		`{"created":"2024-01-02T03:04:05.123456789Z","config":{}}`,
		`{"created":"","config":{"Cmd":["x"]}}`,
		`{"created":"not a time","config":{"Cmd":["x"]}}`,
		`{"created":5}`,
		`{"config":{"Env":"notalist"}}`,
		`{"config":{"Labels":{}}}`,
		`{"config":{"Volumes":{}, "ExposedPorts":{}}}`,
		`{"CONFIG":{"workingdir":"/w","USER":"x"}}`,
		`{"config":null,"rootfs":null}`,
		`[]`,
		`{"config":{"ExposedPorts":{"80/tcp":1}}}`,
		`{"history":[{"created":"bad"}],"config":{"Cmd":["y"]}}`,
		`{`,
		`{"config":{"Cmd":["a"]}} trailing`,
	}
	for _, c := range configs {
		cfg, err := ParseRuntimeConfig([]byte(c))
		if err != nil {
			put("ParseRuntimeConfig", c, map[string]any{"err": errText(err)})
			continue
		}
		cj, _ := json.Marshal(cfg)
		put("ParseRuntimeConfig", c, map[string]any{"cfg": string(cj), "ports": cfg.ExposedPortList(), "volumes": cfg.VolumeList(), "argv": cfg.CommandVector(nil), "argv2": cfg.CommandVector([]string{"u"})})
	}
	for _, c := range []struct {
		raw, arch string
		layers    int
	}{{`{"os":"windows"}`, "amd64", -1}, {`{"os":"LINUX","architecture":"x86_64"}`, "amd64", -1}, {`{"architecture":"arm64"}`, "amd64", -1}, {`{"rootfs":{"diff_ids":["a","b"]}}`, "", 3}, {`{"rootfs":{"diff_ids":[]}}`, "", 3}} {
		_, err := parseImageConfig([]byte(c.raw), c.arch, c.layers)
		put("parseImageConfig", []any{c.raw, c.arch, c.layers}, errText(err))
	}
	for _, b := range []string{`{"schemaVersion":1}`, `{"mediaType":"application/vnd.docker.distribution.manifest.v1+prettyjws"}`, `{"schemaVersion":2}`, `not json`, `{"schemaVersion":"2"}`} {
		put("rejectSchema1", b, errText(rejectSchema1([]byte(b))))
	}
	// resolveManifestChain over fixed bodies.
	cfgBody := []byte(`{"architecture":"amd64","os":"linux"}`)
	cfgDesc := fmt.Sprintf(`{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"%s","size":%d}`, digest.FromBytes(cfgBody), len(cfgBody))
	man := []byte(`{"schemaVersion":2,"config":` + cfgDesc + `,"layers":[]}`)
	manDesc := func(arch string, withPlat bool) string {
		p := ""
		if withPlat {
			p = fmt.Sprintf(`,"platform":{"architecture":%q,"os":"linux"}`, arch)
		}
		return fmt.Sprintf(`{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"%s","size":%d%s}`, digest.FromBytes(man), len(man), p)
	}
	bodies := map[string][]byte{digest.FromBytes(man).String(): man}
	chains := []string{
		string(man),
		`{"manifests":[` + manDesc("amd64", true) + `]}`,
		`{"manifests":[` + manDesc("arm64", true) + `]}`,
		`{"manifests":[` + manDesc("", false) + `]}`,
		`{"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`,
		`{"schemaVersion":2,"config":{"digest":""}}`,
		`{"schemaVersion":2,"config":{"mediaType":"text/plain","digest":"sha256:` + strings.Repeat("a", 64) + `"}}`,
		`{"schemaVersion":2,"layers":"x","config":` + cfgDesc + `}`,
		`{"schemaVersion":2,"config":{"digest":"x","size":"1"}}`,
		`{"manifests":[{"digest":"sha256:` + strings.Repeat("f", 64) + `","size":1,"platform":{"os":"linux","architecture":"amd64"}}]}`,
		`{"manifests":[{"digest":"` + digest.FromBytes(man).String() + `","size":1,"platform":{"os":"linux","architecture":"amd64"}}]}`,
		`{"schemaVersion":1}`,
		`7`,
	}
	for _, c := range chains {
		res, err := resolveManifestChain([]byte(c), "amd64", func(d ocispec.Descriptor) ([]byte, error) {
			b, ok := bodies[d.Digest.String()]
			if !ok {
				return nil, errors.New("missing " + d.Digest.String())
			}
			return b, nil
		})
		if err != nil {
			put("resolveManifestChain", c, map[string]any{"err": errText(err)})
			continue
		}
		put("resolveManifestChain", c, map[string]any{"chain": len(res.Chain), "config": res.Manifest.Config.Digest.String(), "layers": len(res.Manifest.Layers)})
	}
	for _, d := range []string{"sha256:" + strings.Repeat("a", 64), "sha256:" + strings.Repeat("A", 64), "sha256:abc", "sha512:" + strings.Repeat("a", 128), "md5:abc", "nocolon", ":x", "sha256:", "a+b:x"} {
		put("validateSHA256", d, errText(validateSHA256(digest.Digest(d))))
		put("digestValidate", d, errText(digest.Digest(d).Validate()))
		put("normalizeDigestHex", d, normalizeDigestHex(d))
	}
	put("cacheKey", []string{"gvx-erofs-v3-b4096", "http://localhost:5000", "app", "latest", "amd64"}, cacheKey("gvx-erofs-v3-b4096", "http://localhost:5000", "app", "latest", "amd64"))
	for _, goos := range []string{"windows", "linux", "darwin"} {
		for _, env := range []string{"", `C:\Users\u\AppData\Local`} {
			d, err := defaultCacheDirFor(goos, func(string) string { return env }, func() (string, error) {
				if env == "" {
					return "", errors.New("no home")
				}
				return "/home/u/.cache", nil
			})
			put("defaultCacheDirFor", []string{goos, env}, []string{d, errText(err)})
		}
	}
	for _, in := range []string{"abc\n", "abc\r\n", "abc", "", "\n", "a\rb\r\r\nrest"} {
		l, err := ReadLine(strings.NewReader(in))
		put("ReadLine", in, []string{l, errText(err)})
	}
}

// ---------------------------------------------------------------- fixture

const (
	registryHost = "localhost:5000"
	authHost     = "auth.localhost:6000"
	cdnHost      = "cdn.localhost:7000"
	fixtureRepo  = "app"
)

// fixture is the in-memory registry, token service, and blob CDN.
type fixture struct {
	manifests map[string][]byte
	blobs     map[string][]byte
	tags      map[string]string
	flags     map[string]string
	log       []string
	// pushed holds the blobs and manifests that pushes stored, per
	// repository; uploads numbers the upload sessions.
	pushed  map[string]map[string]bool
	uploads int
}

func newFixture() *fixture {
	return &fixture{manifests: map[string][]byte{}, blobs: map[string][]byte{}, tags: map[string]string{}, flags: map[string]string{}, pushed: map[string]map[string]bool{}}
}

func q(s string) string { return fmt.Sprintf("%q", s) }

func (f *fixture) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
		_ = req.Body.Close()
	}
	accept := req.Header.Get("Accept")
	if accept == manifestAccept {
		accept = "M"
	}
	ua := strings.ReplaceAll(req.Header.Get("User-Agent"), runtime.GOOS+"/"+runtime.GOARCH, "$OS/$ARCH")
	logBody := string(body)
	if req.Method == http.MethodPut {
		// Uploaded blobs are binary: log their length and digest.
		sum := sha256.Sum256(body)
		logBody = fmt.Sprintf("%d bytes sha256:%s", len(body), hex.EncodeToString(sum[:]))
	}
	f.log = append(f.log, fmt.Sprintf("> %s %s accept=%s auth=%s ctype=%s referer=%s ua=%s body=%s",
		req.Method, req.URL.String(), q(accept), q(req.Header.Get("Authorization")), q(req.Header.Get("Content-Type")),
		q(req.Header.Get("Referer")), q(ua), q(logBody)))
	rec := httptest.NewRecorder()
	f.serve(rec, req, body)
	resp := rec.Result()
	resp.Request = req
	f.log = append(f.log, fmt.Sprintf("< %d", resp.StatusCode))
	return resp, nil
}

func (f *fixture) flag(k string) string { return f.flags[k] }

func notFound(w http.ResponseWriter) {
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, "404 page not found\n")
}

func (f *fixture) serve(w http.ResponseWriter, req *http.Request, body []byte) {
	switch req.URL.Host {
	case authHost:
		f.serveToken(w, req, body)
		return
	case cdnHost:
		d := strings.TrimPrefix(req.URL.Path, "/blob/")
		b, ok := f.blobs[d]
		if !ok {
			notFound(w)
			return
		}
		_, _ = w.Write(b)
		return
	case registryHost:
	default:
		notFound(w)
		return
	}
	if req.URL.Path == "/token" {
		f.serveToken(w, req, body)
		return
	}
	if u := f.flag("basicUser"); u != "" {
		user, pass, ok := req.BasicAuth()
		if !ok || user != u || pass != f.flag("basicPass") {
			w.Header().Set("Www-Authenticate", `Basic realm="reg"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
	}
	if tok := f.flag("requireToken"); tok != "" && req.Header.Get("Authorization") != "Bearer "+tok {
		for _, line := range strings.Split(f.flag("challenge"), "\n") {
			w.Header().Add("Www-Authenticate", line)
		}
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if req.URL.Path == "/v2/" {
		w.WriteHeader(http.StatusOK)
		return
	}
	if f.servePush(w, req, body) {
		return
	}
	rest, ok := strings.CutPrefix(req.URL.Path, "/v2/"+fixtureRepo+"/")
	if !ok {
		notFound(w)
		return
	}
	kind, ref, _ := strings.Cut(rest, "/")
	switch kind {
	case "manifests":
		if s := f.flag("manifestStatus"); s != "" {
			var n int
			fmt.Sscan(s, &n)
			w.WriteHeader(n)
			return
		}
		d := ref
		if t, ok := f.tags[ref]; ok {
			d = t
		}
		b, found := f.manifests[d]
		if req.Method == http.MethodHead && f.flag("headStatus") != "" {
			var n int
			fmt.Sscan(f.flag("headStatus"), &n)
			w.WriteHeader(n)
			return
		}
		if !found {
			notFound(w)
			return
		}
		w.Header().Set("Content-Type", ocispec.MediaTypeImageManifest)
		if f.flag("noDigestHeader") == "" || req.Method == http.MethodGet {
			w.Header().Set("Docker-Content-Digest", d)
		}
		if req.Method == http.MethodHead {
			w.Header().Set("Content-Length", fmt.Sprint(len(b)))
			return
		}
		_, _ = w.Write(b)
	case "blobs":
		b, found := f.blobs[ref]
		if t, ok := f.flags["tamper:"+ref]; ok {
			b = []byte(t)
		}
		if !found {
			notFound(w)
			return
		}
		if f.flag("redirectBlobs") != "" {
			w.Header().Set("Location", "http://"+cdnHost+"/blob/"+ref)
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		if f.flag("redirectLoop") != "" {
			w.Header().Set("Location", "/v2/"+fixtureRepo+"/blobs/"+ref)
			w.WriteHeader(http.StatusFound)
			return
		}
		_, _ = w.Write(b)
	default:
		notFound(w)
	}
}

// flagStatus returns the status that flag k names, or 0.
func (f *fixture) flagStatus(k string) int {
	var n int
	if s := f.flag(k); s != "" {
		fmt.Sscan(s, &n)
	}
	return n
}

// hasBlob reports whether repository repo holds blob d. The pull fixture
// repository holds every blob of f.blobs.
func (f *fixture) hasBlob(repo, d string) bool {
	if repo == fixtureRepo {
		if _, ok := f.blobs[d]; ok {
			return true
		}
	}
	return f.pushed[repo][d]
}

func (f *fixture) store(repo, d string) {
	if f.pushed[repo] == nil {
		f.pushed[repo] = map[string]bool{}
	}
	f.pushed[repo][d] = true
}

// servePush answers the push endpoints: blob upload sessions with optional
// cross-repository mounts, blob HEAD requests outside the pull repository,
// and manifest PUTs. It reports whether it answered.
func (f *fixture) servePush(w http.ResponseWriter, req *http.Request, body []byte) bool {
	p := strings.TrimPrefix(req.URL.Path, "/v2/")
	var repo, kind, ref string
	if i := strings.Index(p, "/blobs/uploads/"); i > 0 {
		repo, kind = p[:i], "uploads"
	} else if i := strings.Index(p, "/blobs/"); i > 0 {
		repo, kind, ref = p[:i], "blobs", p[i+len("/blobs/"):]
	} else if i := strings.Index(p, "/manifests/"); i > 0 {
		repo, kind, ref = p[:i], "manifests", p[i+len("/manifests/"):]
	} else {
		return false
	}
	location := func() string {
		f.uploads++
		loc := fmt.Sprintf("/v2/%s/blobs/uploads/u%d", repo, f.uploads)
		if f.flag("absLocation") != "" {
			loc = "http://" + registryHost + loc
		}
		if f.flag("locationQuery") != "" {
			loc += "?_state=s%2F1"
		}
		if l := f.flag("location"); l != "" {
			loc = l
		}
		return loc
	}
	switch {
	case kind == "uploads" && req.Method == http.MethodPost:
		qv := req.URL.Query()
		if qv.Has("mount") {
			if n := f.flagStatus("mountStatus"); n != 0 {
				if n == http.StatusAccepted {
					w.Header().Set("Location", location())
				}
				w.WriteHeader(n)
				return true
			}
			if d := qv.Get("mount"); f.hasBlob(qv.Get("from"), d) {
				f.store(repo, d)
				w.Header().Set("Location", "/v2/"+repo+"/blobs/"+d)
				w.WriteHeader(http.StatusCreated)
				return true
			}
		}
		if n := f.flagStatus("uploadStatus"); n != 0 {
			w.WriteHeader(n)
			return true
		}
		if f.flag("noLocation") == "" {
			w.Header().Set("Location", location())
		}
		w.WriteHeader(http.StatusAccepted)
		return true
	case kind == "uploads" && req.Method == http.MethodPut:
		if n := f.flagStatus("putStatus"); n != 0 {
			w.WriteHeader(n)
			return true
		}
		d := req.URL.Query().Get("digest")
		sum := sha256.Sum256(body)
		if d != "sha256:"+hex.EncodeToString(sum[:]) {
			w.WriteHeader(http.StatusBadRequest)
			return true
		}
		f.store(repo, d)
		if g := f.flag("putDigest"); g != "" {
			d = g
		}
		w.Header().Set("Docker-Content-Digest", d)
		w.WriteHeader(http.StatusCreated)
		return true
	case kind == "blobs" && req.Method == http.MethodHead && repo != fixtureRepo:
		if f.hasBlob(repo, ref) {
			w.WriteHeader(http.StatusOK)
		} else {
			w.WriteHeader(http.StatusNotFound)
		}
		return true
	case kind == "manifests" && req.Method == http.MethodPut:
		if n := f.flagStatus("manifestPutStatus"); n != 0 {
			w.WriteHeader(n)
			return true
		}
		sum := sha256.Sum256(body)
		d := "sha256:" + hex.EncodeToString(sum[:])
		f.store(repo, "manifest "+ref+" "+d+" "+req.Header.Get("Content-Type"))
		if g := f.flag("manifestDigest"); g != "" {
			d = g
		}
		w.Header().Set("Docker-Content-Digest", d)
		w.WriteHeader(http.StatusCreated)
		return true
	}
	return false
}

// pushedLines lists the blobs and manifests that pushes stored, sorted.
func (f *fixture) pushedLines() []string {
	var out []string
	for repo, m := range f.pushed {
		for d := range m {
			out = append(out, "stored "+repo+" "+d)
		}
	}
	sort.Strings(out)
	return out
}

func (f *fixture) serveToken(w http.ResponseWriter, req *http.Request, body []byte) {
	if s := f.flag("tokenStatus"); s != "" {
		var n int
		fmt.Sscan(s, &n)
		w.WriteHeader(n)
		return
	}
	_, _ = io.WriteString(w, f.flag("tokenBody"))
}

// ---------------------------------------------------------------- images

var epoch = time.Unix(1_700_000_000, 0)

type tentry struct {
	name, data string
	dir        bool
}

func buildTar(entries ...tentry) []byte {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		hdr := tar.Header{Name: e.name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(e.data)), ModTime: epoch, Format: tar.FormatPAX}
		if e.dir {
			hdr = tar.Header{Name: e.name, Typeflag: tar.TypeDir, Mode: 0o755, ModTime: epoch, Format: tar.FormatPAX}
		}
		must(tw.WriteHeader(&hdr))
		if !e.dir {
			_, err := tw.Write([]byte(e.data))
			must(err)
		}
	}
	must(tw.Close())
	return buf.Bytes()
}

func gzipBytes(raw []byte) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, err := zw.Write(raw)
	must(err)
	must(zw.Close())
	return buf.Bytes()
}

func saveObject(b []byte) string {
	sum := sha256.Sum256(b)
	h := hex.EncodeToString(sum[:])
	must(os.WriteFile(filepath.Join(outDir, "objects", h), b, 0o644))
	return "sha256:" + h
}

type image struct {
	manifest, config string
	blobs            []string
	size             int
}

func makeImage(arch, env, created string, layers ...[]byte) image {
	var img image
	var diffIDs []string
	var descs []ocispec.Descriptor
	for _, raw := range layers {
		blob := gzipBytes(raw)
		d := saveObject(blob)
		img.blobs = append(img.blobs, d)
		diffIDs = append(diffIDs, digest.FromBytes(raw).String())
		descs = append(descs, ocispec.Descriptor{MediaType: ocispec.MediaTypeImageLayerGzip, Digest: digest.Digest(d), Size: int64(len(blob))})
	}
	cfg := map[string]any{
		"architecture": arch, "os": "linux",
		"config": map[string]any{"Env": []string{env}, "Cmd": []string{"/bin/true"}, "WorkingDir": "/w", "Labels": map[string]string{"env": env}},
		"rootfs": map[string]any{"type": "layers", "diff_ids": diffIDs},
	}
	if created != "" {
		cfg["created"] = created
	}
	cb, err := json.Marshal(cfg)
	must(err)
	img.config = saveObject(cb)
	mb, err := json.Marshal(map[string]any{
		"schemaVersion": 2, "mediaType": ocispec.MediaTypeImageManifest,
		"config": ocispec.Descriptor{MediaType: ocispec.MediaTypeImageConfig, Digest: digest.Digest(img.config), Size: int64(len(cb))},
		"layers": descs,
	})
	must(err)
	img.manifest = saveObject(mb)
	img.size = len(mb)
	return img
}

func makeIndex(imgs map[string]image) string {
	var ms []ocispec.Descriptor
	for _, arch := range []string{"amd64", "arm64"} {
		img, ok := imgs[arch]
		if !ok {
			continue
		}
		ms = append(ms, ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest, Digest: digest.Digest(img.manifest), Size: int64(img.size), Platform: &ocispec.Platform{Architecture: arch, OS: "linux"}})
	}
	b, err := json.Marshal(ocispec.Index{MediaType: ocispec.MediaTypeImageIndex, Manifests: ms})
	must(err)
	return saveObject(b)
}

func readObject(d string) []byte {
	b, err := os.ReadFile(filepath.Join(outDir, "objects", strings.TrimPrefix(d, "sha256:")))
	must(err)
	return b
}

// ---------------------------------------------------------------- scenarios

type runner struct {
	w       io.Writer
	fx      *fixture
	root    string
	cache   *LayerCache
	cache2  *LayerCache
	dockerD string
	opts    CacheOptions
}

func (r *runner) cacheDir() string  { return filepath.Join(r.root, "cache") }
func (r *runner) cache2Dir() string { return filepath.Join(r.root, "cache2") }

// emit runs op and writes it with its output lines.
func (r *runner) emit(op map[string]any, out []string) {
	op["out"] = out
	jsonLine(r.w, op)
}

func (r *runner) client() *http.Client { return &http.Client{Transport: r.fx} }

func (r *runner) takeLog() []string {
	l := r.fx.log
	r.fx.log = nil
	return l
}

func resolvedLines(img *ResolvedImage, err error) []string {
	if err != nil {
		return []string{"err " + errText(err) + fmt.Sprintf(" [notcached=%v digest=%v limit=%v auth=%v schema1=%v]", errors.Is(err, ErrNotCached), errors.Is(err, ErrDigestMismatch), errors.Is(err, ErrLimitExceeded), errors.Is(err, ErrAuthRequired), errors.Is(err, ErrSchema1Unsupported))}
	}
	cfg, _ := json.Marshal(img.Config)
	var paths []string
	for _, p := range img.LayerPaths {
		paths = append(paths, norm(p))
	}
	lines := []string{
		"ok arch=" + img.Architecture + " manifest=" + img.ManifestDigest + " config=" + img.ConfigDigest,
		"cfg " + string(cfg),
		"layers " + strings.Join(img.LayerDigests, ","),
		"paths " + strings.Join(paths, ","),
		fmt.Sprintf("files %d", len(img.LayerFiles)),
	}
	_ = img.Close()
	return lines
}

// layout lists every file under the cache roots. JSON records and integrity
// records print in full; identity records print with the token replaced.
func (r *runner) layout() []string {
	var out []string
	for _, root := range []string{r.cacheDir(), r.cache2Dir(), r.dockerD} {
		_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return nil
			}
			rel := norm(p)
			b, _ := os.ReadFile(p)
			sum := sha256.Sum256(b)
			line := fmt.Sprintf("file %s %d %s", rel, len(b), hex.EncodeToString(sum[:8]))
			switch {
			case strings.HasSuffix(p, ".id"):
				f := strings.Fields(string(b))
				if len(f) == 4 {
					f[3] = "TOKEN"
				}
				line = fmt.Sprintf("file %s id %s", rel, strings.Join(f, " "))
			case strings.HasSuffix(p, ".json") || strings.HasSuffix(p, ".sum"):
				line += " " + q(string(b))
			}
			out = append(out, line)
			return nil
		})
	}
	sort.Strings(out)
	return out
}

func imageLines(imgs []Image) []string {
	var out []string
	for _, i := range imgs {
		cfg, _ := json.Marshal(i.Config)
		created := ""
		if !i.Created.IsZero() {
			created = i.Created.UTC().Format(time.RFC3339Nano)
		}
		v, _ := json.Marshal(map[string]any{
			"name": i.Name(), "registry": i.Registry(), "repo": i.Repository, "arch": i.Architecture, "digest": i.Digest, "id": i.ID,
			"tags": i.Tags, "pinned": i.Pinned, "os": i.OS, "created": created, "size": i.Size, "layers": i.LayerDigests,
			"diffids": i.DiffIDs, "config": string(cfg), "source": i.Source, "repotags": i.RepoTags(), "repodigests": i.RepoDigests(),
			"referenced": i.Referenced(), "archive": i.FromArchive(), "named": i.Named(),
		})
		out = append(out, string(v))
	}
	return out
}

func (r *runner) open(opts CacheOptions) {
	var err error
	r.opts = opts
	r.cache, err = NewLayerCacheWithOptions(r.cacheDir(), opts)
	must(err)
}

func (r *runner) reset(name string, opts CacheOptions) {
	if r.root != "" {
		must(os.RemoveAll(r.root))
	}
	var err error
	r.root, err = os.MkdirTemp("", "oci-golden-")
	must(err)
	r.dockerD = filepath.Join(r.root, "docker")
	must(os.MkdirAll(r.dockerD, 0o700))
	must(os.Setenv("DOCKER_CONFIG", r.dockerD))
	normPairs = [][2]string{{r.cache2Dir(), "$CACHE2"}, {r.cacheDir(), "$CACHE"}, {r.dockerD, "$DOCKER"}, {r.root, "$ROOT"}}
	r.fx = newFixture()
	r.open(opts)
	r.cache2 = nil
	r.emit(map[string]any{"op": "reset", "name": name, "blockSize": opts.BlockSize, "keepBlobs": opts.KeepBlobs, "alwaysVerify": opts.AlwaysVerify}, nil)
}

func (r *runner) putImage(img image) {
	r.fx.manifests[img.manifest] = readObject(img.manifest)
	r.fx.blobs[img.config] = readObject(img.config)
	for _, b := range img.blobs {
		r.fx.blobs[b] = readObject(b)
	}
	r.emit(map[string]any{"op": "putImage", "manifest": img.manifest, "config": img.config, "blobs": img.blobs}, nil)
}

func (r *runner) putManifest(d string) {
	r.fx.manifests[d] = readObject(d)
	r.emit(map[string]any{"op": "putManifest", "digest": d}, nil)
}

func (r *runner) putBlob(d string) {
	r.fx.blobs[d] = readObject(d)
	r.emit(map[string]any{"op": "putBlob", "digest": d}, nil)
}

func (r *runner) tag(tag, d string) {
	r.fx.tags[tag] = d
	r.emit(map[string]any{"op": "tag", "tag": tag, "digest": d}, nil)
}

func (r *runner) set(k, v string) {
	if v == "" {
		delete(r.fx.flags, k)
	} else {
		r.fx.flags[k] = v
	}
	r.emit(map[string]any{"op": "set", "key": k, "value": v}, nil)
}

func (r *runner) pull(ref, arch string, withLayout bool) {
	img, err := PullRegistryImage(nilCtx(), r.client(), "http://"+registryHost, fixtureRepo, ref, arch, r.cache)
	out := r.takeLog()
	out = append(out, resolvedLines(img, err)...)
	if withLayout {
		out = append(out, r.layout()...)
	}
	r.emit(map[string]any{"op": "pull", "ref": ref, "arch": arch, "layout": withLayout}, out)
}

func (r *runner) dockerConfig(raw string) {
	must(os.WriteFile(filepath.Join(r.dockerD, "config.json"), []byte(raw), 0o600))
	r.emit(map[string]any{"op": "dockerConfig", "raw": raw}, nil)
}

func (r *runner) storeOp(op map[string]any) {
	var out []string
	name := op["op"].(string)
	str := func(k string) string { s, _ := op[k].(string); return s }
	switch name {
	case "list":
		imgs, err := r.cache.ListImages(str("arch"))
		if err != nil {
			out = append(out, "err "+errText(err))
		}
		out = append(out, imageLines(imgs)...)
	case "select":
		sel, err := r.cache.Select(str("query"), str("arch"))
		if err != nil {
			out = append(out, "err "+errText(err)+fmt.Sprintf(" [notcached=%v ambiguous=%v]", errors.Is(err, ErrNotCached), errors.Is(err, ErrAmbiguousImage)))
		} else {
			ref := ""
			if sel.Ref != nil {
				ref = sel.Ref.String()
			}
			out = append(out, "ref "+ref)
			out = append(out, imageLines(sel.Images)...)
		}
	case "tagImage", "untag", "remove":
		sel, err := r.cache.Select(str("query"), str("arch"))
		must(err)
		img := sel.Images[0]
		var rep RemoveReport
		switch name {
		case "tagImage":
			ref, perr := ParseReference(str("target"))
			if perr != nil {
				err = perr
			} else {
				err = r.cache.Tag(img, ref)
			}
		case "untag":
			rep, err = r.cache.Untag(img, str("tag"))
		default:
			rep, err = r.cache.Remove(img)
		}
		if err != nil {
			out = append(out, "err "+errText(err))
		} else {
			out = append(out, fmt.Sprintf("untagged %q deleted %q", rep.Untagged, rep.Deleted))
		}
		out = append(out, r.layout()...)
	case "prune":
		r.dropIDs()
		rep, err := r.cache.PruneImages(PruneOptions{Arch: str("arch"), All: op["all"] == true})
		out = append(out, "err "+errText(err), fmt.Sprintf("untagged %q deleted %q reclaimed %d", rep.Untagged, rep.Deleted, rep.SpaceReclaimed))
		out = append(out, r.layout()...)
	case "du":
		r.dropIDs()
		du, err := r.cache.DiskUsage()
		out = append(out, "err "+errText(err), fmt.Sprintf("total=%d active=%d bytes=%d reclaimable=%d", du.TotalImages, du.ActiveImages, du.TotalBytes, du.ReclaimableBytes))
	case "loadCached":
		img, err := r.cache.LoadCachedImage("http://"+registryHost, fixtureRepo, str("ref"), str("arch"))
		out = append(out, resolvedLines(img, err)...)
	case "cachedDigest":
		d, ok := r.cache.CachedDigest("http://"+registryHost, fixtureRepo, str("ref"), str("arch"))
		out = append(out, fmt.Sprintf("%s %v", d, ok))
	case "reopen":
		r.open(CacheOptions{BlockSize: r.opts.BlockSize, KeepBlobs: op["keepBlobs"] == true, AlwaysVerify: op["alwaysVerify"] == true})
	case "import":
		if r.cache2 == nil {
			var err error
			r.cache2, err = NewLayerCacheWithOptions(r.cache2Dir(), CacheOptions{BlockSize: r.opts.BlockSize, KeepBlobs: op["keepBlobs"] == true})
			must(err)
		}
		img, err := r.cache2.ImportCachedImage(r.cache, "http://"+registryHost, fixtureRepo, str("ref"), str("arch"))
		out = append(out, resolvedLines(img, err)...)
		out = append(out, r.layout()...)
	case "damage":
		// Overwrite one byte of a file under the cache directory.
		p := filepath.Join(r.cacheDir(), str("file"))
		b, err := os.ReadFile(p)
		must(err)
		b[len(b)/2] ^= 0xff
		must(os.WriteFile(p, b, 0o644))
	case "truncate":
		must(os.Truncate(filepath.Join(r.cacheDir(), str("file")), 10))
	case "removeFile":
		must(os.Remove(filepath.Join(r.cacheDir(), str("file"))))
	case "compile":
		raw := readObject(str("digest"))
		p, st, err := r.cache.CompileAndStore(str("name"), bytes.NewReader(raw))
		if err != nil {
			out = append(out, "err "+errText(err))
		} else {
			out = append(out, fmt.Sprintf("ok %s %s %d", norm(p), st.SHA256Hex, st.TotalBytes))
		}
		out = append(out, r.layout()...)
	case "hasLayer":
		p, ok := r.cache.HasLayer(str("digest"))
		bp, bok := r.cache.HasBlob(str("digest"))
		out = append(out, fmt.Sprintf("layer %s %v blob %s %v", norm(p), ok, norm(bp), bok))
	case "login":
		store := CredentialStore{}
		err := Login(nilCtx(), store, r.client(), str("server"), Credentials{Username: str("user"), Password: str("pass"), IdentityToken: str("identity")})
		out = append(out, r.takeLog()...)
		out = append(out, "err "+errText(err)+fmt.Sprintf(" [rejected=%v]", errors.Is(err, ErrLoginRejected)))
		out = append(out, r.layout()...)
	case "logout":
		found, err := Logout(nilCtx(), CredentialStore{}, str("server"))
		out = append(out, fmt.Sprintf("found=%v err=%s", found, errText(err)))
		out = append(out, r.layout()...)
	case "lookup":
		c, found, err := CredentialStore{}.Lookup(nilCtx(), str("server"))
		out = append(out, fmt.Sprintf("%q %q %q %v %s", c.Username, c.Password, c.IdentityToken, found, errText(err)))
	case "push":
		sel, err := r.cache.Select(str("query"), str("arch"))
		must(err)
		ref, err := ParseReference(str("target"))
		if err == nil {
			var res PushResult
			res, err = r.cache.PushImage(nilCtx(), sel.Images[0], ref, PushOptions{
				Client:  r.client(),
				BaseURL: str("baseURL"),
				Progress: func(ev PushEvent) {
					r.fx.log = append(r.fx.log, fmt.Sprintf("event %s %s %d %s", ev.Kind, ev.Digest, ev.Size, ev.Status))
				},
			})
			out = append(out, r.takeLog()...)
			if err == nil {
				out = append(out, fmt.Sprintf("ok digest=%s config=%s pushed=%d mounted=%d skipped=%d bytes=%d", res.Digest, res.ConfigDigest, res.PushedBlobs, res.MountedBlobs, res.SkippedBlobs, res.UploadedBytes))
			}
		}
		if err != nil {
			out = append(out, "err "+errText(err)+fmt.Sprintf(" [digest=%v ref=%v nosource=%v]", errors.Is(err, ErrDigestMismatch), errors.Is(err, ErrInvalidReference), errors.Is(err, ErrNoRegistrySource)))
		}
		out = append(out, r.fx.pushedLines()...)
		out = append(out, r.layout()...)
	default:
		panic("unknown op " + name)
	}
	r.emit(op, out)
}

func (r *runner) dropIDs() {
	_ = filepath.Walk(r.cacheDir(), func(p string, info os.FileInfo, err error) error {
		if err == nil && strings.HasSuffix(p, ".id") {
			_ = os.Remove(p)
		}
		return nil
	})
}

func layerFile(d, format string) string { return strings.TrimPrefix(d, "sha256:") + "." + format + ".erofs" }

func emitScenarios() {
	f, err := os.Create(filepath.Join(outDir, "scenarios.jsonl"))
	must(err)
	defer f.Close()
	r := &runner{w: f}
	defer func() {
		if r.root != "" {
			_ = os.RemoveAll(r.root)
		}
	}()

	base := buildTar(tentry{name: "etc/", dir: true}, tentry{name: "etc/os-release", data: "base"})
	amd := makeImage("amd64", "A=1", "2024-05-01T00:00:00Z", base, buildTar(tentry{name: "etc/", dir: true}, tentry{name: "etc/.wh.hostname"}, tentry{name: "app", data: "app-amd64"}))
	arm := makeImage("arm64", "A=2", "2024-05-02T00:00:00.5Z", base, buildTar(tentry{name: "app", data: "app-arm64"}))
	idx := makeIndex(map[string]image{"amd64": amd, "arm64": arm})
	amd2 := makeImage("amd64", "B=1", "2024-06-01T00:00:00Z", base, buildTar(tentry{name: "v2", data: "two"}))
	bs := CacheOptions{BlockSize: 4096}

	// Index pulls, tag revalidation, and digest pulls.
	r.reset("index", bs)
	r.putImage(amd)
	r.putImage(arm)
	r.putManifest(idx)
	r.tag("latest", idx)
	r.pull("latest", "amd64", true)
	r.pull("latest", "aarch64", true)
	r.pull("latest", "amd64", false)
	r.pull(idx, "amd64", false)
	r.pull(amd.manifest, "amd64", true)
	r.pull("latest", "riscv64", false)
	r.storeOp(map[string]any{"op": "list", "arch": "amd64"})
	r.storeOp(map[string]any{"op": "list", "arch": "arm64"})
	r.storeOp(map[string]any{"op": "loadCached", "ref": "latest", "arch": "amd64"})
	r.storeOp(map[string]any{"op": "loadCached", "ref": "nope", "arch": "amd64"})
	r.storeOp(map[string]any{"op": "cachedDigest", "ref": "latest", "arch": "arm64"})
	r.storeOp(map[string]any{"op": "hasLayer", "digest": amd.blobs[0]})
	// A moved tag leaves the old image dangling.
	r.putImage(amd2)
	r.tag("latest", amd2.manifest)
	r.pull("latest", "amd64", true)
	r.storeOp(map[string]any{"op": "list", "arch": "amd64"})
	r.storeOp(map[string]any{"op": "du"})
	r.storeOp(map[string]any{"op": "select", "query": "localhost:5000/app:latest", "arch": "amd64"})
	r.storeOp(map[string]any{"op": "select", "query": strings.TrimPrefix(amd.config, "sha256:")[:8], "arch": "amd64"})
	r.storeOp(map[string]any{"op": "select", "query": amd.manifest, "arch": "amd64"})
	r.storeOp(map[string]any{"op": "select", "query": "abc", "arch": "amd64"})
	r.storeOp(map[string]any{"op": "select", "query": "zzzz", "arch": "amd64"})
	r.storeOp(map[string]any{"op": "tagImage", "query": "localhost:5000/app:latest", "arch": "amd64", "target": "localhost:5000/other:v1"})
	r.storeOp(map[string]any{"op": "tagImage", "query": "localhost:5000/app:latest", "arch": "amd64", "target": "localhost:5000/app:v2"})
	r.storeOp(map[string]any{"op": "list", "arch": "amd64"})
	r.storeOp(map[string]any{"op": "prune", "arch": "amd64"})
	r.storeOp(map[string]any{"op": "untag", "query": "localhost:5000/app:v2", "arch": "amd64", "tag": "v2"})
	r.storeOp(map[string]any{"op": "untag", "query": "localhost:5000/app:latest", "arch": "amd64", "tag": "nope"})
	r.storeOp(map[string]any{"op": "remove", "query": "localhost:5000/other:v1", "arch": "amd64"})
	r.storeOp(map[string]any{"op": "du"})
	r.storeOp(map[string]any{"op": "import", "ref": "latest", "arch": "arm64"})
	r.storeOp(map[string]any{"op": "prune", "arch": "arm64", "all": true})
	r.storeOp(map[string]any{"op": "list", "arch": "arm64"})

	// Header-less HEAD answers, HEAD refusals, and keep-blobs.
	r.reset("nohead", CacheOptions{BlockSize: 8192, KeepBlobs: true})
	r.putImage(amd)
	r.tag("v1", amd.manifest)
	r.set("noDigestHeader", "1")
	r.pull("v1", "amd64", true)
	r.set("noDigestHeader", "")
	r.set("headStatus", "405")
	r.pull("v1", "amd64", false)
	r.set("headStatus", "")
	r.storeOp(map[string]any{"op": "hasLayer", "digest": amd.blobs[1]})
	r.storeOp(map[string]any{"op": "removeFile", "file": "blobs/sha256/" + strings.TrimPrefix(amd.blobs[0], "sha256:")})
	r.pull("v1", "amd64", true)
	r.storeOp(map[string]any{"op": "du"})
	r.storeOp(map[string]any{"op": "damage", "file": layerFile(amd.blobs[0], "gvx-erofs-v3-b8192")})
	r.storeOp(map[string]any{"op": "reopen", "keepBlobs": true, "alwaysVerify": true})
	r.storeOp(map[string]any{"op": "loadCached", "ref": "v1", "arch": "amd64"})
	r.pull("v1", "amd64", true)
	r.storeOp(map[string]any{"op": "truncate", "file": layerFile(amd.blobs[1], "gvx-erofs-v3-b8192") + ".sum"})
	r.storeOp(map[string]any{"op": "loadCached", "ref": "v1", "arch": "amd64"})
	r.storeOp(map[string]any{"op": "compile", "name": "", "digest": amd.blobs[1]})
	r.storeOp(map[string]any{"op": "compile", "name": amd.blobs[0], "digest": amd.blobs[1]})
	r.storeOp(map[string]any{"op": "remove", "query": amd.manifest, "arch": "amd64"})
	r.storeOp(map[string]any{"op": "prune", "arch": "amd64"})

	// Registry failures.
	r.reset("errors", bs)
	r.putImage(amd)
	r.tag("good", amd.manifest)
	r.set("tamper:"+amd.blobs[1], "not the layer")
	r.pull("good", "amd64", true)
	r.set("tamper:"+amd.blobs[1], "")
	r.pull("missing", "amd64", false)
	r.set("manifestStatus", "500")
	r.pull("good", "amd64", false)
	r.set("manifestStatus", "")
	r.set("headStatus", "403")
	r.pull("good", "amd64", false)
	r.set("headStatus", "")
	r.pull("good", "arm64", false)
	schema1 := saveObject([]byte(`{"schemaVersion":1,"name":"app","tag":"old"}`))
	r.putManifest(schema1)
	r.tag("old", schema1)
	r.pull("old", "amd64", false)
	cfgB := readObject(amd.config)
	foreign := saveObject([]byte(fmt.Sprintf(`{"schemaVersion":2,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":%d},"layers":[{"mediaType":"application/vnd.docker.image.rootfs.foreign.diff.tar.gzip","digest":%q,"size":1}]}`, amd.config, len(cfgB), amd.blobs[0])))
	r.putManifest(foreign)
	r.tag("foreign", foreign)
	r.pull("foreign", "amd64", false)
	badCfg := saveObject([]byte(fmt.Sprintf(`{"schemaVersion":2,"config":{"digest":%q,"size":%d},"layers":[]}`, amd.config, len(cfgB)+1)))
	r.putManifest(badCfg)
	r.tag("badcfg", badCfg)
	r.pull("badcfg", "amd64", false)
	r.pull(amd.manifest[:len(amd.manifest)-1]+"0", "amd64", false)
	r.set("redirectLoop", "1")
	r.pull("good", "amd64", false)
	r.set("redirectLoop", "")
	r.set("redirectBlobs", "1")
	r.pull("good", "amd64", true)

	// Bearer and basic authentication.
	amd3 := makeImage("amd64", "C=1", "", buildTar(tentry{name: "c", data: "c"}))
	r.reset("auth", bs)
	r.putImage(amd3)
	r.tag("v1", amd3.manifest)
	r.set("requireToken", "good")
	r.set("tokenBody", `{"access_token":"good"}`)
	r.set("challenge", `Bearer realm="http://`+registryHost+`/token",service="reg",scope="repository:app:pull repository:app:push"`)
	r.pull("v1", "amd64", false)
	r.dockerConfig(`{"auths":{"localhost:5000":{"auth":"` + base64.StdEncoding.EncodeToString([]byte("me:secret")) + `"}}}`)
	r.storeOp(map[string]any{"op": "reopen"})
	r.storeOp(map[string]any{"op": "removeFile", "file": "tag-" + cacheKey("gvx-erofs-v3-b4096", "http://localhost:5000", "app", "v1", "amd64") + ".json"})
	r.pull("v1", "amd64", false)
	r.set("challenge", `Bearer realm="http://`+authHost+`/token",service="reg"`)
	r.pull("v1", "amd64", false)
	r.dockerConfig(`{"auths":{"http://localhost:5000":{"identitytoken":"refresh-me"}}}`)
	r.set("challenge", `Bearer realm="http://`+registryHost+`/token",scope="a b",service="s"`)
	r.pull("v1", "amd64", false)
	r.set("tokenBody", `{"token":""}`)
	r.pull("v1", "amd64", false)
	r.set("tokenBody", `{"token":5}`)
	r.pull("v1", "amd64", false)
	r.set("tokenStatus", "401")
	r.pull("v1", "amd64", false)
	r.set("tokenStatus", "")
	r.set("challenge", "Negotiate abc\nBasic realm=\"r\"")
	r.pull("v1", "amd64", false)
	r.set("challenge", "Negotiate abc")
	r.pull("v1", "amd64", false)
	r.set("challenge", `Bearer service="x"`)
	r.pull("v1", "amd64", false)
	r.set("challenge", `Bearer realm="ftp://x/y"`)
	r.pull("v1", "amd64", false)
	r.set("requireToken", "")
	r.set("basicUser", "me")
	r.set("basicPass", "secret")
	r.dockerConfig(`{"auths":{"localhost:5000":{"username":"me","password":"secret"}}}`)
	r.pull("v1", "amd64", false)
	r.dockerConfig(`{"credsStore":"","auths":{"other:1":{"auth":"eDp5"}}}`)
	r.pull("v1", "amd64", false)
	r.storeOp(map[string]any{"op": "lookup", "server": "http://localhost:5000"})
	r.storeOp(map[string]any{"op": "lookup", "server": "http://other:1"})

	// Login and logout through the credential store.
	r.reset("login", bs)
	r.set("basicUser", "me")
	r.set("basicPass", "pw")
	r.dockerConfig(`{"auths":{"localhost:5000":{"auth":"b2xkOm9sZA=="},"keep":{"x":"<&>"}},"other":{"z":[1,2]},"credHelpers":{}}`)
	r.storeOp(map[string]any{"op": "login", "server": "localhost:5000", "user": "me", "pass": "bad"})
	r.storeOp(map[string]any{"op": "login", "server": "localhost:5000", "user": "me", "pass": "pw"})
	r.storeOp(map[string]any{"op": "lookup", "server": "http://localhost:5000"})
	r.storeOp(map[string]any{"op": "login", "server": "http://localhost:5000/", "identity": "tok"})
	r.storeOp(map[string]any{"op": "logout", "server": "localhost:5000"})
	r.storeOp(map[string]any{"op": "logout", "server": "localhost:5000"})
	r.storeOp(map[string]any{"op": "login", "server": "bad host", "user": "a", "pass": "b"})
	r.storeOp(map[string]any{"op": "login", "server": "localhost:5000"})

	// Pushes: mounts from the source repository, kept blobs, the source
	// registry fallback, and upload failures.
	push := func(target string, extra ...string) map[string]any {
		op := map[string]any{"op": "push", "query": "localhost:5000/app:v1", "arch": "amd64", "target": target, "baseURL": "http://" + registryHost}
		for i := 0; i+1 < len(extra); i += 2 {
			op[extra[i]] = extra[i+1]
		}
		return op
	}
	r.reset("push", CacheOptions{BlockSize: 4096, KeepBlobs: true})
	r.putImage(amd)
	r.tag("v1", amd.manifest)
	r.pull("v1", "amd64", false)
	r.storeOp(push("localhost:5000/dest:v1"))
	r.storeOp(push("localhost:5000/dest:v1"))
	r.storeOp(push("localhost:5000/app:v2"))
	r.set("mountStatus", "403")
	r.storeOp(push("localhost:5000/kept:v1"))
	r.set("mountStatus", "202")
	r.set("locationQuery", "1")
	r.storeOp(push("localhost:5000/kept2:latest"))
	r.set("mountStatus", "500")
	r.storeOp(push("localhost:5000/m500:v1"))
	r.set("mountStatus", "404")
	r.set("locationQuery", "")
	r.set("absLocation", "1")
	r.storeOp(push("localhost:5000/abs:v1"))
	r.set("absLocation", "")
	r.set("putStatus", "500")
	r.storeOp(push("localhost:5000/put500:v1"))
	r.set("putStatus", "")
	r.set("putDigest", "sha256:"+strings.Repeat("0", 64))
	r.storeOp(push("localhost:5000/putdig:v1"))
	r.set("putDigest", "")
	r.set("noLocation", "1")
	r.storeOp(push("localhost:5000/noloc:v1"))
	r.set("noLocation", "")
	r.set("location", "ftp://elsewhere/x")
	r.storeOp(push("localhost:5000/ftploc:v1"))
	r.set("location", "")
	r.set("uploadStatus", "500")
	r.storeOp(push("localhost:5000/up500:v1"))
	r.set("uploadStatus", "")
	r.set("manifestPutStatus", "400")
	r.storeOp(push("localhost:5000/man400:v1"))
	r.set("manifestPutStatus", "")
	r.set("manifestDigest", "sha256:"+strings.Repeat("1", 64))
	r.storeOp(push("localhost:5000/mandig:v1"))
	r.set("manifestDigest", "")
	r.storeOp(push("localhost:5000/dest@" + amd.manifest))
	r.storeOp(push("localhost:5000/dest@sha256:" + strings.Repeat("2", 64)))
	r.storeOp(push("localhost:5000/nobase:v1", "baseURL", ""))
	r.storeOp(push("other.example:5000/elsewhere:v1", "baseURL", "http://localhost:5000/"))

	// Without kept blobs the layers come from the source registry.
	r.reset("pushsource", bs)
	r.putImage(amd)
	r.tag("v1", amd.manifest)
	r.pull("v1", "amd64", false)
	r.set("mountStatus", "404")
	r.storeOp(push("localhost:5000/dest:v1"))
	r.set("tamper:"+amd.blobs[1], "not the layer")
	r.storeOp(push("localhost:5000/dest2:v1"))
	r.set("tamper:"+amd.blobs[1], "")
	r.storeOp(push("localhost:5000/app:v3"))
}
