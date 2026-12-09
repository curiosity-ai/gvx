// Package rungvxgolden writes the golden vectors of pkg/rungvx: whole CLI
// invocations through executeCLI (help and usage text, flag parsing, usage
// errors, completion scripts, license output, and image commands over a
// layer cache filled from deterministic archives), the --format template
// engine over fixed values, and the pure helpers. It is a separate test
// binary because pkg/rungvx imports pkg/gvx, which registers syscall tables
// and runtime state in init.
//
// CLI cases run in a synctest bubble, so time.Now is the bubble's fixed
// clock (2000-01-01 00:00:00 UTC); the C# replay pins its clock there too.
package rungvxgolden

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"runtime/debug"
	"strings"
	"testing"
	"testing/synctest"
	"text/template/parse"
	"time"
	_ "unsafe" // for go:linkname

	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/rungvx"
)

//go:linkname executeCLI z.gfire.dev/gvx/pkg/rungvx.executeCLI
func executeCLI(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int

type formatTemplate struct {
	tree  *parse.Tree
	trees map[string]*parse.Tree
}

//go:linkname compileFormatTemplate z.gfire.dev/gvx/pkg/rungvx.compileFormatTemplate
func compileFormatTemplate(raw string) (*formatTemplate, bool, error)

//go:linkname formatTemplateExecute z.gfire.dev/gvx/pkg/rungvx.(*formatTemplate).Execute
func formatTemplateExecute(t *formatTemplate, w io.Writer, data any) error

//go:linkname expandShortClusters z.gfire.dev/gvx/pkg/rungvx.expandShortClusters
func expandShortClusters(args []string) []string

type lookupEnv func(key string) (string, bool)

//go:linkname parseEnvFile z.gfire.dev/gvx/pkg/rungvx.parseEnvFile
func parseEnvFile(r io.Reader, lookup lookupEnv) ([]string, error)

//go:linkname humanSize z.gfire.dev/gvx/pkg/rungvx.humanSize
func humanSize(size int64) string

//go:linkname humanDuration z.gfire.dev/gvx/pkg/rungvx.humanDuration
func humanDuration(d time.Duration) string

//go:linkname humanBytes z.gfire.dev/gvx/pkg/rungvx.humanBytes
func humanBytes(n uint64) string

//go:linkname formatUptime z.gfire.dev/gvx/pkg/rungvx.formatUptime
func formatUptime(d time.Duration) string

//go:linkname parseDetachKeys z.gfire.dev/gvx/pkg/rungvx.parseDetachKeys
func parseDetachKeys(spec string) ([]byte, error)

//go:linkname copyWithDetach z.gfire.dev/gvx/pkg/rungvx.copyWithDetach
func copyWithDetach(w io.Writer, r io.Reader, detachSeq []byte) bool

//go:linkname componentIndex z.gfire.dev/gvx/pkg/rungvx.componentIndex
func componentIndex(text string) ([]string, bool)

//go:linkname formatBuildTags z.gfire.dev/gvx/pkg/rungvx.formatBuildTags
func formatBuildTags(raw string) string

//go:linkname splitPlatform z.gfire.dev/gvx/pkg/rungvx.splitPlatform
func splitPlatform(v string) (gvx.PlatformType, string, error)

//go:linkname networkFor z.gfire.dev/gvx/pkg/rungvx.networkFor
func networkFor(v string) (gvx.NetworkMode, error)

//go:linkname parseProcStatusUmask z.gfire.dev/gvx/pkg/rungvx.parseProcStatusUmask
func parseProcStatusUmask(status string) (uint32, bool)

func goldenDir(t *testing.T) string {
	dir := os.Getenv("GVX_GOLDEN_RUNGVX")
	if dir == "" {
		t.Skip("GVX_GOLDEN_RUNGVX is not set")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func writeLines(t *testing.T, path string, lines []string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func jsonLine(v any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		panic(err)
	}
	return strings.TrimSuffix(buf.String(), "\n")
}

// ---------------------------------------------------------------- CLI cases

// cliCase is one invocation. Args and Stdin may hold $CACHE, $CACHE2, $TMP,
// and $GOLDEN, which name per-run directories; outputs show them by name.
type cliCase struct {
	Name   string   `json:"name"`
	Args   []string `json:"args"`
	Stdin  string   `json:"stdin,omitempty"`
	Code   int      `json:"code"`
	Stdout string   `json:"stdout"`
	Stderr string   `json:"stderr"`
	// Files lists "name sha256 size" of files that the case created under $TMP.
	Files []string `json:"files,omitempty"`
}

type cliEnv struct {
	cache, cache2, tmp, golden string
}

func (e cliEnv) expand(s string) string {
	return strings.NewReplacer("$CACHE2", e.cache2, "$CACHE", e.cache, "$TMP", e.tmp, "$GOLDEN", e.golden).Replace(s)
}

func (e cliEnv) normalize(s string) string {
	return strings.NewReplacer(e.cache2, "$CACHE2", e.cache, "$CACHE", e.tmp, "$TMP", e.golden, "$GOLDEN").Replace(s)
}

func runCase(env cliEnv, name string, stdin string, args ...string) cliCase {
	expanded := make([]string, len(args))
	for i, a := range args {
		expanded[i] = env.expand(a)
	}
	before := listTmp(env.tmp)
	var stdout, stderr bytes.Buffer
	var in io.Reader = strings.NewReader(env.expand(stdin))
	if strings.HasPrefix(stdin, "@") {
		data, err := os.ReadFile(env.expand(stdin[1:]))
		if err != nil {
			panic(err)
		}
		in = bytes.NewReader(data)
	}
	code := executeCLI(context.Background(), expanded, in, &stdout, &stderr)
	c := cliCase{Name: name, Args: args, Stdin: stdin, Code: code, Stdout: env.normalize(stdout.String()), Stderr: env.normalize(stderr.String())}
	after := listTmp(env.tmp)
	names := make([]string, 0, len(after))
	for f := range after {
		names = append(names, f)
	}
	sort.Strings(names)
	for _, f := range names {
		if _, ok := before[f]; ok {
			continue
		}
		data, err := os.ReadFile(filepath.Join(env.tmp, f))
		if err != nil {
			continue
		}
		sum := sha256.Sum256(data)
		c.Files = append(c.Files, fmt.Sprintf("%s %s %d", f, hex.EncodeToString(sum[:]), len(data)))
	}
	return c
}

func listTmp(dir string) map[string]struct{} {
	out := map[string]struct{}{}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if !e.IsDir() {
			out[e.Name()] = struct{}{}
		}
	}
	return out
}

// commandNames lists every top-level command; each gets a -h case.
var commandNames = []string{
	"checkpoint", "completion", "cp", "debug", "dmesg", "events", "exec", "export", "image", "images", "info",
	"inspect", "kill", "license", "load", "login", "logout", "mount", "net-policy", "pause", "ping", "port",
	"port-forward", "pull", "push", "restore", "rmi", "run", "sandbox", "save", "stats", "status", "stop",
	"stub", "system", "tag", "top", "tune", "uf", "unix-forward", "unpause", "update", "version", "volume",
}

// portedHelp lists the commands whose flag sets the C# port defines so far;
// the golden records -h for every command, and the C# test replays these.
func cliCases(env cliEnv) []cliCase {
	var cases []cliCase
	add := func(name, stdin string, args ...string) {
		cases = append(cases, runCase(env, name, stdin, args...))
	}
	add("no-args", "")
	add("help", "", "help")
	add("dash-h", "", "-h")
	add("dash-dash-help", "", "--help")
	add("unknown", "", "bogus")
	for _, c := range commandNames {
		add("help-"+c, "", c, "-h")
	}
	add("license", "", "license")
	add("license-list", "", "license", "-list")
	add("license-extra", "", "license", "x")
	add("completion-none", "", "completion")
	for _, sh := range []string{"bash", "zsh", "fish", "powershell", "pwsh", "PWSH", "tcsh"} {
		add("completion-"+sh, "", "completion", sh)
	}
	add("tune-list", "", "tune", "list")
	add("tune-none", "", "tune")
	add("tune-bad", "", "tune", "show")
	add("version-extra", "", "version", "x")
	add("image-none", "", "image")
	add("image-help", "", "image", "help")
	add("image-bogus", "", "image", "bogus")
	add("sandbox-none", "", "sandbox")
	add("sandbox-help", "", "sandbox", "--help")
	add("sandbox-bogus", "", "sandbox", "bogus")
	// Usage errors of run that parsing finds before any sandbox starts.
	add("run-no-target", "", "run")
	add("run-detach", "", "run", "-d", "-image=x")
	add("run-bad-platform", "", "run", "--platform=linux/riscv64", "-image=x")
	add("run-bad-backend", "", "run", "--backend=qemu", "-image=x")
	add("run-backend-conflict", "", "run", "--platform=systrap", "--backend=whpx", "-image=x")
	add("run-arch-conflict", "", "run", "--platform=linux/arm64", "--arch=amd64", "-image=x")
	add("run-bad-net", "", "run", "--net=host", "-image=x")
	add("run-bad-pull", "", "run", "--pull=sometimes", "-image=x")
	add("run-empty-umask", "", "run", "--umask=", "-image=x")
	add("run-bad-umask", "", "run", "--umask=999", "-image=x")
	add("run-empty-rootfs-volume", "", "run", "--rootfs-volume=", "-image=x")
	add("run-bad-memory", "", "run", "-m", "lots", "-image=x")
	add("run-neg-pids", "", "run", "--pids-limit=-1", "-image=x")
	add("run-bad-env", "", "run", "-e", "=x", "-image=x")
	add("run-bad-env-space", "", "run", "-e", "A B=x", "-image=x")
	add("run-missing-env-file", "", "run", "--env-file", "$TMP/nope.env", "-image=x")
	add("run-bad-volume", "", "run", "-v", "relative", "-image=x")
	add("run-bad-mount", "", "run", "--mount", "type=nope,dst=/x", "-image=x")
	add("run-bad-tmpfs", "", "run", "--tmpfs", "rel", "-image=x")
	add("run-bad-publish", "", "run", "-p", "99999:80", "-image=x")
	add("run-bad-unix-forward", "", "run", "--unix-forward", "nope", "-image=x")
	add("run-bad-host-dns", "", "run", "--host-dns", "not-an-ip", "-image=x")
	add("run-bad-cpu-profile", "", "run", "--cpu-profile=x86-64-v9", "-image=x")
	add("run-bad-control-policy", "", "run", "--control-policy=all", "-image=x")
	add("run-bad-control-disable", "", "run", "--control-disable=nope", "-image=x")
	add("run-control-no-name", "", "run", "--control", "-image=x")
	add("run-bad-tune", "", "run", "--tune", "nokey", "-image=x")
	add("run-unknown-tune", "", "run", "--tune", "no.such=1", "-image=x")
	add("run-bad-bps", "", "run", "--net=none", "--net-tx-bps=1000", "-image=x")
	add("run-policy-no-nat", "", "run", "--net=none", "--nat-policy-file=$TMP/p.json", "-image=x")
	add("run-unknown-flag", "", "run", "--nope", "-image=x")
	add("run-missing-value", "", "run", "-image")
	add("run-implicit-unknown-flag", "", "--nope")
	// Usage errors of the other commands.
	add("exec-no-command", "", "exec", "-S", "/nonexistent.sock")
	add("exec-detach-tty", "", "exec", "-S", "/nonexistent.sock", "-d", "-t", "sh")
	add("exec-bad-detach-keys", "", "exec", "-S", "/nonexistent.sock", "-it", "--detach-keys=ctrl-1", "sh")
	add("exec-bad-env", "", "exec", "-S", "/nonexistent.sock", "-e", "=x", "sh")
	add("status-no-endpoint", "", "status")
	add("status-extra", "", "status", "-S", "/x.sock", "extra")
	add("kill-neg-pid", "", "kill", "-S", "/x.sock", "--pid=-1")
	add("kill-pid-all", "", "kill", "-S", "/x.sock", "--pid=3", "--all")
	add("stop-neg", "", "stop", "-S", "/x.sock", "-t", "-1s")
	add("dmesg-neg-tail", "", "dmesg", "-S", "/x.sock", "--tail=-2")
	add("dmesg-bad-level", "", "dmesg", "-S", "/x.sock", "--level=9")
	add("events-bad-format", "", "events", "-S", "/x.sock", "--format=yaml")
	add("ping-neg-wait", "", "ping", "-S", "/x.sock", "--wait=-1s")
	add("ping-bad-endpoint", "", "ping", "-S", "tcp://8.8.8.8:1")
	add("debug-no-level", "", "debug", "-S", "/x.sock")
	add("update-nothing", "", "update", "-S", "/x.sock")
	add("update-cpus-quota", "", "update", "-S", "/x.sock", "--cpus=1", "--cpu-quota=2000")
	add("update-bad-period", "", "update", "-S", "/x.sock", "--cpu-period=10")
	add("update-bad-quota", "", "update", "-S", "/x.sock", "--cpu-quota=10")
	add("update-bad-pids", "", "update", "-S", "/x.sock", "--pids-limit=-5")
	add("update-bad-tune", "", "update", "-S", "/x.sock", "--tune", "x")
	add("update-bad-memory", "", "update", "-S", "/x.sock", "-m", "lots")
	add("uf-none", "", "unix-forward", "-S", "/x.sock")
	add("uf-bad", "", "uf", "-S", "/x.sock", "nope")
	add("pause-extra", "", "pause", "-S", "/x.sock", "x")
	add("unpause-extra", "", "unpause", "-S", "/x.sock", "x")
	add("top-extra", "", "top", "-S", "/x.sock", "x")
	add("stats-extra", "", "stats", "-S", "/x.sock", "x")
	add("pull-none", "", "pull")
	add("pull-bad-platform", "", "pull", "--platform=linux/s390x", "x")
	add("pull-platform-conflict", "", "pull", "-arch=arm64", "--platform=linux/amd64", "x")
	add("push-none", "", "push")
	add("push-too-many", "", "push", "a", "b", "c")
	add("push-user-no-stdin", "", "push", "-u", "me", "img")
	add("push-modes", "", "push", "--auth-stdin", "--password-stdin", "-u", "me", "img")
	add("push-stdin-no-user", "", "push", "--password-stdin", "img")
	add("push-empty-password", "\n", "push", "-u", "me", "--password-stdin", "img", "-cache-dir", "$TMP/nocache")
	add("push-bad-auth", "{}", "push", "--auth-stdin", "img", "-cache-dir", "$TMP/nocache")
	add("push-bad-auth-b64", "!!!", "push", "--auth-stdin", "img", "-cache-dir", "$TMP/nocache")
	add("push-auth-fd-low", "", "push", "--auth-fd=2", "img")
	add("push-no-cache", "", "push", "-cache-dir", "$TMP/nocache", "img")
	add("login-extra", "", "login", "a", "b")
	add("login-both", "", "login", "-p", "x", "--password-stdin")
	add("login-stdin-no-user", "", "login", "--password-stdin")
	add("login-no-password", "", "login", "-u", "me", "registry.invalid")
	add("logout-extra", "", "logout", "a", "b")
	add("tag-args", "", "tag", "one")
	add("tag-digest", "", "tag", "a", "b@sha256:"+strings.Repeat("0", 64))
	add("tag-bad-target", "", "tag", "a", "UPPER")
	add("tag-no-cache", "", "tag", "-cache-dir", "$TMP/nocache", "a", "b")
	add("rmi-none", "", "rmi")
	add("rmi-no-cache", "", "rmi", "-cache-dir", "$TMP/nocache", "a", "b")
	add("inspect-none", "", "inspect")
	add("inspect-table", "", "inspect", "-f", "table", "x")
	add("inspect-bad-format", "", "inspect", "-f", "{{.Id", "x")
	add("inspect-no-cache", "", "inspect", "-cache-dir", "$TMP/nocache", "a")
	add("images-two", "", "images", "a", "b")
	add("images-bad-format", "", "images", "--format", "{{.ID", "-cache-dir", "$TMP/nocache")
	add("images-bad-filter", "", "images", "-cache-dir", "$TMP/nocache", "UPPER")
	add("images-no-cache", "", "images", "-cache-dir", "$TMP/nocache")
	add("images-no-cache-json", "", "images", "-cache-dir", "$TMP/nocache", "--format", "json")
	add("save-none", "", "save")
	add("save-no-cache", "", "save", "-cache-dir", "$TMP/nocache", "-o", "$TMP/x.tar", "img")
	add("load-extra", "", "load", "x")
	add("load-missing", "", "load", "-i", "$TMP/missing.tar", "-cache-dir", "$CACHE")
	add("prune-extra", "", "image", "prune", "x")
	add("prune-bad-platform", "", "image", "prune", "--platform=x")
	add("prune-no", "n\n", "image", "prune", "-cache-dir", "$TMP/nocache")
	add("prune-no-cache", "", "image", "prune", "-f", "-cache-dir", "$TMP/nocache")
	add("stub-extra", "", "stub", "x")
	return cases
}

// ------------------------------------------------------------ image archives

type tentry struct {
	name    string
	content string
	dir     bool
	mode    int64
}

func buildTar(entries ...tentry) []byte {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		hdr := &tar.Header{Name: e.name, Mode: e.mode, ModTime: time.Unix(946684800, 0)}
		if e.dir {
			hdr.Typeflag = tar.TypeDir
		} else {
			hdr.Typeflag = tar.TypeReg
			hdr.Size = int64(len(e.content))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			panic(err)
		}
		if !e.dir {
			if _, err := tw.Write([]byte(e.content)); err != nil {
				panic(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func gzipBytes(raw []byte) []byte {
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	return buf.Bytes()
}

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

type member struct {
	name string
	data []byte
}

func archiveOf(members ...member) []byte {
	var entries []tentry
	for _, m := range members {
		entries = append(entries, tentry{name: m.name, content: string(m.data), mode: 0o644})
	}
	return buildTar(entries...)
}

func imageConfig(created string, diffIDs []string, cmd string) []byte {
	ids, _ := json.Marshal(diffIDs)
	return []byte(`{"architecture":"amd64","os":"linux","created":"` + created + `","config":{"Env":["PATH=/usr/bin:/bin","GREETING=hi"],"Cmd":["` + cmd + `"],"WorkingDir":"/srv","User":"1000:1000","ExposedPorts":{"80/tcp":{},"53/udp":{}},"Volumes":{"/data":{}}},"rootfs":{"type":"layers","diff_ids":` + string(ids) + `}}`)
}

// writeArchives writes the archives of the image scenario into dir.
func writeArchives(t *testing.T, dir string) {
	layer1 := buildTar(
		tentry{name: "bin/", dir: true, mode: 0o755},
		tentry{name: "bin/hello", content: "#!/bin/sh\necho hello\n", mode: 0o755},
		tentry{name: "etc/", dir: true, mode: 0o755},
		tentry{name: "etc/motd", content: "welcome\n", mode: 0o644},
	)
	layer2 := buildTar(
		tentry{name: "srv/", dir: true, mode: 0o755},
		tentry{name: "srv/data.txt", content: strings.Repeat("data ", 300), mode: 0o644},
	)
	layer2gz := gzipBytes(layer2)
	cfg := imageConfig("1999-12-31T22:00:00Z", []string{digestOf(layer1), digestOf(layer2)}, "/bin/hello")
	manifest := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"` + digestOf(cfg) + `","size":` + fmt.Sprint(len(cfg)) + `},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"` + digestOf(layer1) + `","size":` + fmt.Sprint(len(layer1)) + `},{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"` + digestOf(layer2gz) + `","size":` + fmt.Sprint(len(layer2gz)) + `}]}`)
	index := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"` + digestOf(manifest) + `","size":` + fmt.Sprint(len(manifest)) + `,"annotations":{"io.containerd.image.name":"example.com/team/app:1.0","org.opencontainers.image.ref.name":"1.0"}}]}`)
	blob := func(b []byte) member { return member{"blobs/sha256/" + strings.TrimPrefix(digestOf(b), "sha256:"), b} }
	oci := archiveOf(
		member{"oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`)},
		member{"index.json", index},
		blob(manifest), blob(cfg), blob(layer1), blob(layer2gz),
	)
	layer3 := buildTar(tentry{name: "busybox", content: "\x7fELF fake", mode: 0o755})
	cfg3 := imageConfig("1999-12-01T00:00:00Z", []string{digestOf(layer3)}, "/busybox")
	docker := archiveOf(
		member{"manifest.json", []byte(`[{"Config":"cfg.json","RepoTags":["busy:latest","busy:v2"],"Layers":["layer/layer.tar"]}]`)},
		member{"cfg.json", cfg3},
		member{"layer/layer.tar", layer3},
	)
	layer4 := buildTar(tentry{name: "orphan.txt", content: "lonely\n", mode: 0o644})
	cfg4 := imageConfig("1997-06-01T00:00:00Z", []string{digestOf(layer4)}, "/orphan")
	dangling := archiveOf(
		member{"manifest.json", []byte(`[{"Config":"c.json","RepoTags":null,"Layers":["l.tar"]}]`)},
		member{"c.json", cfg4},
		member{"l.tar", layer4},
	)
	files := map[string][]byte{
		"oci.tar":       oci,
		"oci.tar.gz":    gzipBytes(oci),
		"docker.tar":    docker,
		"dangling.tar":  dangling,
		"rootfs.tar":    layer1,
		"truncated.tar": oci[:len(oci)/2],
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func imageCases(env cliEnv) []cliCase {
	var cases []cliCase
	add := func(name, stdin string, args ...string) {
		cases = append(cases, runCase(env, name, stdin, args...))
	}
	c := []string{"-cache-dir", "$CACHE"}
	with := func(args ...string) []string { return append(append([]string{}, args...), c...) }
	add("images-empty", "", with("images")...)
	add("load-oci", "", with("load", "-i", "$GOLDEN/oci.tar")...)
	add("load-docker-quiet", "", with("load", "-q", "-i", "$GOLDEN/docker.tar")...)
	add("load-oci-gz-stdin", "@$GOLDEN/oci.tar.gz", with("load")...)
	add("load-dangling", "", with("load", "-i", "$GOLDEN/dangling.tar")...)
	add("load-rootfs", "", with("load", "-i", "$GOLDEN/rootfs.tar")...)
	add("load-truncated", "", with("load", "-i", "$GOLDEN/truncated.tar")...)
	add("images", "", with("images")...)
	add("images-all", "", with("images", "-a")...)
	add("images-quiet", "", with("images", "-q")...)
	add("images-no-trunc", "", with("images", "--no-trunc")...)
	add("images-digests", "", with("images", "--digests")...)
	add("images-json", "", with("images", "--format", "json")...)
	add("images-template", "", with("images", "--format", "{{.Repository}}:{{.Tag}} {{.CreatedSince}} {{.CreatedAt}}")...)
	add("images-table-template", "", with("images", "--format", "table {{.ID}}\\t{{.Size}}\\t{{.Tag}}")...)
	add("images-table", "", with("images", "--format", "table")...)
	add("images-filter", "", with("images", "busy")...)
	add("images-filter-tag", "", with("images", "busy:v2")...)
	add("images-filter-full", "", with("images", "example.com/team/app")...)
	add("images-template-error", "", with("images", "--format", "{{.Nope}}")...)
	add("inspect-app", "", with("inspect", "example.com/team/app:1.0")...)
	add("inspect-two", "", with("inspect", "busy", "busy:v2")...)
	add("inspect-template", "", with("inspect", "-f", "{{.Id}} {{.Os}} {{.Architecture}} {{json .Config}} {{.Created.Format \"2006-01-02\"}}", "busy:v2")...)
	add("inspect-range", "", with("inspect", "--format", "{{range .RepoTags}}{{.}} {{end}}|{{join .RootFS.Layers \",\"}}|{{len .Config.ExposedPorts}}", "busy")...)
	add("inspect-missing", "", with("inspect", "nope:1")...)
	add("inspect-missing-template", "", with("inspect", "-f", "{{.Id}}", "nope:1")...)
	add("inspect-partial", "", with("inspect", "busy", "nope:1")...)
	add("tag", "", with("tag", "busy:latest", "myreg.io/team/busy:t1")...)
	add("tag-missing", "", with("tag", "nope", "x:y")...)
	add("images-after-tag", "", with("images")...)
	add("rmi-tag", "", with("rmi", "busy:v2")...)
	add("rmi-missing", "", with("rmi", "nope:1", "busy:v9")...)
	add("save", "", with("save", "-o", "$TMP/app.tar", "example.com/team/app:1.0", "busy")...)
	add("save-missing", "", with("save", "-o", "$TMP/no.tar", "nope:1")...)
	add("load-saved", "", "load", "-i", "$TMP/app.tar", "-cache-dir", "$CACHE2")
	add("images-saved", "", "images", "-cache-dir", "$CACHE2")
	add("inspect-saved", "", "inspect", "-cache-dir", "$CACHE2", "example.com/team/app:1.0")
	add("prune-dangling", "", with("image", "prune", "-f")...)
	add("image-ls-after-prune", "", with("image", "ls", "-a")...)
	add("rmi-myreg", "", with("image", "rm", "myreg.io/team/busy:t1")...)
	add("prune-all-no", "no\n", with("image", "prune", "-a")...)
	add("prune-all", "", with("image", "prune", "-a", "-f")...)
	add("images-final", "", with("images", "-a")...)
	return cases
}

func TestGoldenRungvxCLI(t *testing.T) {
	dir := goldenDir(t)
	writeArchives(t, dir)
	for _, k := range []string{"GVX_CONTROL_SOCKET", "GVX_CONTROL_TOKEN", "GVX_KEEP_BLOBS", "GVX_VOLUME_DIR"} {
		_ = os.Unsetenv(k)
	}
	run := func(name string, cases func(cliEnv) []cliCase) {
		tmp := t.TempDir()
		env := cliEnv{
			cache:  filepath.Join(tmp, "cache"),
			cache2: filepath.Join(tmp, "cache2"),
			tmp:    filepath.Join(tmp, "tmp"),
			golden: dir,
		}
		if err := os.MkdirAll(env.tmp, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(env.tmp, "p.json"), []byte(`{}`), 0o644); err != nil {
			t.Fatal(err)
		}
		var lines []string
		synctest.Test(t, func(t *testing.T) {
			for _, c := range cases(env) {
				lines = append(lines, jsonLine(c))
			}
		})
		writeLines(t, filepath.Join(dir, name), lines)
	}
	run("cli.txt", cliCases)
	run("images.txt", imageCases)
}

// ---------------------------------------------------------------- templates

type tInner struct {
	Name  string
	Count int
	Tags  []string
}

type tRow struct {
	Name   string
	Size   int64
	Count  int
	U      uint64
	Flag   bool
	Tags   []string
	Labels map[string]string
	Inner  tInner
	Ptr    *tInner
	NilPtr *tInner
	List   []tInner
	When   time.Time
	Empty  []string
	Nested map[string]tInner
	Text   string
}

func templateData() tRow {
	return tRow{
		Name:   "web<1>&co",
		Size:   1234567,
		Count:  3,
		U:      18446744073709551615,
		Flag:   true,
		Tags:   []string{"b", "a", "c"},
		Labels: map[string]string{"zeta": "z", "alpha": "a", "mid": "m=1"},
		Inner:  tInner{Name: "inner", Count: 2, Tags: []string{"x"}},
		Ptr:    &tInner{Name: "ptr", Count: -7},
		List:   []tInner{{Name: "l0", Count: 0}, {Name: "l1", Count: 1, Tags: []string{"t"}}},
		When:   time.Date(2024, 2, 29, 13, 4, 5, 123456789, time.UTC),
		Nested: map[string]tInner{"k1": {Name: "n1"}, "k0": {Name: "n0", Count: 9}},
		Text:   "héllo wörld \"quoted\" 'single' =tab\there",
	}
}

var templateSpecs = []string{
	"{{.Name}}", "{{.Size}}", "{{.Count}}", "{{.U}}", "{{.Flag}}", "{{.Tags}}", "{{.Labels}}", "{{.Inner}}",
	"{{.Ptr}}", "{{.NilPtr}}", "{{.List}}", "{{.When}}", "{{.Empty}}", "{{.Nested}}", "{{.Text}}", "{{.}}",
	"{{.Inner.Name}}-{{.Inner.Count}}", "{{.Ptr.Name}}", "{{.Labels.alpha}}", "{{.Nested.k0.Count}}",
	"{{json .}}", "{{json .Labels}}", "{{json .Tags}}", "{{json .Name}}", "{{json .When}}", "{{json .Empty}}", "{{json 1.5}}", "{{json nil}}",
	"{{lower .Name}}", "{{upper .Text}}", "{{join .Tags \",\"}}", "{{join .Empty \",\"}}", "{{split \"a,b,,c\" \",\"}}", "{{split \"abc\" \"\"}}",
	"{{truncate .Text 4}}", "{{truncate .Text 0}}", "{{truncate .Name 99}}", "{{truncate .Name -1}}",
	"{{len .Tags}}", "{{len .Labels}}", "{{len .Name}}", "{{len .Text}}", "{{len .List}}",
	"{{index .Tags 1}}", "{{index .Labels \"mid\"}}", "{{index .Labels \"none\"}}", "{{index .List 1 | printf \"%v\"}}", "{{index .Nested \"k1\"}}", "{{index .Name 0}}",
	"{{slice .Name 1 3}}", "{{slice .Tags 1}}", "{{slice .Tags 0 2}}",
	"{{if .Flag}}yes{{else}}no{{end}}", "{{if .Empty}}yes{{else}}no{{end}}", "{{if .NilPtr}}p{{else if .Ptr}}q{{end}}",
	"{{with .Ptr}}{{.Name}}{{end}}", "{{with .NilPtr}}x{{else}}none{{end}}", "{{with $x := .Inner}}{{$x.Name}}{{end}}",
	"{{range .Tags}}[{{.}}]{{end}}", "{{range $i, $t := .Tags}}{{$i}}={{$t}} {{end}}", "{{range $k, $v := .Labels}}{{$k}}:{{$v}};{{end}}",
	"{{range .Empty}}x{{else}}empty{{end}}", "{{range 3}}{{.}}{{end}}", "{{range $i := 2}}{{$i}}{{end}}",
	"{{range .Tags}}{{if eq . \"a\"}}{{break}}{{end}}{{.}}{{end}}", "{{range .Tags}}{{if eq . \"a\"}}{{continue}}{{end}}{{.}}{{end}}",
	"{{$n := .Name}}{{$n}}", "{{$n := 1}}{{$n = 2}}{{$n}}", "{{$}}", "{{$.Count}}",
	"{{and .Flag .Name}}", "{{and .Empty .Name}}", "{{or .Empty .Name}}", "{{or .Empty .NilPtr}}", "{{not .Flag}}", "{{not 0}}",
	"{{eq .Count 3}}", "{{eq .Count 1 2 3}}", "{{eq .Name \"x\"}}", "{{ne .Count 3}}", "{{eq .U 18446744073709551615}}", "{{eq .Count .U}}",
	"{{lt .Count 4}}", "{{le .Count 3}}", "{{gt .Size .Count}}", "{{ge \"b\" \"a\"}}", "{{lt 1.5 2.5}}", "{{lt -1 .U}}",
	"{{print .Name .Count .Flag}}", "{{print \"a\" \"b\" 1 2}}", "{{println .Count .Name}}",
	"{{printf \"%s|%5d|%-5d|%05d|%x|%X|%o|%b|%q|%v|%+v\" .Name .Count .Count .Count .Size .Size .Count .Count .Name .Inner .Inner}}",
	"{{printf \"%t %v %s\" .Flag .Tags .Tags}}", "{{printf \"%.2f %6.1f %e %g\" 3.14159 2.5 12345.678 0.000012}}",
	"{{printf \"%c %U %#U %q\" 65 9731 9731 65}}", "{{printf \"%d\" .Name}}", "{{printf \"%s\"}}", "{{printf \"%s\" 1 2}}", "{{printf \"%T %T %T\" .Name .Tags .Inner}}",
	"{{printf \"%x % x %#x\" .Name .Name .Name}}", "{{printf \"%8.3s|\" .Name}}", "{{printf \"%v\" .Labels}}", "{{printf \"%v\" .Ptr}}", "{{printf \"%v\" .NilPtr}}",
	"{{html .Name}}", "{{js .Text}}", "{{urlquery .Text}}", "{{html .Name .Count}}",
	"{{.When.Format \"2006-01-02T15:04:05.000Z07:00 Mon Jan _2 3PM\"}}", "{{.When.UTC.Unix}}", "{{.When.UnixMilli}}", "{{.When.UnixNano}}",
	"{{.When.IsZero}}", "{{.When.String}}", "{{.When.Format \"Monday January 2 2006 15:04:05.999999 -0700 MST\"}}",
	"{{.Name | lower | upper}}", "{{.Tags | len}}", "{{(index .List 1).Name}}", "{{(.Inner).Count}}",
	"{{/* comment */}}x", "{{- .Name -}} | {{- .Count}}", "a\\tb\\nc{{.Count}}\\t", "{{\"a\\tb\"}}", "{{`raw`}}",
	"{{0x1F}} {{1_000}} {{'a'}} {{1e3}} {{0o17}} {{0b101}} {{-0}} {{.5}}", "{{1+2i}}", "{{9223372036854775807}}", "{{18446744073709551615}}",
	"{{define \"x\"}}[{{.}}]{{end}}{{template \"x\" .Count}}", "{{block \"b\" .Name}}<{{.}}>{{end}}",
	"table {{.Name}}\\t{{.Count}}", "table", "  table  ", "",
	// Parse errors.
	"{{.Name", "{{.Name}", "{{if .Flag}}x", "{{end}}", "{{else}}", "{{range .Tags}}{{end}}{{break}}", "{{nofunc .Name}}",
	"{{$x}}", "{{.Name | 3}}", "{{/* x", "{{1x}}", "{{'ab'}}", "{{\"unterminated}}", "{{(.Name}}", "{{.Name)}}", "{{.Name @}}",
	"{{.}}{{define \"x\"}}a{{end}}{{define \"x\"}}b{{end}}", "{{template \"x\"}}", "{{range $a, $b, $c := .Tags}}{{end}}", "{{with}}{{end}}",
	"{{if .Flag}}{{else}}{{else}}{{end}}", "{{nil}}", "{{.Name.}}", "{{3.Name}}", "{{99999999999999999999}}",
	// Execution errors.
	"{{.Missing}}", "{{.Inner.Missing}}", "{{.Labels.missing}}", "{{.NilPtr.Name}}", "{{index .Tags 9}}", "{{index .Name -1}}",
	"{{index .Flag 0}}", "{{index nil 0}}", "{{index .Labels 1}}", "{{len .Flag}}", "{{len .NilPtr}}", "{{lt .Name 3}}", "{{eq .Tags .Tags}}",
	"{{eq .Inner .Inner}}", "{{eq .Name 3}}", "{{slice .Name 3 1}}", "{{slice .Name 1 2 3}}", "{{slice .Flag 0}}", "{{join .Name \",\"}}",
	"{{join .Tags 1}}", "{{lower 3}}", "{{truncate .Name \"x\"}}", "{{range .Flag}}{{end}}", "{{range $i, $v := 3}}{{end}}",
	"{{.Name 1}}", "{{.When.Format}}", "{{.When.UTC 1}}", "{{.When.Nope}}", "{{nil | print}}", "{{.Count | .Name}}",
	"{{and}}", "{{not}}", "{{json}}", "{{template \"rec\" .}}{{define \"rec\"}}{{template \"rec\" .}}{{end}}",
	"{{.Labels.alpha.x}}", "{{$.Missing}}", "{{printf 3}}",
}

var heapAddr = regexp.MustCompile(`0x[0-9a-f]{8,}`)

func TestGoldenRungvxTemplates(t *testing.T) {
	dir := goldenDir(t)
	data := templateData()
	var lines []string
	for _, spec := range templateSpecs {
		tmpl, isTable, err := compileFormatTemplate(spec)
		entry := map[string]any{"spec": spec, "table": isTable}
		switch {
		case err != nil:
			entry["parse_error"] = err.Error()
		case tmpl == nil:
			entry["nil"] = true
		default:
			var buf bytes.Buffer
			if err := formatTemplateExecute(tmpl, &buf, data); err != nil {
				entry["exec_error"] = err.Error()
			}
			// Heap addresses differ per run.
			entry["out"] = heapAddr.ReplaceAllString(buf.String(), "0xADDR")
		}
		lines = append(lines, jsonLine(entry))
	}
	writeLines(t, filepath.Join(dir, "templates.txt"), lines)
}

// ------------------------------------------------------------- pure helpers

type fakePlugin struct {
	name, summary string
}

func (p fakePlugin) Name() string                    { return p.name }
func (p fakePlugin) BuildSummary() string            { return p.summary }
func (p fakePlugin) RegisterFlags(*flag.FlagSet)     {}
func (p fakePlugin) ApplyConfig(cfg *gvx.Config) error { return nil }

func TestGoldenRungvxUnits(t *testing.T) {
	dir := goldenDir(t)
	var lines []string
	emit := func(kind string, in, out any) {
		lines = append(lines, jsonLine(map[string]any{"kind": kind, "in": in, "out": out}))
	}
	for _, args := range [][]string{
		{"-it", "-e", "A=1", "img", "cmd", "-x"},
		{"-itv", "/a:/b", "img"},
		{"-p8080:80", "-P", "img"},
		{"-m512m", "--cpus", "2", "img"},
		{"-e=A=1", "-tie", "B", "img"},
		{"--memory", "1g", "--", "img", "--flag"},
		{"-w", "--", "img"},
		{"-image"},
		{"-h", "host", "img"},
		{"-help"},
		{"-xyz", "img"},
		{"-", "img"},
		{"-t=false", "-i", "img"},
		{"--env", "X", "-v=/a:/b", "img"},
	} {
		emit("expandShortClusters", args, expandShortClusters(args))
	}
	env := map[string]string{"HOSTVAR": "from-host", "EMPTY": ""}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	for _, in := range []string{
		"A=1\nB=2\n",
		"# comment\n\n  C=3\r\nHOSTVAR\nMISSING\nEMPTY\n\tD = 4\n",
		"=bad\n",
		"A B=1\n",
		"X=1\nY\n=z\n",
		"no newline at end",
	} {
		out, err := parseEnvFile(strings.NewReader(in), lookup)
		emit("parseEnvFile", in, map[string]any{"env": out, "err": errText(err)})
	}
	for _, n := range []int64{0, 1, 999, 1000, 1001, 12345, 999999, 1000000, 1234567890, 99999999999, 1 << 62} {
		emit("humanSize", n, humanSize(n))
	}
	for _, d := range []time.Duration{0, 500 * time.Millisecond, time.Second, 59 * time.Second, 60 * time.Second, 119 * time.Second,
		59 * time.Minute, 90 * time.Minute, 2 * time.Hour, 47 * time.Hour, 48 * time.Hour, 13 * 24 * time.Hour, 14 * 24 * time.Hour,
		59 * 24 * time.Hour, 60 * 24 * time.Hour, 729 * 24 * time.Hour, 730 * 24 * time.Hour, 3000 * 24 * time.Hour, -time.Hour} {
		emit("humanDuration", int64(d), humanDuration(d))
	}
	for _, n := range []uint64{0, 1023, 1024, 1536, 1 << 20, 5<<30 + 1, 1 << 40, 1 << 50, 1 << 60, 18446744073709551615} {
		emit("humanBytes", n, humanBytes(n))
	}
	for _, d := range []time.Duration{0, 999 * time.Millisecond, time.Second, 1500 * time.Millisecond, 61*time.Minute + 30*time.Second} {
		emit("formatUptime", int64(d), formatUptime(d))
	}
	for _, spec := range []string{"ctrl-p,ctrl-q", "ctrl-@,ctrl-[,ctrl-\\,ctrl-],ctrl-^,ctrl-_", "a,b", " , ctrl-a ", "ctrl-1", "ab", "CTRL-P", "ctrl-pp", "é"} {
		seq, err := parseDetachKeys(spec)
		emit("parseDetachKeys", spec, map[string]any{"seq": seq, "err": errText(err)})
	}
	for _, c := range []struct{ in, seq string }{
		{"hello\x10\x11world", "\x10\x11"},
		{"ab\x10x\x10\x10\x11tail", "\x10\x11"},
		{"aaab", "aab"},
		{"no detach here", "\x10\x11"},
		{"partial\x10", "\x10\x11"},
		{"abababc", "ababc"},
	} {
		var out bytes.Buffer
		detached := copyWithDetach(&out, strings.NewReader(c.in), []byte(c.seq))
		emit("copyWithDetach", []string{c.in, c.seq}, map[string]any{"out": out.String(), "detached": detached})
	}
	for _, text := range []string{
		"x\nComponents (name version SPDX-id):\na 1 MIT\nb 2 BSD\n\nrest\n",
		"Components (name version SPDX-id):\r\nc 3 X\r\n",
		"no index\n",
	} {
		lines, ok := componentIndex(text)
		emit("componentIndex", text, map[string]any{"lines": lines, "ok": ok})
	}
	for _, raw := range []string{"", " ", "b,a,b", "x, ,y", ","} {
		emit("formatBuildTags", raw, formatBuildTags(raw))
	}
	for _, v := range []string{"auto", "WHPX", " systrap ", "linux/amd64", "linux/arm64/v8", "linux/386", "windows/amd64", "qemu", ""} {
		b, arch, err := splitPlatform(v)
		emit("splitPlatform", v, map[string]any{"backend": string(b), "arch": arch, "err": errText(err)})
	}
	for _, v := range []string{"bridge", "default", "nat", "NONE", "wg", "host", "container", "x"} {
		n, err := networkFor(v)
		emit("networkFor", v, map[string]any{"net": string(n), "err": errText(err)})
	}
	for _, s := range []string{"Name:\tx\nUmask:\t0022\n", "Umask: 0777", "Umask:\tbad\n", "nothing\n"} {
		m, ok := parseProcStatusUmask(s)
		emit("parseProcStatusUmask", s, map[string]any{"mask": m, "ok": ok})
	}
	infos := []struct {
		name string
		info *debug.BuildInfo
		opts rungvx.BuildInfoOptions
	}{
		{"nil", nil, rungvx.BuildInfoOptions{}},
		{"plain", &debug.BuildInfo{GoVersion: "go1.27.4", Main: debug.Module{Version: "v1.2.3"}}, rungvx.BuildInfoOptions{}},
		{"vcs", &debug.BuildInfo{GoVersion: "go1.27.4", Main: debug.Module{Version: "(devel)"}, Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "abc123"}, {Key: "vcs.time", Value: "2026-01-02T03:04:05Z"}, {Key: "vcs.modified", Value: "true"},
			{Key: "GOOS", Value: "windows"}, {Key: "GOARCH", Value: "amd64"}, {Key: "GOAMD64", Value: "v3"}, {Key: "CGO_ENABLED", Value: "1"},
			{Key: "-tags", Value: "ext_gpu,b,a,b"}, {Key: "-compiler", Value: "gc"}, {Key: "-buildmode", Value: "pie"}, {Key: "-trimpath", Value: "true"},
		}}, rungvx.BuildInfoOptions{Verbose: true, Plugins: []rungvx.CLIPlugin{fakePlugin{"gpu", " modes=venus "}, fakePlugin{"", "x"}, fakePlugin{"aaa", ""}, fakePlugin{"gpu", "dup"}}}},
		{"arm", &debug.BuildInfo{GoVersion: "go1.27.4", Main: debug.Module{}, Settings: []debug.BuildSetting{
			{Key: "GOOS", Value: "darwin"}, {Key: "GOARCH", Value: "arm64"}, {Key: "GOARM64", Value: "v8.0"}, {Key: "vcs.revision", Value: "r"},
		}}, rungvx.BuildInfoOptions{Verbose: true}},
	}
	for _, c := range infos {
		out := rungvx.FormatVersion(c.info, c.opts)
		if c.info == nil {
			// The nil case prints this toolchain's version; record the shape only.
			out = strings.Replace(out, runtimeVersion(), "$GOVERSION", 1)
		}
		emit("formatVersion", c.name, out)
	}
	writeLines(t, filepath.Join(dir, "units.txt"), lines)
}

func runtimeVersion() string { return runtime.Version() }
