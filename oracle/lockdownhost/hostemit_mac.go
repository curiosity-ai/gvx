//go:build ignore

// This file is not part of the oracle build. It is the macOS host-golden
// emitter of pkg/hostlockdown. A host-golden runner copies the non-test
// sources of .references/pkg/hostlockdown, with their build constraints
// kept and the package renamed to main, into a temporary module under
// z.gfire.dev/gvx, adds this file with its first line removed, and runs it
// on macOS with the output file as its argument:
//
//	go run . $GVX_HOST_GOLDEN/hostlockdown/darwin.jsonl
//
// tests/Gvx.Tests/HostlockdownHostGoldenTests.cs replays the output. Paths
// under the fixture directory are written with the prefix $TMP. Nothing
// here applies a profile: sandboxInit only sees profiles that fail to
// compile.

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

var hostOut *json.Encoder

func hostEmit(v map[string]any) {
	if err := hostOut.Encode(v); err != nil {
		panic(err)
	}
}

func hostErr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func main() {
	if err := os.MkdirAll(filepath.Dir(os.Args[1]), 0o755); err != nil {
		panic(err)
	}
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer f.Close()
	hostOut = json.NewEncoder(f)
	hostOut.SetEscapeHTML(false)

	// os.MkdirTemp returns a path below /var, a symbolic link to /private/var.
	raw, err := os.MkdirTemp("", "lockdown_host_")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(raw)
	tmp, err := filepath.EvalSymlinks(raw)
	if err != nil {
		panic(err)
	}
	must := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	must(os.MkdirAll(filepath.Join(tmp, "dir", "sub"), 0o755))
	must(os.WriteFile(filepath.Join(tmp, "dir", "file"), []byte("x"), 0o644))
	must(os.Symlink("file", filepath.Join(tmp, "dir", "filelink")))
	must(os.Symlink("sub", filepath.Join(tmp, "dir", "sublink")))
	must(os.Symlink("/", filepath.Join(tmp, "rootlink")))
	must(os.Symlink("missing", filepath.Join(tmp, "dangling")))
	must(os.Symlink("loop2", filepath.Join(tmp, "loop1")))
	must(os.Symlink("loop1", filepath.Join(tmp, "loop2")))
	must(syscall.Mkfifo(filepath.Join(tmp, "dir", "fifo"), 0o644))

	sub := func(s string) string { return strings.ReplaceAll(s, tmp, "$TMP") }
	expand := func(s string) string { return strings.ReplaceAll(s, "$TMP", tmp) }
	for _, p := range []string{
		"$TMP/dir", "$TMP/dir/file", "$TMP/dir/filelink", "$TMP/dir/sublink", "$TMP/rootlink", "$TMP/dangling",
		"$TMP/loop1", "$TMP/dir/fifo", "$TMP/missing/deeper", "$TMP/dir/file/x", "/", "/tmp", "/var", "/etc/hosts",
	} {
		abs, real, err := resolveMountPath(expand(p))
		hostEmit(map[string]any{"op": "resolve", "path": p, "abs": sub(abs), "real": sub(real), "err": sub(hostErr(err))})
	}
	for _, set := range [][]HostMount{
		{{Path: "/"}}, {{Path: "$TMP/dir"}, {Path: "$TMP/dir/sub", ReadOnly: true}}, {{Path: "$TMP/dir/filelink", File: true}},
		{{Path: "$TMP/dir", File: true}}, {{Path: "$TMP/dir/fifo", File: true}}, {{Path: "$TMP/dir/missing", File: true}},
		{{Path: "$TMP/loop1", File: true}},
	} {
		var in []map[string]any
		var mounts []HostMount
		for _, m := range set {
			in = append(in, map[string]any{"Path": m.Path, "ReadOnly": m.ReadOnly, "File": m.File})
			m.Path = expand(m.Path)
			mounts = append(mounts, m)
		}
		hostEmit(map[string]any{"op": "mounts", "mounts": in, "err": sub(hostErr(validateMounts(mounts)))})
	}
	for _, c := range []struct {
		profile string
		params  []string
	}{
		{"(version 1)\n(allow bogus-operation)\n", nil},
		{"(version 1\n", []string{"A", "b"}},
	} {
		hostEmit(map[string]any{"op": "sandboxinit", "profile": c.profile, "params": c.params, "err": hostErr(sandboxInit(c.profile, c.params))})
	}
}
