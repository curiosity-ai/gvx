//go:build ignore

// This file is not part of the oracle build. It is the Windows host-golden
// emitter of pkg/hostlockdown. A host-golden runner copies the non-test
// sources of .references/pkg/hostlockdown, with their build constraints
// kept and the package renamed to main, into a temporary module under
// z.gfire.dev/gvx, adds this file with its first line removed, and runs it
// on Windows with the output file as its argument:
//
//	go run . $GVX_HOST_GOLDEN/hostlockdown/windows.jsonl
//
// tests/Gvx.Tests/HostlockdownHostGoldenTests.cs replays the output. Paths
// under the fixture directory are written with the prefix $TMP.

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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

	paths := []string{
		``, `.`, `a`, `a\b`, `a/b/`, `a\..\..\b`, `C:`, `C:a\..\..`, `C:\`, `C:\.`, `C:\..\a`, `c:\a\.\b\\c\`,
		`C:/a/b`, `\a\b`, `\\srv\share`, `\\srv\share\`, `\\srv\share\a\..\..`, `\\?\C:\a\..\b`, `\\.\UNC\srv\share\x`,
		`\??\C:\x`, `a\..\??\c:\x`, `a/../c:`, `ab:c`, `x\..\ab:c`, `\\srv`, `//srv/share/a`, `C:\a\b\..\..\..`,
	}
	for _, p := range paths {
		hostEmit(map[string]any{"op": "clean", "in": p, "out": filepath.Clean(p)})
		hostEmit(map[string]any{"op": "dir", "in": p, "out": filepath.Dir(p)})
		hostEmit(map[string]any{"op": "volume", "in": p, "out": filepath.VolumeName(p)})
	}
	for _, j := range [][]string{{`C:`, `f`}, {`C:`, `\f`}, {`C:\`, `a`, `b`}, {`\`, `??`, `x`}, {`a`, ``, `b`}, {``, ``}, {`\\`, `host`, `share`}, {`C:\Windows`, `System32`, `drivers`, `etc`, `hosts`}} {
		hostEmit(map[string]any{"op": "join", "in": j, "out": filepath.Join(j...)})
	}
	pairs := [][2]string{
		{`C:\a\data`, `C:\a\data`}, {`C:\a\data`, `c:\A\DATA\x`}, {`C:\a\data`, `C:\a\data-other`}, {`C:\a`, `D:\a\b`},
		{`\\srv\share\a`, `\\SRV\share\a\b`}, {`\\srv\share`, `\\srv\share\x`}, {`C:\a\data`, `C:\a`}, {`C:\`, `C:\x`},
		{`C:\a\data`, `C:/a/data/x`}, {`C:\a`, `a\b`}, {`a`, `a\b`}, {`C:\a\b`, `C:\a\c\d`}, {`C:\\x\\y`, `C:\x\y\z`},
		{"C:\\\u00c9t\u00e9", "c:\\\u00e9T\u00c9\\x"}, {`C:\..`, `C:\a`}, {`C:a`, `C:a\b`},
	}
	for _, p := range pairs {
		rel, err := filepath.Rel(p[0], p[1])
		hostEmit(map[string]any{"op": "rel", "base": p[0], "targ": p[1], "out": rel, "err": hostErr(err)})
		hostEmit(map[string]any{"op": "within", "root": p[0], "path": p[1], "out": within(p[0], p[1])})
	}
	for _, roots := range [][]string{nil, {`C:\b\a`, `C:\b\a\b`, `C:\b\c`}, {`C:\b\dir\target.txt`}, {`c:\B\DIR`, `C:\b\dir\target.txt`}} {
		for _, p := range []string{`C:\b`, `C:\b\a\b\file`, `C:\b\c`, `C:\B\D`, `C:\b\dir`, `C:\b\dir\target.txt`, `C:\b\dir\sibling.txt`} {
			hostEmit(map[string]any{"op": "outside", "path": p, "roots": roots, "out": outsideAll(p, roots)})
		}
	}
	for _, c := range []struct {
		home, root string
		mounts     []string
	}{
		{`C:\Users\u`, `C:\Windows`, []string{`C:\Users\u`, `C:\Users\u\data`}},
		{`C:\Users\u`, `C:\Windows`, []string{`D:\work`}},
		{``, ``, []string{`D:\work`, `D:\work\file.txt`}},
		{`C:\Users\u`, ``, nil},
		{``, `C:\Windows`, []string{`C:\Windows\System32`}},
	} {
		os.Setenv("USERPROFILE", c.home)
		os.Setenv("SystemRoot", c.root)
		hostEmit(map[string]any{"op": "unlisted", "USERPROFILE": c.home, "SystemRoot": c.root, "mounts": c.mounts, "out": unlistedProbeTargets(c.mounts)})
	}

	raw, err := os.MkdirTemp("", "lockdown_host_")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(raw)
	tmp, err := filepath.EvalSymlinks(raw)
	if err != nil {
		panic(err)
	}
	if err := os.MkdirAll(filepath.Join(tmp, "dir", "sub"), 0o755); err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "dir", "File.txt"), []byte("x"), 0o644); err != nil {
		panic(err)
	}
	sub := func(s string) string { return strings.ReplaceAll(s, tmp, "$TMP") }
	expand := func(s string) string { return strings.ReplaceAll(s, "$TMP", tmp) }
	for _, p := range []string{`$TMP\dir`, `$TMP\dir\`, `$TMP/dir/sub`, `$TMP\dir\File.txt`, `$TMP\dir\..\dir\sub`, `$TMP\missing`, `$TMP\dir\File.txt\x`, `C:\`, `C:\.`} {
		abs, real, err := resolveMountPath(expand(p))
		hostEmit(map[string]any{"op": "resolve", "path": p, "abs": sub(abs), "real": sub(real), "err": sub(hostErr(err))})
	}
	for _, set := range [][]HostMount{
		{{Path: ``}}, {{Path: `C:\`}}, {{Path: `\\srv\share`}}, {{Path: `$TMP\dir`}, {Path: `$TMP\dir\sub`, ReadOnly: true}},
		{{Path: `$TMP\dir\File.txt`, File: true}}, {{Path: `$TMP\dir`, File: true}}, {{Path: `$TMP\dir\missing.txt`, File: true}},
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
}
