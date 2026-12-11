package main

// Golden data for hvcommon.RegionMap and RegionUser (pkg/sentry/platform/
// hvcommon/regions.go). The step copies regions.go and pagetables.go into a
// temporary main package with oracle/hvrshadow/emit.go, which drives scripted
// and random operations against a recording fake Stage2Backend and fake
// memmap.Files and dumps the internal state after each one. The C# replay is
// tests/Gvx.Tests/RegionMapGoldenTests.cs.
//
// Go iterates maps in random order. The rewrites below fix the order of the
// loops over m.owners (owner insertion order) and over a RegionUser's regions
// in Release (ascending GPA); the port uses the same orders.

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func init() { registerGolden("hvregions", goldenHVRegions) }

var hvrRewrites = map[string][][3]string{
	"regions.go": {
		{"for _, o := range slices.Collect(maps.Values(m.owners)) {", "for _, o := range hvrOwnerOrder(m.owners) {", "1"},
		{"for _, o := range m.owners {", "for _, o := range hvrOwnerOrder(m.owners) {", "3"},
		{"\t\tm.owners[f] = o\n", "\t\tm.owners[f] = o\n\t\thvrOwnerAdded(o)\n", "1"},
		{"for r := range u.set {", "for _, r := range hvrByGPA(u.set) {", "1"},
		{"for r := range u.extCounts {", "for _, r := range hvrByGPA(u.extCounts) {", "1"},
	},
}

func goldenHVRegions(dir string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	src := filepath.Join(oracleDir, "..", ".references", "pkg", "sentry", "platform", "hvcommon")
	tmp, err := os.MkdirTemp(oracleDir, "hvrshadow_tmp_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for _, name := range []string{"regions.go", "pagetables.go"} {
		b, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			return err
		}
		s := string(b)
		if !strings.Contains(s, "\npackage hvcommon\n") {
			return fmt.Errorf("%s: no package clause", name)
		}
		s = strings.Replace(s, "\npackage hvcommon\n", "\npackage main\n", 1)
		for _, rw := range hvrRewrites[name] {
			if n := fmt.Sprint(strings.Count(s, rw[0])); n != rw[2] {
				return fmt.Errorf("%s: rewrite %q matches %s times, want %s", name, rw[0], n, rw[2])
			}
			s = strings.ReplaceAll(s, rw[0], rw[1])
		}
		if name == "regions.go" {
			s += "\nvar _ = maps.Values[map[int]int]\n"
		}
		if err := os.WriteFile(filepath.Join(tmp, name), []byte(s), 0o644); err != nil {
			return err
		}
	}
	b, err := os.ReadFile(filepath.Join(oracleDir, "hvrshadow", "emit.go"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, "emit.go"), []byte(buildLine.ReplaceAllString(string(b), "")), 0o644); err != nil {
		return err
	}
	cmd := exec.Command("go", "run", "./"+filepath.Base(tmp), filepath.Join(dir, "regions.txt"))
	cmd.Dir = oracleDir
	var stderr bytes.Buffer
	cmd.Stdout = os.Stdout
	cmd.Stderr = &stderr
	if err := runNested(cmd); err != nil {
		return fmt.Errorf("%v: %s", err, stderr.String())
	}
	return nil
}
