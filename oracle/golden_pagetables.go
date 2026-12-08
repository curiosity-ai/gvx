package main

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func init() { registerGolden("pagetables", goldenPagetables) }

// pagetablesShadowFiles lists the files of .references/pkg/ring0/pagetables
// that each shadow build compiles. Both builds run on the oracle host. The
// arm64 build leaves out the PCID files, whose ASID width comes from an
// assembly function.
var pagetablesShadowFiles = map[string][]string{
	"amd64": {
		"pagetables.go", "allocator.go", "allocator_unsafe.go", "pagetables_amd64.go",
		"pagetables_x86.go", "walker_generic.go", "walker_amd64.go", "walker_map_amd64.go",
		"walker_unmap_amd64.go", "walker_lookup_amd64.go", "walker_empty_amd64.go",
		"pcids.go", "pcids_x86.go",
	},
	"arm64": {
		"pagetables.go", "allocator.go", "allocator_unsafe.go", "pagetables_arm64.go",
		"pagetables_arm64_4k.go", "pagetables_arm64_64k.go", "pagetables_arm64_unsafe.go",
		"pagetables_aarch64.go", "walker_generic.go", "walker_arm64.go", "walker_arm64_64k.go",
		"walker_map_arm64.go", "walker_unmap_arm64.go", "walker_lookup_arm64.go",
		"walker_empty_arm64.go",
	},
}

// pagetablesRewrites are exact source edits; each must apply once. InitArch
// asks the host CPU for LA57; the shadow asks shadowForceLA57 instead.
var pagetablesRewrites = map[string][][2]string{
	"pagetables_amd64.go": {
		{"featureSet := cpuid.HostFeatureSet()\n", "_ = cpuid.HostFeatureSet\n"},
		{"if la57Enabled && featureSet.HasFeature(cpuid.X86FeatureLA57) {", "if la57Enabled && shadowForceLA57 {"},
	},
}

// goldenPagetables writes amd64.txt.gz and arm64.txt.gz. Each comes from a
// temporary main package holding the architecture's sources of
// pkg/ring0/pagetables (build constraints dropped, otherwise unchanged except
// for pagetablesRewrites) and oracle/ptshadow/emit_*.go. See emit_common.go
// for the format.
func goldenPagetables(dir string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	src := filepath.Join(oracleDir, "..", ".references", "pkg", "ring0", "pagetables")
	for _, arch := range []string{"amd64", "arm64"} {
		txt := filepath.Join(dir, arch+".txt")
		if err := pagetablesShadow(oracleDir, src, arch, txt); err != nil {
			return fmt.Errorf("%s: %w", arch, err)
		}
		if err := pagetablesGzip(txt); err != nil {
			return err
		}
	}
	return nil
}

// pagetablesGzip replaces p with p.gz. The gzip header holds no name or time,
// so the output is deterministic.
func pagetablesGzip(p string) error {
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	var out bytes.Buffer
	zw, err := gzip.NewWriterLevel(&out, gzip.BestCompression)
	if err != nil {
		return err
	}
	if _, err := zw.Write(b); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	if err := os.WriteFile(p+".gz", out.Bytes(), 0o644); err != nil {
		return err
	}
	return os.Remove(p)
}

func pagetablesShadow(oracleDir, src, arch, out string) error {
	tmp, err := os.MkdirTemp(oracleDir, "ptshadow_tmp_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	write := func(name, s string) error {
		return os.WriteFile(filepath.Join(tmp, archSuffix.Replace(name)), []byte(s), 0o644)
	}
	for _, name := range pagetablesShadowFiles[arch] {
		b, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			return err
		}
		s := buildLine.ReplaceAllString(string(b), "")
		if !strings.Contains(s, "\npackage pagetables\n") {
			return fmt.Errorf("%s: no package clause", name)
		}
		s = strings.Replace(s, "\npackage pagetables\n", "\npackage main\n", 1)
		for _, rw := range pagetablesRewrites[name] {
			if strings.Count(s, rw[0]) != 1 {
				return fmt.Errorf("%s: rewrite %q does not apply once", name, rw[0])
			}
			s = strings.Replace(s, rw[0], rw[1], 1)
		}
		if err := write(name, s); err != nil {
			return err
		}
	}
	for _, name := range []string{"emit_common.go", "emit_" + arch + ".go"} {
		b, err := os.ReadFile(filepath.Join(oracleDir, "ptshadow", name))
		if err != nil {
			return err
		}
		if err := write(name, buildLine.ReplaceAllString(string(b), "")); err != nil {
			return err
		}
	}
	cmd := exec.Command("go", "run", "./"+filepath.Base(tmp), out)
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Dir = oracleDir
	var stderr bytes.Buffer
	cmd.Stdout = os.Stdout
	cmd.Stderr = &stderr
	if err := runNested(cmd); err != nil {
		return fmt.Errorf("%v: %s", err, stderr.String())
	}
	return nil
}
