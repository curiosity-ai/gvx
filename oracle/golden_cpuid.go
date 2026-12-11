package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

func init() { registerGolden("cpuid", goldenCpuid) }

// cpuidShadowFiles lists the files of .references/pkg/cpuid that each shadow
// build compiles. Both builds run on the oracle host (linux/amd64). The arm64
// files hold no assembly except readCNTFRQ, which rewrites stub out.
var cpuidShadowFiles = map[string][]string{
	"amd64": {
		"cpuid.go", "cpuid_amd64.go", "features_amd64.go", "static_amd64.go",
		"native_amd64.go", "native_amd64.s", "hwcap_amd64.go", "hwcap_xplat.go",
		"guest_xplat_amd64.go", "profile_xplat.go", "profile_xplat_amd64.go",
	},
	"arm64": {
		"cpuid.go", "cpuid_arm64.go", "features_arm64.go", "hwcap_arm64.go",
		"hwcap_xplat.go", "hwcap_xplat_arm64.go", "native_arm64.go",
		"cpuinfo_xplat_arm64.go", "profile_xplat.go", "profile_xplat_arm64.go",
	},
}

// cpuidRewrites are exact source edits that make a file build as part of the
// shadow main package. Each must apply exactly once.
var cpuidRewrites = map[string][][2]string{
	// The host paths become variables so the emitter can feed fixed text.
	"native_amd64.go": {{`os.Open("/proc/cpuinfo")`, `os.Open(cpuinfoPath)`}},
	"native_arm64.go": {{`os.ReadFile("/proc/cpuinfo")`, `os.ReadFile(cpuinfoPath)`}},
	// readCNTFRQ is an arm64 assembly function; the emitter never calls it.
	"cpuinfo_xplat_arm64.go": {{"func readCNTFRQ() uint64\n", "func readCNTFRQ() uint64 { return 0 }\n"}},
}

// archSuffix renames copies, because a _GOARCH file name suffix is a build
// constraint too.
var archSuffix = strings.NewReplacer("_arm64", "_xarm", "_amd64", "_xamd")

var buildLine = regexp.MustCompile(`(?m)^(//go:build|// \+build) .*\n`)

// goldenCpuid writes amd64.txt and arm64.txt. pkg/cpuid builds for one
// architecture at a time and keeps its helpers unexported, so the step copies
// the package sources of each architecture into a temporary main package
// together with oracle/cpuidshadow/emit_*.go and runs it. The copies drop
// their build constraints; their code is otherwise unchanged except for
// cpuidRewrites.
func goldenCpuid(dir string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	src := filepath.Join(oracleDir, "..", ".references", "pkg", "cpuid")
	for _, arch := range []string{"amd64", "arm64"} {
		if err := runCpuidShadow(oracleDir, src, arch, filepath.Join(dir, arch+".txt")); err != nil {
			return fmt.Errorf("%s: %w", arch, err)
		}
	}
	return nil
}

func runCpuidShadow(oracleDir, src, arch, out string) error {
	tmp, err := os.MkdirTemp(oracleDir, "cpuidshadow_tmp_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for _, name := range cpuidShadowFiles[arch] {
		b, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			return err
		}
		s := buildLine.ReplaceAllString(string(b), "")
		if strings.HasSuffix(name, ".go") {
			if !strings.Contains(s, "\npackage cpuid\n") {
				return fmt.Errorf("%s: no package clause", name)
			}
			s = strings.Replace(s, "\npackage cpuid\n", "\npackage main\n", 1)
		}
		for _, rw := range cpuidRewrites[name] {
			if strings.Count(s, rw[0]) != 1 {
				return fmt.Errorf("%s: rewrite %q does not apply once", name, rw[0])
			}
			s = strings.Replace(s, rw[0], rw[1], 1)
		}
		if err := os.WriteFile(filepath.Join(tmp, archSuffix.Replace(name)), []byte(s), 0o644); err != nil {
			return err
		}
	}
	for _, name := range []string{"emit_common.go", "emit_" + arch + ".go"} {
		b, err := os.ReadFile(filepath.Join(oracleDir, "cpuidshadow", name))
		if err != nil {
			return err
		}
		s := buildLine.ReplaceAllString(string(b), "")
		if err := os.WriteFile(filepath.Join(tmp, archSuffix.Replace(name)), []byte(s), 0o644); err != nil {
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
