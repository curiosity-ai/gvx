package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func init() { registerGolden("sentrytime", goldenSentryTime) }

// sentryTimeFiles lists the files of .references/pkg/sentry/time that the
// shadow build compiles as package main. The assembly helpers (muldiv64,
// Rdtsc, vdsoClockGettime) come from oracle/timeshadow/emit.go: muldiv64
// links to the real assembly, and the host clock readings come from a
// scripted fake, so the golden data never holds a host clock reading.
var sentryTimeFiles = []string{
	"calibrated_clock.go", "clock_id.go", "clocks.go", "guest_clock_xplat.go",
	"host_tsc.go", "parameters.go", "prime_amd64_xplat.go", "prime_xplat.go",
	"sampler.go", "sampler_amd64.go", "seqatomic_parameters_unsafe.go",
	"tsc_offset_unsafe.go",
}

// sentryTimeModule sits under z.gfire.dev/gvx so the copies may import the
// internal packages of the tree.
const sentryTimeModule = "z.gfire.dev/gvx/timeshadow"

// goldenSentryTime writes trace.txt and vectors.txt for pkg/sentry/time. The
// copies drop their build constraints and are otherwise unchanged.
func goldenSentryTime(dir string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	refs := filepath.Join(oracleDir, "..", ".references")
	src := filepath.Join(refs, "pkg", "sentry", "time")
	tmp, err := os.MkdirTemp(oracleDir, "timeshadow_tmp_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	mod, err := os.ReadFile(filepath.Join(oracleDir, "go.mod"))
	if err != nil {
		return err
	}
	m := strings.Replace(string(mod), "module gvx.oracle\n", "module "+sentryTimeModule+"\n", 1)
	m = strings.Replace(m, "=> ../.references", "=> "+refs, 1)
	if err := os.WriteFile(filepath.Join(tmp, "go.mod"), []byte(m), 0o644); err != nil {
		return err
	}
	sum, err := os.ReadFile(filepath.Join(oracleDir, "go.sum"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, "go.sum"), sum, 0o644); err != nil {
		return err
	}
	for _, name := range sentryTimeFiles {
		b, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			return err
		}
		s := "\n" + buildLine.ReplaceAllString(string(b), "")
		if !strings.Contains(s, "\npackage time\n") {
			return fmt.Errorf("%s: no package clause", name)
		}
		s = strings.Replace(s, "\npackage time\n", "\npackage main\n", 1)
		if err := os.WriteFile(filepath.Join(tmp, name), []byte(s), 0o644); err != nil {
			return err
		}
	}
	emit, err := os.ReadFile(filepath.Join(oracleDir, "timeshadow", "emit.go"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, "zz_emit.go"), []byte(buildLine.ReplaceAllString(string(emit), "")), 0o644); err != nil {
		return err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "run", ".", abs)
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Dir = tmp
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod")
	var stderr bytes.Buffer
	cmd.Stdout = os.Stdout
	cmd.Stderr = &stderr
	if err := runNested(cmd); err != nil {
		return fmt.Errorf("time shadow: %v: %s", err, stderr.String())
	}
	return nil
}
