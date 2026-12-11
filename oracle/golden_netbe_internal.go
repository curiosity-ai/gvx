package main

// Golden data for the unexported helpers of pkg/netbackend. The emitter in
// oracle/netbeshadow runs next to a copy of the package's Linux sources in a
// temporary module under z.gfire.dev/gvx (the package imports the tree's
// internal/ packages). The host golden step reruns the same module shadow on
// Darwin and Windows for discoverHostDNSConfig.

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func init() { registerGolden("netbe_internal", goldenNetbeInternal) }

func goldenNetbeInternal(dir string) error {
	return netbeModuleShadow("netbeshadow", "emit.go", filepath.Join(dir, "internal.txt"))
}

// netbeModuleShadow copies the non-test sources of pkg/netbackend for this
// host (build constraints kept) and oracle/<emitDir>/<emitter> into a
// temporary main module, and runs it with out as its argument.
func netbeModuleShadow(emitDir, emitter, out string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	refs := filepath.Join(oracleDir, "..", ".references")
	tmp, err := os.MkdirTemp(oracleDir, "netbe_shadow_tmp_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	mod, err := os.ReadFile(filepath.Join(oracleDir, "go.mod"))
	if err != nil {
		return err
	}
	m := strings.Replace(string(mod), "module gvx.oracle\n", "module z.gfire.dev/gvx/netbeshadow\n", 1)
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
	src := filepath.Join(refs, "pkg", "netbackend")
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			return err
		}
		s := strings.Replace("\n"+string(b), "\npackage netbackend\n", "\npackage main\n", 1)
		if err := os.WriteFile(filepath.Join(tmp, name), []byte(s[1:]), 0o644); err != nil {
			return err
		}
	}
	b, err := os.ReadFile(filepath.Join(oracleDir, emitDir, emitter))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, "zz_"+emitter), []byte(buildLine.ReplaceAllString(string(b), "")), 0o644); err != nil {
		return err
	}
	abs, err := filepath.Abs(out)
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
		return fmt.Errorf("netbackend shadow: %v: %s", err, stderr.String())
	}
	return nil
}
