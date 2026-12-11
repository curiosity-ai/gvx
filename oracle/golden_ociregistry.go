package main

// Golden data for the registry client, credential store, layer cache, and
// image store of pkg/oci. The emitter runs inside a copy of the package
// (oracle/ocishadow) so it reaches the unexported helpers. Registry
// scenarios talk to an in-memory fixture registry through an
// http.RoundTripper; tests/Gvx.Tests/OciRegistryFixture.cs is its C# twin.
// The package imports internal/xsys/unix, so the copy is a temporary module
// nested under z.gfire.dev/gvx. Unlike runInternalShadow, the copy keeps
// the build constraints, because pkg/oci has per-host variants of the same
// functions (fileid_unix.go and fileid_other.go).

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func init() { registerGolden("ociregistry", goldenOCIRegistry) }

func goldenOCIRegistry(dir string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	refs := filepath.Join(oracleDir, "..", ".references")
	tmp, err := os.MkdirTemp(oracleDir, "ishadow_tmp_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	mod, err := os.ReadFile(filepath.Join(oracleDir, "go.mod"))
	if err != nil {
		return err
	}
	m := strings.Replace(string(mod), "module gvx.oracle\n", "module z.gfire.dev/gvx/ocishadow\n", 1)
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
	srcDir := filepath.Join(refs, "pkg/oci")
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(srcDir, name))
		if err != nil {
			return err
		}
		s := "\n" + string(b)
		if !strings.Contains(s, "\npackage oci\n") {
			return fmt.Errorf("%s: no package clause", name)
		}
		s = strings.Replace(s, "\npackage oci\n", "\npackage main\n", 1)
		if err := os.WriteFile(filepath.Join(tmp, name), []byte(strings.TrimPrefix(s, "\n")), 0o644); err != nil {
			return err
		}
	}
	emits, err := os.ReadDir(filepath.Join(oracleDir, "ocishadow"))
	if err != nil {
		return err
	}
	for _, e := range emits {
		b, err := os.ReadFile(filepath.Join(oracleDir, "ocishadow", e.Name()))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(tmp, "zz_"+e.Name()), []byte(buildLine.ReplaceAllString(string(b), "")), 0o644); err != nil {
			return err
		}
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "run", ".", abs)
	cmd.WaitDelay = time.Minute
	cmd.Dir = tmp
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod")
	var stderr bytes.Buffer
	cmd.Stdout = os.Stdout
	cmd.Stderr = &stderr
	if err := runNested(cmd); err != nil {
		return fmt.Errorf("oci shadow: %v: %s", err, stderr.String())
	}
	return nil
}
