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

func init() { registerGolden("hostcerts", goldenHostcerts) }

// hostcertsShadowFiles are the portable sources of pkg/gvx/hostcerts. The
// system_*.go files are left out; oracle/hostcertsshadow/emit.go supplies the
// Linux collectSystem.
var hostcertsShadowFiles = []string{"collect.go", "install.go", "macostrust.go", "pem.go", "unix.go"}

// goldenHostcerts writes hostcerts.txt. The package keeps its helpers
// unexported, so the step copies its sources into a temporary main package
// with oracle/hostcertsshadow/emit.go and runs it, as golden_cpuid.go does.
func goldenHostcerts(dir string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	src := filepath.Join(oracleDir, "..", ".references", "pkg", "gvx", "hostcerts")
	tmp, err := os.MkdirTemp(oracleDir, "hostcertsshadow_tmp_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for _, name := range append(hostcertsShadowFiles, "emit.go") {
		from := filepath.Join(src, name)
		if name == "emit.go" {
			from = filepath.Join(oracleDir, "hostcertsshadow", name)
		}
		b, err := os.ReadFile(from)
		if err != nil {
			return err
		}
		s := buildLine.ReplaceAllString(string(b), "")
		if name != "emit.go" {
			if !strings.Contains(s, "\npackage hostcerts\n") {
				return fmt.Errorf("%s: no package clause", name)
			}
			s = strings.Replace(s, "\npackage hostcerts\n", "\npackage main\n", 1)
		}
		if err := os.WriteFile(filepath.Join(tmp, name), []byte(s), 0o644); err != nil {
			return err
		}
	}
	out, err := filepath.Abs(filepath.Join(dir, "hostcerts.txt"))
	if err != nil {
		return err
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
