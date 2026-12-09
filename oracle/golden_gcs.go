package main

// Golden data for runsc/checkpointgofer and runsc/checkpointgofer/gcs. The
// emitter (oracle/gcsshadow) imports cloud.google.com/go/storage, which the
// oracle module does not require, so it runs as a temporary module nested
// under z.gfire.dev/gvx with the oracle's requirements; `go run` resolves
// the storage client there. The fake GCS server it talks to has a C# twin in
// tests/Gvx.Tests/GcsFake.cs.

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func init() { registerGolden("gcs", goldenGCS) }

func goldenGCS(dir string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(oracleDir, "gcsshadow_tmp_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := osShadowModule(oracleDir, tmp, "z.gfire.dev/gvx/gcsshadow"); err != nil {
		return err
	}
	emits, err := os.ReadDir(filepath.Join(oracleDir, "gcsshadow"))
	if err != nil {
		return err
	}
	for _, e := range emits {
		b, err := os.ReadFile(filepath.Join(oracleDir, "gcsshadow", e.Name()))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(tmp, e.Name()), []byte(buildLine.ReplaceAllString(string(b), "")), 0o644); err != nil {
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
		return fmt.Errorf("gcs shadow: %v: %s", err, stderr.String())
	}
	return nil
}
