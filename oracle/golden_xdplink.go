package main

// Golden data for pkg/tcpip/link/xdp. The endpoint type is unexported and
// New needs a real AF_XDP socket, so the step copies the package sources into
// a temporary module under z.gfire.dev/gvx (they import internal/xsys/unix)
// and runs oracle/xdplinkshadow/emit.go there. The emitter builds the
// endpoint over rings in Go memory and drives it with a test-side kernel
// model. tests/Gvx.Tests/XdpLinkGoldenTests.cs replays link.txt.

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func init() { registerGolden("xdplink", goldenXdplink) }

// xdplinkModule is the module path of the shadow build.
const xdplinkModule = "z.gfire.dev/gvx/xdplinkshadow"

func goldenXdplink(dir string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	refs := filepath.Join(oracleDir, "..", ".references")
	src := filepath.Join(refs, "pkg", "tcpip", "link", "xdp")
	tmp, err := os.MkdirTemp(oracleDir, "xdplinkshadow_tmp_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	mod, err := os.ReadFile(filepath.Join(oracleDir, "go.mod"))
	if err != nil {
		return err
	}
	m := strings.Replace(string(mod), "module gvx.oracle\n", "module "+xdplinkModule+"\n", 1)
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
	for _, name := range []string{"endpoint.go", "endpoint_mutex.go", "xdp_state_autogen.go"} {
		b, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			return err
		}
		s := "\n" + buildLine.ReplaceAllString(string(b), "")
		if !strings.Contains(s, "\npackage xdp\n") {
			return fmt.Errorf("%s: no package clause", name)
		}
		s = strings.Replace(s, "\npackage xdp\n", "\npackage main\n", 1)
		if err := os.WriteFile(filepath.Join(tmp, name), []byte(s), 0o644); err != nil {
			return err
		}
	}
	emit, err := os.ReadFile(filepath.Join(oracleDir, "xdplinkshadow", "emit.go"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, "zz_emit.go"), []byte(buildLine.ReplaceAllString(string(emit), "")), 0o644); err != nil {
		return err
	}
	abs, err := filepath.Abs(filepath.Join(dir, "link.txt"))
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
		return fmt.Errorf("xdp link shadow: %v: %s", err, stderr.String())
	}
	return nil
}
