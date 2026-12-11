package main

// Golden data for pkg/gvx/shm. The driver in oracle/gvxshmshadow runs the
// real package with each host's backing file: import_linux.go over memfds,
// import_darwin.go over temporary files (its unix calls build on Linux), and
// import_windows.go. Each run is a temporary module under z.gfire.dev/gvx,
// because the package imports internal/xsys/unix. The copies drop their
// build lines, so the Darwin and Windows files build here. The real Darwin
// and Windows hosts rerun the driver through oracle/hostgolden.

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func init() { registerGolden("gvxshm", goldenGvxshm) }

func goldenGvxshm(dir string) error {
	for _, goos := range []string{"linux", "darwin", "windows"} {
		if err := gvxshmShadow(goos, filepath.Join(dir, goos+".txt")); err != nil {
			return fmt.Errorf("gvxshm %s: %w", goos, err)
		}
	}
	return nil
}

// gvxshmShadow builds import.go, import_<goos>.go, and the driver as one
// main package and runs it for goos.
func gvxshmShadow(goos, out string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	refs := filepath.Join(oracleDir, "..", ".references")
	tmp, err := os.MkdirTemp(oracleDir, "gvxshm_tmp_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	mod, err := os.ReadFile(filepath.Join(oracleDir, "go.mod"))
	if err != nil {
		return err
	}
	m := strings.Replace(string(mod), "module gvx.oracle\n", "module z.gfire.dev/gvx/gvxshmshadow\n", 1)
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
	type copyFile struct{ from, to string }
	files := []copyFile{
		{filepath.Join(refs, "pkg/gvx/shm/import.go"), "import.go"},
		{filepath.Join(refs, "pkg/gvx/shm/import_"+goos+".go"), "import_host.go"},
		{filepath.Join(oracleDir, "gvxshmshadow/driver.go"), "zz_driver.go"},
	}
	if goos == "linux" {
		files = append(files, copyFile{filepath.Join(oracleDir, "gvxshmshadow/linuxfd.go"), "zz_linuxfd.go"})
	}
	for _, f := range files {
		b, err := os.ReadFile(f.from)
		if err != nil {
			return err
		}
		s := "\n" + buildLine.ReplaceAllString(string(b), "")
		s = strings.Replace(s, "\npackage shm\n", "\npackage main\n", 1)
		if err := os.WriteFile(filepath.Join(tmp, f.to), []byte(s[1:]), 0o644); err != nil {
			return err
		}
	}
	abs, err := filepath.Abs(out)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "run", ".", abs, goos)
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Dir = tmp
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod")
	var stderr bytes.Buffer
	cmd.Stdout = os.Stdout
	cmd.Stderr = &stderr
	if err := runNested(cmd); err != nil {
		return fmt.Errorf("%v: %s", err, stderr.String())
	}
	return nil
}
