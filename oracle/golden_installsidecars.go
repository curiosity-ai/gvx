package main

// Golden data for the sidecar download of "runsc install"
// (runsc/cmd/install_sidecars.go): the Go runsc fetches a gvisor.tar.bz2 and
// its .sha512 with curl from file:// URLs, checks the SHA-512, and unpacks
// the gvisor-bin/ members into the sidecar directory (set with
// GVISOR_SIDECAR_BINARIES_DIR). Each case records the exit status, the
// output, and the files left in the case directory.
//
// The tarballs are built here with archive/tar and the bzip2 tool, and are
// committed next to the cases, so the C# test reads the same bytes.

import (
	"archive/tar"
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

func init() { registerGolden("installsidecars", goldenInstallSidecars) }

// isTmpName matches the download directory, which os.MkdirTemp names.
var isTmpName = regexp.MustCompile(`\.runsc-sidecars\.[0-9]+`)

// isCurlMsg matches curl's own error text, which changes between curl
// releases ("Couldn't open file" became "Could not open file"). runsc only
// passes it through, so the golden keeps the exit code and drops the text.
var isCurlMsg = regexp.MustCompile(`curl: \(([0-9]+)\) [^\n]*`)

// isCase is one run of runsc install.
type isCase struct {
	Name string `json:"name"`
	// Tarball is the golden tarball served as gvisor.tar.bz2; Sum is the
	// .sha512 content ("" for none, "$SHA" for the right sum).
	Tarball string   `json:"tarball,omitempty"`
	Sum     string   `json:"sum,omitempty"`
	Present []string `json:"present,omitempty"`
	Args    []string `json:"args"`
	Exit    int      `json:"exit"`
	Stdout  string   `json:"stdout"`
	Stderr  string   `json:"stderr"`
	// Tree lists the files under $CASE after the run, with sizes and the
	// first bytes of their SHA-256.
	Tree []string `json:"tree"`
}

func isTarball(members map[string]string, dirs ...string) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	mt := time.Unix(1700000000, 0)
	for _, d := range dirs {
		if err := tw.WriteHeader(&tar.Header{Name: d, Typeflag: tar.TypeDir, Mode: 0o755, ModTime: mt}); err != nil {
			return nil, err
		}
	}
	names := make([]string, 0, len(members))
	for n := range members {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if strings.HasPrefix(members[n], "->") {
			if err := tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeSymlink, Linkname: members[n][2:], ModTime: mt}); err != nil {
				return nil, err
			}
			continue
		}
		if err := tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(members[n])), ModTime: mt}); err != nil {
			return nil, err
		}
		if _, err := tw.Write([]byte(members[n])); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	cmd := exec.Command("bzip2", "-9", "-c")
	cmd.Stdin = bytes.NewReader(buf.Bytes())
	cmd.WaitDelay = time.Minute
	return cmd.Output()
}

func goldenInstallSidecars(dir string) error {
	if _, err := exec.LookPath("bzip2"); err != nil {
		fmt.Fprintln(os.Stderr, "installsidecars: skipped, keeping the committed data: no bzip2")
		return copyDir(filepath.Join("..", "tests", "golden", "installsidecars"), dir)
	}
	if _, err := exec.LookPath("curl"); err != nil {
		fmt.Fprintln(os.Stderr, "installsidecars: skipped, keeping the committed data: no curl")
		return copyDir(filepath.Join("..", "tests", "golden", "installsidecars"), dir)
	}
	all := []string{"runsc-metric-server", "checkpointgofer", "runsc-netgofer", "gvisor_sentry", "gvisor-sentry-prewarmer", "runsc-fd-parking", "gvisor-proc-umounter"}
	members := map[string]string{}
	for _, n := range all {
		members["gvisor-bin/"+n] = "#!/bin/sh\necho " + n + "\n"
	}
	// Members outside gvisor-bin/, nested, and links are skipped.
	members["README"] = "release notes\n"
	members["gvisor-bin/sub/deep"] = "nested\n"
	members["/gvisor-bin/../gvisor-bin/runsc"] = "runsc itself\n"
	members["gvisor-bin/link"] = "->gvisor_sentry"
	good, err := isTarball(members, "gvisor-bin/")
	if err != nil {
		return err
	}
	empty, err := isTarball(map[string]string{"other/file": "x\n"})
	if err != nil {
		return err
	}
	tarballs := map[string][]byte{"good.tar.bz2": good, "empty.tar.bz2": empty, "truncated.tar.bz2": good[:len(good)/2]}
	for n, b := range tarballs {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o644); err != nil {
			return err
		}
	}
	work, err := os.MkdirTemp("", "installsidecars_build_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	bin := filepath.Join(work, "bin")
	if err := nestedGoBuild(work, bin, map[string]string{"runsc": "z.gfire.dev/gvx/runsc"}); err != nil {
		return err
	}
	base := []string{"--root=$CASE/root", "install", "--config_file=$CASE/daemon.json", "--sidecar-url=file://$CASE/dl/gvisor.tar.bz2"}
	cases := []isCase{
		{Name: "download", Tarball: "good.tar.bz2", Sum: "$SHA  gvisor.tar.bz2\n", Args: append(base, "--download-sidecars=ALWAYS")},
		{Name: "replace-partial", Tarball: "good.tar.bz2", Sum: "$SHA\n", Present: []string{"gvisor_sentry", "stale"}, Args: append(base, "--download-sidecars=ALWAYS", "--require-sidecars=ALWAYS")},
		{Name: "all-present", Tarball: "good.tar.bz2", Sum: "$SHA\n", Present: all, Args: append(base, "--download-sidecars=ALWAYS")},
		{Name: "never", Tarball: "good.tar.bz2", Sum: "$SHA\n", Args: append(base, "--download-sidecars=NEVER", "--require-sidecars=NEVER")},
		{Name: "never-required", Tarball: "good.tar.bz2", Sum: "$SHA\n", Args: append(base, "--download-sidecars=NEVER", "--require-sidecars=ALWAYS")},
		{Name: "bad-sum", Tarball: "good.tar.bz2", Sum: strings.Repeat("0", 128) + "\n", Args: append(base, "--download-sidecars=ALWAYS", "--require-sidecars=ALWAYS")},
		{Name: "empty-sum", Tarball: "good.tar.bz2", Sum: " \n", Args: append(base, "--download-sidecars=ALWAYS", "--require-sidecars=NEVER")},
		{Name: "no-sum", Tarball: "good.tar.bz2", Args: append(base, "--download-sidecars=ALWAYS", "--require-sidecars=ALWAYS")},
		{Name: "no-tarball", Args: append(base, "--download-sidecars=ALWAYS", "--require-sidecars=ALWAYS")},
		{Name: "no-members", Tarball: "empty.tar.bz2", Sum: "$SHA\n", Args: append(base, "--download-sidecars=ALWAYS", "--require-sidecars=ALWAYS")},
		{Name: "truncated", Tarball: "truncated.tar.bz2", Sum: "$SHA\n", Args: append(base, "--download-sidecars=ALWAYS", "--require-sidecars=ALWAYS")},
	}
	var out bytes.Buffer
	for _, c := range cases {
		if err := isRun(&c, filepath.Join(bin, "runsc"), tarballs); err != nil {
			return fmt.Errorf("%s: %w", c.Name, err)
		}
		b, err := json.Marshal(c)
		if err != nil {
			return err
		}
		out.Write(b)
		out.WriteByte('\n')
	}
	return os.WriteFile(filepath.Join(dir, "cases.jsonl"), out.Bytes(), 0o644)
}

// isTree lists the files under dir: path, size, and the start of the SHA-512.
func isTree(dir string) ([]string, error) {
	var tree []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if rel == "." {
			return nil
		}
		if d.IsDir() {
			tree = append(tree, rel+"/")
			return nil
		}
		if rel == "daemon.json" {
			// It names the runsc executable, which differs between runs.
			tree = append(tree, rel)
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		h := sha512.Sum512(b)
		tree = append(tree, fmt.Sprintf("%s %d %o %s", rel, len(b), fi.Mode().Perm(), hex.EncodeToString(h[:6])))
		return nil
	})
	return tree, err
}

func isRun(c *isCase, runsc string, tarballs map[string][]byte) error {
	caseDir, err := os.MkdirTemp("", "installsidecars_case_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(caseDir)
	for _, d := range []string{"root", "dl"} {
		if err := os.MkdirAll(filepath.Join(caseDir, d), 0o755); err != nil {
			return err
		}
	}
	if c.Tarball != "" {
		b := tarballs[c.Tarball]
		if err := os.WriteFile(filepath.Join(caseDir, "dl", "gvisor.tar.bz2"), b, 0o644); err != nil {
			return err
		}
		if c.Sum != "" {
			h := sha512.Sum512(b)
			sum := strings.ReplaceAll(c.Sum, "$SHA", hex.EncodeToString(h[:]))
			if err := os.WriteFile(filepath.Join(caseDir, "dl", "gvisor.tar.bz2.sha512"), []byte(sum), 0o644); err != nil {
				return err
			}
		}
	}
	if len(c.Present) > 0 {
		if err := os.MkdirAll(filepath.Join(caseDir, "sidecars"), 0o755); err != nil {
			return err
		}
		for _, n := range c.Present {
			if err := os.WriteFile(filepath.Join(caseDir, "sidecars", n), []byte("old "+n+"\n"), 0o755); err != nil {
				return err
			}
		}
	}
	args := make([]string, len(c.Args))
	for i, a := range c.Args {
		args[i] = strings.ReplaceAll(a, "$CASE", caseDir)
	}
	cmd := exec.Command(runsc, args...)
	cmd.Dir = caseDir
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "TZ=UTC", "HOME=" + caseDir, "GVISOR_SIDECAR_BINARIES_DIR=" + filepath.Join(caseDir, "sidecars")}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.WaitDelay = time.Minute
	err = cmd.Run()
	c.Exit = 0
	if ee, ok := err.(*exec.ExitError); ok {
		c.Exit = ee.ExitCode()
	} else if err != nil {
		return err
	}
	norm := func(s string) string {
		s = strings.ReplaceAll(s, runsc, "$EXE")
		s = strings.ReplaceAll(s, caseDir, "$CASE")
		s = isTmpName.ReplaceAllString(s, ".runsc-sidecars.X")
		s = isCurlMsg.ReplaceAllString(s, "curl: ($1) $$CURLMSG")
		return runsccmdLogTime.ReplaceAllString(s, "$$TIME ")
	}
	c.Stdout = norm(stdout.String())
	c.Stderr = norm(stderr.String())
	if c.Tree, err = isTree(caseDir); err != nil {
		return err
	}
	return nil
}
